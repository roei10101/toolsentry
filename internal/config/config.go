// Package config loads the optional .toolsentry.json file that tunes a scan
// for one project: URLs that TS004 should not flag, per-rule severity
// overrides and suppressions for specific tools.
//
// The format is JSON so toolsentry keeps its zero-dependency build:
//
//	{
//	  "allow_urls": ["docs.example.com", "https://example.com/mcp/"],
//	  "severity": {"TS004": "low"},
//	  "suppress": [
//	    {"tool": "get_docs", "rule": "TS004", "reason": "links to our own docs"}
//	  ]
//	}
//
// Rules may be named by ID (TS004) or name (exfiltration-hints). Unknown
// keys, rules and severities are errors, so a typo cannot silently turn a
// suppression off.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/roei10101/toolsentry/internal/manifest"
	"github.com/roei10101/toolsentry/internal/pin"
	"github.com/roei10101/toolsentry/internal/scan"
)

// FileName is the config file looked up in the working directory.
const FileName = ".toolsentry.json"

// Suppression waives findings for one tool or prompt, one rule, or one rule
// in one tool or prompt. At least one of the three must be set, and not both
// Tool and Prompt.
type Suppression struct {
	Tool   string `json:"tool,omitempty"`
	Prompt string `json:"prompt,omitempty"`
	Rule   string `json:"rule,omitempty"`
	Reason string `json:"reason,omitempty"`
}

// Config is a parsed and validated config file.
type Config struct {
	// AllowURLs lists hosts (matching the host and its subdomains) and
	// http(s) URL prefixes that TS004's URL check ignores.
	AllowURLs []string          `json:"allow_urls,omitempty"`
	Severity  map[string]string `json:"severity,omitempty"`
	Suppress  []Suppression     `json:"suppress,omitempty"`

	severity map[string]scan.Severity // by rule ID
}

// Load reads and validates the config file at path.
func Load(path string) (*Config, error) {
	f, err := os.Open(path) //nolint:gosec // the user chose this path
	if err != nil {
		return nil, err
	}
	defer f.Close()
	c, err := Parse(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

// Find returns the path of FileName in dir, or "" if there is none.
func Find(dir string) (string, error) {
	path := filepath.Join(dir, FileName)
	_, err := os.Stat(path)
	switch {
	case err == nil:
		return path, nil
	case errors.Is(err, os.ErrNotExist):
		return "", nil
	}
	return "", err
}

// Parse decodes and validates a config document.
func Parse(r io.Reader) (*Config, error) {
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	var c Config
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("invalid config: %w", err)
	}
	if err := c.validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

func (c *Config) validate() error {
	ids := ruleIDs()
	c.severity = map[string]scan.Severity{}
	for rule, sev := range c.Severity {
		id, ok := ids[rule]
		if !ok {
			return fmt.Errorf("severity: unknown rule %q", rule)
		}
		s, err := scan.ParseSeverity(sev)
		if err != nil {
			return fmt.Errorf("severity %s: %w", rule, err)
		}
		c.severity[id] = s
	}
	for i, a := range c.AllowURLs {
		if err := checkAllowEntry(a); err != nil {
			return fmt.Errorf("allow_urls[%d]: %w", i, err)
		}
		c.AllowURLs[i] = strings.ToLower(a)
	}
	for i := range c.Suppress {
		s := &c.Suppress[i]
		if s.Tool == "" && s.Prompt == "" && s.Rule == "" {
			return fmt.Errorf("suppress[%d]: set tool or prompt, rule or both", i)
		}
		if s.Tool != "" && s.Prompt != "" {
			return fmt.Errorf("suppress[%d]: tool and prompt cannot be combined", i)
		}
		if s.Rule != "" {
			id, ok := ids[s.Rule]
			if !ok {
				return fmt.Errorf("suppress[%d]: unknown rule %q", i, s.Rule)
			}
			s.Rule = id
		}
	}
	return nil
}

// ruleIDs maps every rule ID and name to its ID.
func ruleIDs() map[string]string {
	m := map[string]string{}
	for _, r := range append(scan.All(), pin.Drift{}) {
		m[r.ID()] = r.ID()
		m[r.Name()] = r.ID()
	}
	return m
}

// Adjust applies severity overrides and suppressions to one finding. It is
// meant to be passed to scan.RunWith. A nil Config changes nothing.
func (c *Config) Adjust(f *scan.Finding) {
	if c == nil {
		return
	}
	if s, ok := c.severity[f.RuleID]; ok {
		f.Severity = s
	}
	for _, s := range c.Suppress {
		if s.covers(f) && (s.Rule == "" || s.Rule == f.RuleID) {
			f.Suppressed = true
			f.Justification = s.Reason
			return
		}
	}
}

// covers reports whether s applies to the tool or prompt of f. The two are
// named separately: waiving a finding in a tool must not hide one in a
// prompt that has the same name.
func (s Suppression) covers(f *scan.Finding) bool {
	switch {
	case s.Tool != "":
		return f.Kind == "" && s.Tool == f.Tool
	case s.Prompt != "":
		return f.Kind == manifest.KindPrompt && s.Prompt == f.Tool
	}
	return true
}

func checkAllowEntry(a string) error {
	if strings.Contains(a, "://") {
		u, err := url.Parse(a)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("%q is not an http(s) URL", a)
		}
		return nil
	}
	if a == "" || strings.ContainsAny(a, "/:?# ") {
		return fmt.Errorf("%q is neither a host name nor an http(s) URL prefix", a)
	}
	return nil
}

// URLAllowed reports whether raw, a URL found in a tool's text, is on the
// allowlist. Trailing sentence punctuation is ignored. Host entries match
// the host and its subdomains, so "example.com" allows
// "https://docs.example.com/x" but not "https://example.com.evil.net".
func (c *Config) URLAllowed(raw string) bool {
	if c == nil || len(c.AllowURLs) == 0 {
		return false
	}
	raw = strings.TrimRight(raw, ".,;:!?")
	lower := strings.ToLower(raw)
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	for _, a := range c.AllowURLs {
		if strings.Contains(a, "://") {
			if strings.HasPrefix(lower, a) {
				return true
			}
			continue
		}
		if host == a || strings.HasSuffix(host, "."+a) {
			return true
		}
	}
	return false
}

// Rules returns rules with TS004 replaced by a copy that honors AllowURLs.
// The input slice is not modified.
func (c *Config) Rules(rules []scan.Rule) []scan.Rule {
	if c == nil || len(c.AllowURLs) == 0 {
		return rules
	}
	out := make([]scan.Rule, len(rules))
	for i, r := range rules {
		if r.ID() == scan.Exfiltration.ID() {
			r = scan.ExfiltrationAllowing(c.URLAllowed)
		}
		out[i] = r
	}
	return out
}
