// Package config loads the optional .toolsentry.json file that tunes a scan
// for one project: per-rule severity overrides and suppressions for
// specific tools.
//
// The format is JSON so toolsentry keeps its zero-dependency build:
//
//	{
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
	"os"
	"path/filepath"

	"github.com/roei10101/toolsentry/internal/scan"
)

// FileName is the config file looked up in the working directory.
const FileName = ".toolsentry.json"

// Suppression waives findings for one tool, one rule, or one rule in one
// tool. At least one of Tool and Rule must be set.
type Suppression struct {
	Tool   string `json:"tool,omitempty"`
	Rule   string `json:"rule,omitempty"`
	Reason string `json:"reason,omitempty"`
}

// Config is a parsed and validated config file.
type Config struct {
	Severity map[string]string `json:"severity,omitempty"`
	Suppress []Suppression     `json:"suppress,omitempty"`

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
	for i := range c.Suppress {
		s := &c.Suppress[i]
		if s.Tool == "" && s.Rule == "" {
			return fmt.Errorf("suppress[%d]: set tool, rule or both", i)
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
	for _, r := range scan.All() {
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
		if (s.Tool == "" || s.Tool == f.Tool) && (s.Rule == "" || s.Rule == f.RuleID) {
			f.Suppressed = true
			f.Justification = s.Reason
			return
		}
	}
}
