// Package clientconfig reads the server list out of an MCP client's
// configuration, such as mcp.json, so that everything a client would load
// can be scanned in one run.
package clientconfig

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strings"
)

// Server is one configured server with its variables still unexpanded. It
// has either a Command (stdio) or a URL (HTTP).
type Server struct {
	Name     string            `json:"-"`
	Type     string            `json:"type"`
	Command  string            `json:"command"`
	Args     []string          `json:"args"`
	Env      map[string]string `json:"env"`
	Dir      string            `json:"cwd"`
	URL      string            `json:"url"`
	Headers  map[string]string `json:"headers"`
	Disabled bool              `json:"disabled"`
}

// Load reads the servers in the file at path, sorted by name.
func Load(path string) ([]Server, error) {
	data, err := os.ReadFile(path) //nolint:gosec // reading the file the user named is the point
	if err != nil {
		return nil, err
	}
	servers, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return servers, nil
}

// Parse reads the servers from data. Most clients list them under
// "mcpServers"; VS Code uses "servers". Other keys are ignored, since the
// same file may hold unrelated client settings.
func Parse(data []byte) ([]Server, error) {
	var doc struct {
		MCPServers map[string]Server `json:"mcpServers"`
		Servers    map[string]Server `json:"servers"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("parse client config: %w", err)
	}
	byName := doc.MCPServers
	if byName == nil {
		byName = doc.Servers
	}
	if len(byName) == 0 {
		return nil, errors.New(`no servers under "mcpServers" or "servers"`)
	}
	out := make([]Server, 0, len(byName))
	for name, s := range byName {
		s.Name = name
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// Check reports why a server cannot be scanned, or nil.
func (s Server) Check() error {
	switch s.Type {
	case "", "stdio", "http", "streamable-http", "streamableHttp":
	case "sse":
		return errors.New("the HTTP+SSE transport is not supported")
	default:
		return fmt.Errorf("unknown type %q", s.Type)
	}
	switch {
	case s.Command == "" && s.URL == "":
		return errors.New("has neither a command nor a url")
	case s.Command != "" && s.URL != "":
		return errors.New("has both a command and a url")
	case s.Command == "" && s.Type == "stdio":
		return errors.New(`type "stdio" needs a command`)
	case s.URL == "" && s.Type != "" && s.Type != "stdio":
		return fmt.Errorf("type %q needs a url", s.Type)
	}
	return nil
}

// Environ returns Env as sorted KEY=value entries.
func (s Server) Environ() []string {
	out := make([]string, 0, len(s.Env))
	for k, v := range s.Env {
		out = append(out, k+"="+v)
	}
	sort.Strings(out)
	return out
}

// Header returns Headers as an http.Header.
func (s Server) Header() http.Header {
	h := http.Header{}
	for k, v := range s.Headers {
		h.Set(k, v)
	}
	return h
}

// variable matches ${NAME}, ${NAME:-default}, ${env:NAME} and the
// placeholders of a client, such as ${input:token} or ${workspaceFolder}.
var variable = regexp.MustCompile(`\$\{([^}]*)\}`)

// Expand returns a copy of s with the environment variables in its command,
// arguments, environment, directory, URL and headers replaced. A variable
// that lookup does not know and that has no default is an error: a server
// started with a literal "${TOKEN}" would fail in a more confusing way.
func (s Server) Expand(lookup func(string) (string, bool)) (Server, error) {
	var missing []string
	expand := func(v string) string {
		return variable.ReplaceAllStringFunc(v, func(ref string) string {
			name, fallback, hasDefault := strings.Cut(ref[2:len(ref)-1], ":-")
			if value, ok := lookup(strings.TrimPrefix(name, "env:")); ok {
				return value
			}
			if !hasDefault {
				missing = append(missing, ref)
			}
			return fallback
		})
	}
	expandMap := func(m map[string]string) map[string]string {
		out := make(map[string]string, len(m))
		for k, v := range m {
			out[k] = expand(v)
		}
		return out
	}

	s.Command, s.Dir, s.URL = expand(s.Command), expand(s.Dir), expand(s.URL)
	args := make([]string, len(s.Args))
	for i, a := range s.Args {
		args[i] = expand(a)
	}
	s.Args, s.Env, s.Headers = args, expandMap(s.Env), expandMap(s.Headers)
	if len(missing) > 0 {
		sort.Strings(missing)
		return Server{}, fmt.Errorf("cannot resolve %s", strings.Join(missing, ", "))
	}
	return s, nil
}
