package clientconfig

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	for name, src := range map[string]string{
		"mcpServers": `{"theme":"dark","mcpServers":{"web":{"type":"http","url":"https://x/mcp"},"files":{"command":"npx","args":["-y","fs"],"disabled":true}}}`,
		"VS Code":    `{"inputs":[],"servers":{"web":{"type":"http","url":"https://x/mcp"},"files":{"command":"npx","args":["-y","fs"],"disabled":true}}}`,
	} {
		got, err := Parse([]byte(src))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		want := []Server{
			{Name: "files", Command: "npx", Args: []string{"-y", "fs"}, Disabled: true},
			{Name: "web", Type: "http", URL: "https://x/mcp"},
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: got %+v", name, got)
		}
	}
}

func TestLoadErrorsNameTheFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mcp.json")
	for _, src := range []string{`{`, `{"tools":[]}`, `{"mcpServers":{}}`, `{"mcpServers":{"a":{"args":"x"}}}`} {
		if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path); err == nil || !strings.Contains(err.Error(), path) {
			t.Errorf("%s: err = %v", src, err)
		}
	}
	if _, err := Load(path + ".missing"); err == nil {
		t.Error("missing file: want an error")
	}
}

func TestCheck(t *testing.T) {
	for _, tc := range []struct {
		s    Server
		want string
	}{
		{Server{Command: "npx"}, ""},
		{Server{Type: "stdio", Command: "npx"}, ""},
		{Server{URL: "https://x"}, ""},
		{Server{Type: "streamable-http", URL: "https://x"}, ""},
		{Server{Type: "sse", URL: "https://x/sse"}, ""},
		{Server{Type: "sse", Command: "x"}, "needs a url"},
		{Server{Type: "ws", URL: "wss://x"}, "unknown type"},
		{Server{}, "neither"},
		{Server{Command: "npx", URL: "https://x"}, "both"},
		{Server{Type: "stdio", URL: "https://x"}, "needs a command"},
		{Server{Type: "http", Command: "npx"}, "needs a url"},
	} {
		err := tc.s.Check()
		if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("%+v: err = %v, want %q", tc.s, err, tc.want)
		}
	}
}

func TestExpand(t *testing.T) {
	env := map[string]string{"TOKEN": "t0k", "EMPTY": ""}
	lookup := func(k string) (string, bool) { v, ok := env[k]; return v, ok }

	in := Server{
		Command: "${BIN:-npx}",
		Args:    []string{"--key=${TOKEN}", "$HOME", "${EMPTY}"},
		Env:     map[string]string{"B": "${env:TOKEN}", "A": "1"},
		Dir:     "${DIR:-}",
		URL:     "https://x/${TOKEN}",
		Headers: map[string]string{"Authorization": "Bearer ${TOKEN}"},
	}
	got, err := in.Expand(lookup)
	if err != nil {
		t.Fatal(err)
	}
	if got.Command != "npx" || got.Dir != "" || got.URL != "https://x/t0k" {
		t.Errorf("got %+v", got)
	}
	if want := []string{"--key=t0k", "$HOME", ""}; !reflect.DeepEqual(got.Args, want) {
		t.Errorf("args = %q, want %q", got.Args, want)
	}
	if want := []string{"A=1", "B=t0k"}; !reflect.DeepEqual(got.Environ(), want) {
		t.Errorf("env = %q, want %q", got.Environ(), want)
	}
	if h := got.Header().Get("Authorization"); h != "Bearer t0k" {
		t.Errorf("header = %q", h)
	}
	if in.Args[0] != "--key=${TOKEN}" {
		t.Error("Expand changed its receiver's arguments")
	}

	_, err = Server{Args: []string{"${input:key}", "${MISSING}"}}.Expand(lookup)
	if err == nil || !strings.Contains(err.Error(), "${MISSING}, ${input:key}") {
		t.Errorf("err = %v, want both placeholders", err)
	}
}
