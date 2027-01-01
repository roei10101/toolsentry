package live

import (
	"bytes"
	"strings"
	"testing"

	"github.com/roei10101/toolsentry/internal/manifest"
)

const (
	initPrompts = `{"jsonrpc":"2.0","id":1,"result":{"capabilities":{"prompts":{}}}}`
	oneTool     = `{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"a"}]}}`
)

func TestListPrompts(t *testing.T) {
	for name, tools := range map[string]string{
		"next to tools":      oneTool,
		"without tools/list": `{"jsonrpc":"2.0","id":2,"error":{"code":-32601,"message":"Method not found"}}`,
	} {
		t.Run(name, func(t *testing.T) {
			list, err := listTools(script(initPrompts, tools,
				`{"jsonrpc":"2.0","id":3,"result":{"prompts":[{"name":"p","description":"P"}],"nextCursor":"n"}}`,
				`{"jsonrpc":"2.0","id":4,"result":{"prompts":[{"name":"q"}]}}`,
			), &bytes.Buffer{}, "exec:srv")
			if err != nil {
				t.Fatal(err)
			}
			if n := manifest.CountPrompts(list); n != 2 {
				t.Fatalf("%d prompts in %+v", n, list)
			}
			if p := list[len(list)-2]; p.Name != "p" || p.Description != "P" || p.Source != "exec:srv" {
				t.Errorf("first prompt = %+v", p)
			}
		})
	}
}

// Some servers never answer a method they did not announce, so asking
// anyway could turn a good scan into a timeout.
func TestPromptsAreOnlyListedIfDeclared(t *testing.T) {
	for _, capabilities := range []string{`{}`, `{"tools":{}}`, `{"prompts":null}`} {
		var out bytes.Buffer
		_, err := listTools(script(`{"jsonrpc":"2.0","id":1,"result":{"capabilities":`+capabilities+`}}`, oneTool), &out, "s")
		if err != nil {
			t.Errorf("%s: %v", capabilities, err)
		}
		if strings.Contains(out.String(), "prompts/list") {
			t.Errorf("%s: prompts/list was called", capabilities)
		}
	}
}

// Prompts that could not be listed must not pass for prompts without
// findings.
func TestListPromptsError(t *testing.T) {
	_, err := listTools(script(initPrompts, oneTool,
		`{"jsonrpc":"2.0","id":3,"error":{"code":-32603,"message":"Internal error"}}`), &bytes.Buffer{}, "s")
	if err == nil || !strings.Contains(err.Error(), "prompts/list: server error -32603") {
		t.Errorf("err = %v", err)
	}
}
