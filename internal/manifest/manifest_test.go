package manifest

import (
	"errors"
	"strings"
	"testing"
)

func TestParseShapes(t *testing.T) {
	cases := map[string]string{
		"array":   `[{"name":"add","description":"Add two numbers"}]`,
		"tools":   `{"tools":[{"name":"add","description":"Add two numbers"}]}`,
		"jsonrpc": `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"add","description":"Add two numbers"}]}}`,
		"padded":  "\n\n  [{\"name\":\"add\",\"description\":\"Add two numbers\"}]  \n",
	}
	for name, input := range cases {
		t.Run(name, func(t *testing.T) {
			tools, err := Parse(strings.NewReader(input), "test.json")
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			if len(tools) != 1 || tools[0].Name != "add" {
				t.Fatalf("got %+v", tools)
			}
			if tools[0].Source != "test.json" {
				t.Errorf("source = %q", tools[0].Source)
			}
		})
	}
}

func TestParseEmpty(t *testing.T) {
	for _, input := range []string{"", "[]", `{"tools":[]}`, `{"result":{}}`} {
		_, err := Parse(strings.NewReader(input), "x")
		if !errors.Is(err, ErrNoTools) {
			t.Errorf("Parse(%q) err = %v, want ErrNoTools", input, err)
		}
	}
}

func TestParseInvalid(t *testing.T) {
	for _, input := range []string{"nope", `{"tools":`, `"string"`} {
		if _, err := Parse(strings.NewReader(input), "x"); err == nil {
			t.Errorf("Parse(%q) succeeded, want error", input)
		}
	}
}
