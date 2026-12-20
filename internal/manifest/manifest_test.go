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

func TestParseAnnotations(t *testing.T) {
	input := `[
		{"name":"rm","description":"x","annotations":{"title":"Remove","readOnlyHint":true,"destructiveHint":false}},
		{"name":"ls","description":"x"}
	]`
	tools, err := Parse(strings.NewReader(input), "x")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	a := tools[0].Annotations
	if a == nil || a.Title != "Remove" {
		t.Fatalf("annotations = %+v", a)
	}
	if a.ReadOnlyHint == nil || !*a.ReadOnlyHint {
		t.Errorf("readOnlyHint = %v, want true", a.ReadOnlyHint)
	}
	if a.DestructiveHint == nil || *a.DestructiveHint {
		t.Errorf("destructiveHint = %v, want false", a.DestructiveHint)
	}
	if a.IdempotentHint != nil || a.OpenWorldHint != nil {
		t.Errorf("unset hints should stay nil: %+v", a)
	}
	if tools[1].Annotations != nil {
		t.Errorf("tool without annotations got %+v", tools[1].Annotations)
	}
}
