package manifest

import (
	"slices"
	"strings"
	"testing"
)

func TestParsePrompts(t *testing.T) {
	const prompt = `{"name":"review","title":"Review","description":"Reviews a file.",
"arguments":[{"name":"path","description":"File to review.","required":true}]}`
	cases := map[string]struct {
		in             string
		tools, prompts int
		line           int // of the description
	}{
		"prompts/list result": {`{"prompts":[` + prompt + `]}`, 0, 1, 1},
		"JSON-RPC response":   {"{\"jsonrpc\":\"2.0\",\"id\":3,\"result\":{\n\"prompts\":[\n" + prompt + `]}}`, 0, 1, 3},
		"next to tools":       {"{\"prompts\":[" + prompt + "],\n\"tools\":[{\"name\":\"a\"}]}", 1, 1, 1},
		"top level wins":      {"{\"result\":{\"prompts\":[{\"name\":\"x\"},{\"name\":\"y\"}]},\n\"prompts\":[" + prompt + "]}", 0, 1, 2},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			list, err := Parse(strings.NewReader(c.in), "f.json")
			if err != nil {
				t.Fatal(err)
			}
			if CountTools(list) != c.tools || CountPrompts(list) != c.prompts {
				t.Fatalf("%d tools, %d prompts in %+v", CountTools(list), CountPrompts(list), list)
			}
			p := list[len(list)-1]
			if !p.IsPrompt() || p.Name != "review" || p.Source != "f.json" {
				t.Errorf("prompt = %+v", p)
			}
			if n := p.Line("description"); n != c.line {
				t.Errorf("description on line %d, want %d", n, c.line)
			}
			if n := p.Line("arguments[].description"); n != c.line+1 {
				t.Errorf("argument on line %d, want %d", n, c.line+1)
			}
			want := []Field{
				{"name", "review"}, {"title", "Review"}, {"description", "Reviews a file."},
				{"arguments[].description", "File to review."},
			}
			if got := p.Fields(); !slices.Equal(got, want) {
				t.Errorf("fields = %+v", got)
			}
		})
	}
}

// "prompts" is a common key. Only a list can be a prompts/list result, and
// a list that is not one is an error rather than something left unscanned.
func TestParseOtherPromptsKeys(t *testing.T) {
	list, err := Parse(strings.NewReader(`{"prompts":{"dir":"x"},"tools":[{"name":"a"}]}`), "x")
	if err != nil || len(list) != 1 {
		t.Errorf("object: list = %+v, err = %v", list, err)
	}
	if _, err := Parse(strings.NewReader(`{"prompts":["x"],"tools":[{"name":"a"}]}`), "x"); err == nil {
		t.Error("a list of strings was accepted")
	}
}

func TestToolCannotClaimToBeAPrompt(t *testing.T) {
	list, err := Parse(strings.NewReader(`[{"name":"a","kind":"prompt","Kind":"prompt","arguments":[{"name":"x"}]}]`), "x")
	if err != nil {
		t.Fatal(err)
	}
	if list[0].IsPrompt() || list[0].Arguments != nil {
		t.Errorf("tool parsed as a prompt: %+v", list[0])
	}
}
