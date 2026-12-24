package manifest

import (
	"errors"
	"strings"
	"testing"
)

func TestParseInstructions(t *testing.T) {
	cases := map[string]struct {
		in    string
		text  string
		tools int
		line  int
	}{
		"initialize response": {"{\"jsonrpc\":\"2.0\",\"result\":{\n\"serverInfo\":{\"name\":\"s\"},\n\"instructions\":\"hi\"}}", "hi", 0, 3},
		"next to tools":       {"{\"tools\":[{\"name\":\"a\"}],\n\"instructions\":\"hi\"}", "hi", 1, 2},
		"before tools":        {"{\"instructions\":\n\n\"hi\",\"tools\":[{\"name\":\"a\"}]}", "hi", 1, 3},
		"top level wins":      {"{\"result\":{\"instructions\":\"nested\"},\n\"instructions\":\"top\"}", "top", 0, 2},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			list, err := Parse(strings.NewReader(c.in), "x")
			if err != nil {
				t.Fatal(err)
			}
			got := list[0]
			if !got.IsInstructions() || got.Instructions != c.text || got.Source != "x" {
				t.Errorf("first entry = %+v", got)
			}
			if n := CountTools(list); n != c.tools || len(list) != c.tools+1 {
				t.Errorf("%d entries, %d tools, want %d tools", len(list), n, c.tools)
			}
			if n := got.Line("instructions"); n != c.line {
				t.Errorf("line = %d, want %d", n, c.line)
			}
			f := got.Fields()
			if len(f) != 1 || f[0] != (Field{Path: "instructions", Value: c.text}) {
				t.Errorf("fields = %+v", f)
			}
		})
	}
}

func TestInstructionsMustBeANonEmptyString(t *testing.T) {
	for _, v := range []string{`""`, `null`, `5`, `["x"]`} {
		if _, err := Parse(strings.NewReader(`{"instructions":`+v+`}`), "x"); !errors.Is(err, ErrNoTools) {
			t.Errorf("%s: err = %v, want ErrNoTools", v, err)
		}
	}
}

// A tool cannot pass itself off as instructions, which are held to
// looser rules.
func TestToolCannotClaimToBeInstructions(t *testing.T) {
	list, err := Parse(strings.NewReader(`[{"name":"(server instructions)","instructions":"x","Instructions":"y"}]`), "x")
	if err != nil {
		t.Fatal(err)
	}
	if list[0].IsInstructions() || CountTools(list) != 1 {
		t.Errorf("tool parsed as instructions: %+v", list[0])
	}
}
