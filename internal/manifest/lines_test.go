package manifest

import (
	"strings"
	"testing"
)

const multiline = `
{
  "jsonrpc": "2.0",
  "result": {
    "nextCursor": null,
    "tools": [
      {
        "name": "add",
        "description": "Adds",
        "inputSchema": {
          "properties": {
            "a": { "type": "number",
                   "description": "left" }
          },
          "anyOf": [
            { "description": "one" },
            { "description": "two" }
          ]
        }
      },
      { "name": "sub", "annotations": {
          "readOnlyHint": true } }
    ]
  }
}`

func TestLine(t *testing.T) {
	tools, err := Parse(strings.NewReader(multiline), "x")
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		tool int
		path string
		want int
	}{
		{0, "", 7},
		{0, "name", 8},
		{0, "description", 9},
		{0, "inputSchema.properties.a.description", 13},
		{0, "inputSchema.anyOf[].description", 15}, // two candidates: the list
		{0, "definition", 7},                       // not a JSON key: the tool
		{1, "name", 21},
		{1, "annotations.readOnlyHint", 22},
	}
	for _, c := range cases {
		if got := tools[c.tool].Line(c.path); got != c.want {
			t.Errorf("tool %d Line(%q) = %d, want %d", c.tool, c.path, got, c.want)
		}
	}
}

func TestLineShapes(t *testing.T) {
	for name, input := range map[string]string{
		"array":       "[\n{\"name\":\"add\"}]",
		"tools":       "{\"tools\":[\n{\"name\":\"add\"}]}",
		"tools first": "{\"tools\":[\n{\"name\":\"add\"}],\"result\":{\"tools\":[{\"name\":\"b\"}]}}",
		"null tools":  "{\"tools\":null,\"result\":{\"tools\":[\n{\"name\":\"add\"}]}}",
		"crlf":        "[\r\n{\"name\":\"add\"}]",
	} {
		t.Run(name, func(t *testing.T) {
			tools, err := Parse(strings.NewReader(input), "x")
			if err != nil {
				t.Fatal(err)
			}
			if got := tools[0].Line("name"); tools[0].Name != "add" || got != 2 {
				t.Errorf("%s: line %d, want 2", tools[0].Name, got)
			}
		})
	}
}

func TestLineUnknown(t *testing.T) {
	if got := (Tool{Name: "live"}).Line("name"); got != 0 {
		t.Errorf("tool without a file: line %d, want 0", got)
	}
	// encoding/json accepts "TOOLS"; the index does not look for it.
	tools, err := Parse(strings.NewReader(`{"TOOLS":[{"name":"add"}]}`), "x")
	if err != nil {
		t.Fatal(err)
	}
	if got := tools[0].Line("name"); got != 0 {
		t.Errorf("line %d, want 0", got)
	}
}

func TestLineDeepNesting(t *testing.T) {
	const depth = 5000
	input := "[{\"name\":\"add\",\n\"inputSchema\":" +
		strings.Repeat(`{"items":`, depth) + `1` + strings.Repeat("}", depth) + "}]"
	tools, err := Parse(strings.NewReader(input), "x")
	if err != nil {
		t.Fatal(err)
	}
	if n := len(tools[0].lines); n > maxLineDepth+1 {
		t.Errorf("recorded %d paths, want at most %d", n, maxLineDepth+1)
	}
	if got := tools[0].Line("inputSchema" + strings.Repeat(".items", depth)); got != 2 {
		t.Errorf("line %d, want 2", got)
	}
}
