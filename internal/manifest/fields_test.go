package manifest

import (
	"encoding/json"
	"reflect"
	"testing"
)

func TestFieldsIncludesSchemaText(t *testing.T) {
	tool := Tool{
		Name:        "read_file",
		Description: "Read a file",
		InputSchema: json.RawMessage(`{
			"type": "object",
			"description": "Arguments",
			"properties": {
				"path": {"type": "string", "description": "File path"},
				"mode": {"type": "string", "title": "Mode", "enum": ["text", "binary"]}
			}
		}`),
	}
	got := tool.Fields()
	want := []Field{
		{"name", "read_file"},
		{"description", "Read a file"},
		{"inputSchema.description", "Arguments"},
		{"inputSchema.properties.mode.title", "Mode"},
		{"inputSchema.properties.path.description", "File path"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Fields() =\n%v\nwant\n%v", got, want)
	}
}

func TestFieldsIgnoresBrokenSchema(t *testing.T) {
	tool := Tool{Name: "x", InputSchema: json.RawMessage(`{broken`)}
	if got := tool.Fields(); len(got) != 1 {
		t.Fatalf("got %v", got)
	}
}

func TestFieldsIncludesAnnotationTitle(t *testing.T) {
	tool := Tool{Name: "rm", Annotations: &Annotations{Title: "Remove <IMPORTANT>"}}
	got := tool.Fields()
	want := []Field{{"name", "rm"}, {"annotations.title", "Remove <IMPORTANT>"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Fields() = %v, want %v", got, want)
	}
}
