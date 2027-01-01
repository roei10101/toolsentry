package manifest

import (
	"encoding/json"
	"sort"
)

// Field is a piece of free text attached to a tool that a model will read.
type Field struct {
	// Path locates the text inside the tool, e.g. "description" or
	// "inputSchema.properties.path.description".
	Path  string
	Value string
}

// Fields returns every model-visible string of a tool: its name, title,
// description, the title in its annotations, and the titles and
// descriptions nested in its input schema.
// A prompt has the titles and descriptions of its arguments instead of a
// schema. Server instructions have that one text and nothing else.
// The order is stable so reports are reproducible.
func (t Tool) Fields() []Field {
	if t.IsInstructions() {
		return []Field{{Path: "instructions", Value: t.Instructions}}
	}
	fields := []Field{{Path: "name", Value: t.Name}}
	if t.Title != "" {
		fields = append(fields, Field{Path: "title", Value: t.Title})
	}
	if t.Description != "" {
		fields = append(fields, Field{Path: "description", Value: t.Description})
	}
	if t.Annotations != nil && t.Annotations.Title != "" {
		fields = append(fields, Field{Path: "annotations.title", Value: t.Annotations.Title})
	}
	for _, a := range t.Arguments {
		if a.Title != "" {
			fields = append(fields, Field{Path: "arguments[].title", Value: a.Title})
		}
		if a.Description != "" {
			fields = append(fields, Field{Path: "arguments[].description", Value: a.Description})
		}
	}
	if len(t.InputSchema) > 0 {
		var schema any
		if err := json.Unmarshal(t.InputSchema, &schema); err == nil {
			fields = walkSchema(schema, "inputSchema", fields)
		}
	}
	return fields
}

// textKeys are the schema keywords whose values are shown to the model.
var textKeys = map[string]bool{"title": true, "description": true}

func walkSchema(node any, path string, out []Field) []Field {
	switch v := node.(type) {
	case map[string]any:
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			child := path + "." + k
			if s, ok := v[k].(string); ok && textKeys[k] {
				out = append(out, Field{Path: child, Value: s})
				continue
			}
			out = walkSchema(v[k], child, out)
		}
	case []any:
		for _, item := range v {
			out = walkSchema(item, path+"[]", out)
		}
	}
	return out
}
