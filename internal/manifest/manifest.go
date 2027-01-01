// Package manifest loads MCP tool definitions from the JSON shapes that
// servers and clients commonly produce.
package manifest

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// Tool is a single tool definition as advertised by an MCP server.
type Tool struct {
	Name        string          `json:"name"`
	Title       string          `json:"title,omitempty"`
	Description string          `json:"description"`
	InputSchema json.RawMessage `json:"inputSchema,omitempty"`
	Annotations *Annotations    `json:"annotations,omitempty"`

	// Kind is empty for a tool. Like the fields below it is never read from
	// a tool definition, so a tool cannot pass itself off as something else.
	Kind Kind `json:"-"`

	// Arguments is only set on prompts; see NewPrompt.
	Arguments []Argument `json:"-"`

	// Instructions is only set on the entry NewInstructions returns.
	Instructions string `json:"-"`

	// Source is the file (or "-" for stdin) the tool was loaded from.
	Source string `json:"-"`

	// lines locates the tool's values in Source; see Line.
	lines lineIndex
}

// Annotations are the behaviour hints a server attaches to a tool. Clients
// use them to decide what to show or auto-approve, but the server writes
// them, so they are claims to check rather than facts. A nil hint was not
// set; the spec defaults differ per hint.
type Annotations struct {
	Title           string `json:"title,omitempty"`
	ReadOnlyHint    *bool  `json:"readOnlyHint,omitempty"`
	DestructiveHint *bool  `json:"destructiveHint,omitempty"`
	IdempotentHint  *bool  `json:"idempotentHint,omitempty"`
	OpenWorldHint   *bool  `json:"openWorldHint,omitempty"`
}

// InstructionsName is the Name of the entry that holds a server's
// instructions.
const InstructionsName = "(server instructions)"

// NewInstructions wraps the instructions a server returns from initialize
// in a Tool, so that rules and reports handle them like any other text the
// server puts in front of the model. Clients typically add them to the
// system prompt, where they apply even if none of the tools is called.
func NewInstructions(text, source string) Tool {
	return Tool{Name: InstructionsName, Instructions: text, Source: source}
}

// IsInstructions reports whether t stands for a server's instructions
// rather than for a tool.
func (t Tool) IsInstructions() bool { return t.Instructions != "" }

// CountTools returns the number of actual tools in list.
func CountTools(list []Tool) int {
	n := 0
	for _, t := range list {
		if !t.IsInstructions() && !t.IsPrompt() {
			n++
		}
	}
	return n
}

// ErrNoTools is returned when the input parses but holds no tools, prompts
// or server instructions.
var ErrNoTools = errors.New("no tool definitions found")

// Parse reads tool definitions from r. It accepts:
//
//   - a bare JSON array of tools
//   - an object with a "tools" array (a tools/list result)
//   - a JSON-RPC response whose "result" holds a "tools" array
//
// Either object may hold a "prompts" array, a prompts/list result, instead
// of the tools or next to them. Prompts come last in the list.
//
// Either object may also hold the "instructions" string of an initialize
// result, with or without tools. It becomes the first entry of the list.
func Parse(r io.Reader, source string) ([]Tool, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", source, err)
	}
	raw := data // untrimmed, so line numbers count from the top of the file
	data = bytes.TrimSpace(data)
	if len(data) == 0 {
		return nil, fmt.Errorf("%s: %w", source, ErrNoTools)
	}

	var tools []Tool
	var prompts []Prompt
	var instructions string
	switch data[0] {
	case '[':
		if err := json.Unmarshal(data, &tools); err != nil {
			return nil, fmt.Errorf("parse %s: %w", source, err)
		}
	case '{':
		var doc struct {
			Tools        []Tool          `json:"tools"`
			Prompts      json.RawMessage `json:"prompts"`
			Instructions any             `json:"instructions"`
			Result       *struct {
				Tools        []Tool          `json:"tools"`
				Prompts      json.RawMessage `json:"prompts"`
				Instructions any             `json:"instructions"`
			} `json:"result"`
		}
		if err := json.Unmarshal(data, &doc); err != nil {
			return nil, fmt.Errorf("parse %s: %w", source, err)
		}
		tools = doc.Tools
		if tools == nil && doc.Result != nil {
			tools = doc.Result.Tools
		}
		rawPrompts := doc.Prompts
		if !isList(rawPrompts) && doc.Result != nil {
			rawPrompts = doc.Result.Prompts
		}
		if isList(rawPrompts) {
			if err := json.Unmarshal(rawPrompts, &prompts); err != nil {
				return nil, fmt.Errorf("parse %s: %w", source, err)
			}
		}
		// Anything but a string is some other document's key, not an error.
		instructions, _ = doc.Instructions.(string)
		if instructions == "" && doc.Result != nil {
			instructions, _ = doc.Result.Instructions.(string)
		}
	default:
		return nil, fmt.Errorf("parse %s: expected a JSON object or array", source)
	}

	if len(tools) == 0 && len(prompts) == 0 && instructions == "" {
		return nil, fmt.Errorf("%s: %w", source, ErrNoTools)
	}
	lines := indexLines(raw)
	for i := range tools {
		tools[i].Source = source
		// The counts differ only for documents with repeated or oddly
		// cased keys; no line is better than one from another tool.
		if len(lines.tools) == len(tools) {
			tools[i].lines = lines.tools[i]
		}
	}
	for i, p := range prompts {
		entry := NewPrompt(p, source)
		if len(lines.prompts) == len(prompts) {
			entry.lines = lines.prompts[i]
		}
		tools = append(tools, entry)
	}
	if instructions != "" {
		entry := NewInstructions(instructions, source)
		entry.lines = lineIndex{"": lines.instructions}
		tools = append([]Tool{entry}, tools...)
	}
	return tools, nil
}

// isList reports whether raw is a JSON array. "prompts" can also be some
// other document's key, and then its value is none of Parse's business.
func isList(raw json.RawMessage) bool { return len(raw) > 0 && raw[0] == '[' }
