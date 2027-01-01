package manifest

// Kind tells what an entry of a tool list stands for.
type Kind string

// Kinds of entries other than tools, whose Kind is empty.
const (
	KindPrompt Kind = "prompt"
)

// Prompt is a prompt template as advertised by prompts/list. The messages
// it expands to are not part of that list: a client fetches them with
// prompts/get once the user has filled in the arguments.
type Prompt struct {
	Name        string     `json:"name"`
	Title       string     `json:"title,omitempty"`
	Description string     `json:"description,omitempty"`
	Arguments   []Argument `json:"arguments,omitempty"`
}

// Argument is one argument of a Prompt.
type Argument struct {
	Name        string `json:"name"`
	Title       string `json:"title,omitempty"`
	Description string `json:"description,omitempty"`
	Required    bool   `json:"required,omitempty"`
}

// NewPrompt wraps a prompt in a Tool, so that rules and reports handle it
// like the tools it is listed with.
func NewPrompt(p Prompt, source string) Tool {
	return Tool{
		Kind: KindPrompt, Name: p.Name, Title: p.Title, Description: p.Description,
		Arguments: p.Arguments, Source: source,
	}
}

// IsPrompt reports whether t stands for a prompt rather than for a tool.
func (t Tool) IsPrompt() bool { return t.Kind == KindPrompt }

// CountPrompts returns the number of prompts in list.
func CountPrompts(list []Tool) int {
	n := 0
	for _, t := range list {
		if t.IsPrompt() {
			n++
		}
	}
	return n
}
