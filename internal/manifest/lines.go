package manifest

import (
	"bytes"
	"encoding/json"
	"strings"
)

// maxLineDepth bounds how deep inside a tool line numbers are recorded.
// Paths get longer with every level, so an absurdly nested schema would
// otherwise cost quadratic memory. Deeper values report the line of their
// closest recorded parent.
const maxLineDepth = 64

// ambiguous marks a path that occurs more than once in a tool, such as
// the "[].description" of every entry in an anyOf list.
const ambiguous = -1

// lineIndex maps the path of each value in a tool, written like
// Field.Path, to the 1-based line it is on. The empty path is the tool.
type lineIndex map[string]int

// Line returns the 1-based line of the file on which the value at path
// (see Field.Path) starts. When the exact value cannot be located it
// returns the line of the closest enclosing value, at worst the tool
// itself. It is 0 for tools that were not read from a file.
func (t Tool) Line(path string) int {
	for {
		if n := t.lines[path]; n > 0 {
			return n
		}
		if path == "" {
			return 0
		}
		if list, ok := strings.CutSuffix(path, "[]"); ok {
			path = list
			continue
		}
		path = path[:max(strings.LastIndexByte(path, '.'), 0)]
	}
}

// documentLines locates everything Parse takes from a document: one index
// per tool and per prompt, and the line of the server instructions, or 0 if
// there are none.
type documentLines struct {
	tools, prompts []lineIndex
	instructions   int
}

// indexLines finds the lists in data the same way Parse does. Line numbers
// are a convenience on top of a document that already parsed, so on
// anything unexpected it returns what it has instead of an error.
func indexLines(data []byte) documentLines {
	w := &lineWalker{data: data, dec: json.NewDecoder(bytes.NewReader(data)), line: 1}
	w.dec.UseNumber()
	tok, _ := w.next()
	switch tok {
	case json.Delim('['):
		return documentLines{tools: w.list()}
	case json.Delim('{'):
		return w.document()
	}
	return documentLines{}
}

// lineWalker reads JSON tokens and keeps track of the line each one
// starts on.
type lineWalker struct {
	data []byte
	dec  *json.Decoder
	pos  int // everything before pos is counted in line
	line int
}

// next returns the next token and its line, or a nil token at the end of
// the input. A JSON null is also a nil token; callers bound their loops
// with dec.More, so the two are never confused.
func (w *lineWalker) next() (json.Token, int) {
	start := int(w.dec.InputOffset())
	for start < len(w.data) && strings.IndexByte(" \t\r\n,:", w.data[start]) >= 0 {
		start++
	}
	w.line += bytes.Count(w.data[w.pos:start], []byte("\n"))
	w.pos = start
	tok, err := w.dec.Token()
	if err != nil {
		return nil, w.line
	}
	return tok, w.line
}

// document reads the members of the top-level object. What is found there
// wins over the same key inside "result", as in Parse.
func (w *lineWalker) document() documentLines {
	var nested documentLines
	top := w.members(func(key, tok json.Token) bool {
		if key != "result" || tok != json.Delim('{') {
			return false
		}
		nested = w.members(nil)
		return true
	})
	if top.tools == nil {
		top.tools = nested.tools
	}
	if top.prompts == nil {
		top.prompts = nested.prompts
	}
	if top.instructions == 0 {
		top.instructions = nested.instructions
	}
	return top
}

// members reads the rest of an object whose opening brace was consumed.
// A non-nil other is offered the members that are not part of
// documentLines, and returns whether it read the value.
func (w *lineWalker) members(other func(key, tok json.Token) bool) documentLines {
	var out documentLines
	for w.dec.More() {
		key, _ := w.next()
		tok, line := w.next()
		switch {
		case key == "tools" && tok == json.Delim('['):
			out.tools = w.list()
		case key == "prompts" && tok == json.Delim('['):
			out.prompts = w.list()
		case key == "instructions" && isText(tok):
			out.instructions = line
		case other != nil && other(key, tok):
		default:
			w.value(tok, line, "", maxLineDepth, nil)
		}
	}
	w.next() // closing brace
	return out
}

// isText reports whether tok is a non-empty string.
func isText(tok json.Token) bool {
	s, ok := tok.(string)
	return ok && s != ""
}

// list reads the rest of a list of tools or prompts whose opening bracket was consumed.
func (w *lineWalker) list() []lineIndex {
	out := []lineIndex{}
	for w.dec.More() {
		tok, line := w.next()
		idx := lineIndex{}
		w.value(tok, line, "", 0, idx)
		out = append(out, idx)
	}
	w.next() // closing bracket
	return out
}

// value records the value that starts with tok at path and reads the rest
// of it. With a nil idx it only skips.
func (w *lineWalker) value(tok json.Token, line int, path string, depth int, idx lineIndex) {
	record := idx != nil && depth < maxLineDepth
	if record {
		if _, seen := idx[path]; seen {
			line = ambiguous
		}
		idx[path] = line
	}
	switch tok {
	case json.Delim('{'):
		for w.dec.More() {
			key, _ := w.next()
			child := ""
			if name, ok := key.(string); ok && record {
				child = strings.TrimPrefix(path+"."+name, ".")
			}
			// The line is taken from the value, which is where the text is.
			v, n := w.next()
			w.value(v, n, child, depth+1, idx)
		}
	case json.Delim('['):
		for w.dec.More() {
			v, n := w.next()
			w.value(v, n, path+"[]", depth+1, idx)
		}
	default:
		return
	}
	w.next() // closing bracket or brace
}
