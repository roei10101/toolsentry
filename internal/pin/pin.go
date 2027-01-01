// Package pin records a fingerprint of every tool definition a scan saw, so
// a later scan can tell when a server changed a tool after it was reviewed.
//
// A server that ships an innocent description, waits until clients have
// approved it and then swaps in a poisoned one (a "rug pull") passes every
// content rule on the first scan. Comparing against pins catches the swap
// itself, whatever the new text says.
package pin

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"

	"github.com/roei10101/toolsentry/internal/manifest"
)

// FormatVersion is written into every pin file. Load refuses other
// versions so a change to the hashing scheme can never pass silently.
const FormatVersion = 1

// File is the on-disk pin file: tool name to fingerprint, the same for
// prompts, and the fingerprints of the server instructions seen in the same scan.
// Instructions have no name to key them by, so they are a set.
type File struct {
	Version      int               `json:"version"`
	Tools        map[string]string `json:"tools"`
	Prompts      map[string]string `json:"prompts,omitempty"`
	Instructions []string          `json:"instructions,omitempty"`
}

// hashInstructions fingerprints the text of a server's instructions.
func hashInstructions(text string) string {
	sum := sha256.Sum256([]byte(text))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// Hash fingerprints the parts of a tool the model or the client acts on:
// name, title, description, input schema and annotations. The schema is
// decoded and re-encoded so that key order and whitespace do not count as
// a change.
//
// Annotations are left out of the hashed object when the tool has none, so
// pins written before they were hashed stay valid for such tools. A server
// that later adds readOnlyHint to get a tool auto-approved changes the hash.
//
// A prompt is hashed as everything prompts/list says about it.
func Hash(t manifest.Tool) (string, error) {
	if t.IsPrompt() {
		return hashPrompt(t)
	}
	var schema any
	if len(bytes.TrimSpace(t.InputSchema)) > 0 {
		if err := json.Unmarshal(t.InputSchema, &schema); err != nil {
			return "", fmt.Errorf("tool %q: input schema: %w", t.Name, err)
		}
	}
	annotations := t.Annotations
	if annotations != nil && *annotations == (manifest.Annotations{}) {
		annotations = nil
	}
	canonical, err := json.Marshal(struct {
		Name        string                `json:"name"`
		Title       string                `json:"title"`
		Description string                `json:"description"`
		InputSchema any                   `json:"inputSchema"`
		Annotations *manifest.Annotations `json:"annotations,omitempty"`
	}{t.Name, t.Title, t.Description, schema, annotations})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canonical)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// hashPrompt fingerprints everything prompts/list says about a prompt.
func hashPrompt(t manifest.Tool) (string, error) {
	canonical, err := json.Marshal(manifest.Prompt{
		Name: t.Name, Title: t.Title, Description: t.Description, Arguments: t.Arguments,
	})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canonical)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// FromTools pins every tool and prompt. Both are keyed by name, which is what a
// client uses to ask for them; if two sources define the same name the first
// one wins (TS005 reports the duplicate itself).
func FromTools(tools []manifest.Tool) (*File, error) {
	f := &File{Version: FormatVersion, Tools: make(map[string]string, len(tools))}
	for _, t := range tools {
		if t.IsInstructions() {
			f.Instructions = append(f.Instructions, hashInstructions(t.Instructions))
			continue
		}
		pins := f.Tools
		if t.IsPrompt() {
			if f.Prompts == nil {
				f.Prompts = map[string]string{}
			}
			pins = f.Prompts
		}
		if _, seen := pins[t.Name]; seen {
			continue
		}
		h, err := Hash(t)
		if err != nil {
			return nil, err
		}
		pins[t.Name] = h
	}
	sort.Strings(f.Instructions)
	return f, nil
}

// Write saves f as indented JSON with sorted keys, so pin files diff well
// in code review.
func (f *File) Write(path string) error {
	data, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644) //nolint:gosec // pin files are meant to be committed
}

// Load reads a pin file written by Write.
func Load(path string) (*File, error) {
	data, err := os.ReadFile(path) //nolint:gosec // reading the file the user named is the point
	if err != nil {
		return nil, err
	}
	var f File
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if f.Version != FormatVersion {
		return nil, fmt.Errorf("%s: unsupported pin file version %d (want %d)", path, f.Version, FormatVersion)
	}
	if f.Tools == nil {
		return nil, fmt.Errorf("%s: %w", path, errNoTools)
	}
	return &f, nil
}

var errNoTools = errors.New(`missing "tools" object`)

// Names returns the pinned tool names in sorted order.
func (f *File) Names() []string {
	names := make([]string, 0, len(f.Tools))
	for n := range f.Tools {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}
