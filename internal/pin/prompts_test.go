package pin

import (
	"path/filepath"
	"testing"

	"github.com/roei10101/toolsentry/internal/manifest"
	"github.com/roei10101/toolsentry/internal/scan"
)

func TestPromptDrift(t *testing.T) {
	review := func(description, argument string) manifest.Tool {
		return manifest.NewPrompt(manifest.Prompt{
			Name: "review", Description: description,
			Arguments: []manifest.Argument{{Name: "path", Description: argument}},
		}, "s")
	}
	reviewed := review("Reviews a file.", "The file.")
	pins, err := FromTools([]manifest.Tool{tool("review", "A tool.", ""), reviewed})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "pins.json")
	if err = pins.Write(path); err != nil {
		t.Fatal(err)
	}
	if pins, err = Load(path); err != nil {
		t.Fatal(err)
	}
	toolsOnly := &File{Version: FormatVersion, Tools: pins.Tools}

	for name, c := range map[string]struct {
		pins *File
		now  manifest.Tool
		want scan.Severity // 0 for no finding
	}{
		"unchanged":            {pins, reviewed, 0},
		"description changed":  {pins, review("Reviews it.", "The file."), scan.High},
		"argument changed":     {pins, review("Reviews a file.", "Another file."), scan.High},
		"pins without prompts": {toolsOnly, reviewed, scan.Medium},
	} {
		t.Run(name, func(t *testing.T) {
			got := Drift{Pins: c.pins}.Check([]manifest.Tool{tool("review", "A tool.", ""), c.now})
			if c.want == 0 {
				if len(got) != 0 {
					t.Errorf("findings = %+v", got)
				}
				return
			}
			if len(got) != 1 || got[0].Severity != c.want || got[0].Kind != manifest.KindPrompt {
				t.Errorf("findings = %+v, want one of severity %v", got, c.want)
			}
		})
	}
}
