package config

import (
	"strings"
	"testing"

	"github.com/roei10101/toolsentry/internal/manifest"
	"github.com/roei10101/toolsentry/internal/scan"
)

func TestSuppressPrompts(t *testing.T) {
	c := mustParse(t, `{"suppress": [
		{"prompt": "review", "rule": "TS004"},
		{"tool": "deploy"},
		{"rule": "TS006"}
	]}`)
	for _, tc := range []struct {
		kind       manifest.Kind
		name, rule string
		want       bool
	}{
		{manifest.KindPrompt, "review", "TS004", true},
		{manifest.KindPrompt, "review", "TS002", false},
		{manifest.KindPrompt, "other", "TS004", false},
		{"", "review", "TS004", false}, // the tool of that name
		{"", "deploy", "TS002", true},
		{manifest.KindPrompt, "deploy", "TS002", false},
		{manifest.KindPrompt, "any", "TS006", true},
	} {
		f := scan.Finding{RuleID: tc.rule, Kind: tc.kind, Tool: tc.name}
		c.Adjust(&f)
		if f.Suppressed != tc.want {
			t.Errorf("%s %q %s: suppressed = %v, want %v", tc.kind, tc.name, tc.rule, f.Suppressed, tc.want)
		}
	}

	_, err := Parse(strings.NewReader(`{"suppress": [{"tool": "a", "prompt": "b"}]}`))
	if err == nil || !strings.Contains(err.Error(), "cannot be combined") {
		t.Errorf("tool and prompt together: err = %v", err)
	}
}
