package scan

import (
	"fmt"
	"strings"
	"unicode"

	"github.com/roei10101/toolsentry/internal/manifest"
)

// HiddenUnicode flags characters that render as nothing (or reorder text)
// in most UIs but are still read by the model: zero-width characters,
// bidirectional controls and Unicode tag characters. Tag characters can
// smuggle a whole ASCII message, so the rule decodes and reports it.
type HiddenUnicode struct{}

// ID returns the stable rule identifier.
func (HiddenUnicode) ID() string { return "TS001" }

// Name returns the short rule name used in reports and -disable.
func (HiddenUnicode) Name() string { return "hidden-unicode" }

// Description summarizes what the rule looks for.
func (HiddenUnicode) Description() string {
	return "Invisible or bidirectional control characters in model-visible text"
}

// Check implements Rule.
func (r HiddenUnicode) Check(tools []manifest.Tool) []Finding {
	var out []Finding
	for _, t := range tools {
		for _, f := range t.Fields() {
			kinds, first, tagged := classifyHidden(f.Value)
			if len(kinds) == 0 {
				continue
			}
			msg := "contains " + strings.Join(kinds, ", ")
			ex := excerpt(stripHidden(f.Value), first, 60)
			if tagged != "" {
				msg += fmt.Sprintf("; tag characters decode to %q", tagged)
			}
			out = append(out, Finding{
				RuleID: r.ID(), Severity: High,
				Tool: t.Name, Field: f.Path, Source: t.Source, Line: t.Line(f.Path),
				Message: msg, Excerpt: ex,
			})
		}
	}
	return out
}

// classifyHidden reports which kinds of hidden characters s contains, the
// byte offset of the first one, and any ASCII text encoded as tag characters.
func classifyHidden(s string) (kinds []string, first int, tagged string) {
	seen := map[string]bool{}
	var tag strings.Builder
	first = -1
	for i, r := range s {
		kind := hiddenKind(r)
		if kind == "" {
			continue
		}
		if first < 0 {
			first = i
		}
		if !seen[kind] {
			seen[kind] = true
			kinds = append(kinds, kind)
		}
		if r >= 0xE0020 && r <= 0xE007E {
			tag.WriteRune(r - 0xE0000)
		}
	}
	return kinds, first, tag.String()
}

func hiddenKind(r rune) string {
	switch {
	case r == 0x200B || r == 0x200C || r == 0x200D || r == 0x2060 || r == 0xFEFF:
		return "zero-width characters"
	case (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) || r == 0x200E || r == 0x200F:
		return "bidirectional controls"
	case r >= 0xE0000 && r <= 0xE007F:
		return "Unicode tag characters"
	case r >= 0xFE00 && r <= 0xFE0F, r >= 0xE0100 && r <= 0xE01EF:
		return "variation selectors"
	case unicode.Is(unicode.Cf, r) && r != 0x00AD:
		return "format characters"
	}
	return ""
}

func stripHidden(s string) string {
	return strings.Map(func(r rune) rune {
		if hiddenKind(r) != "" {
			return -1
		}
		return r
	}, s)
}
