package scan

import (
	"fmt"
	"regexp"
	"strings"
	"unicode"

	"github.com/roei10101/toolsentry/internal/manifest"
)

// Shadowing flags tools that try to influence other tools: duplicate names
// across servers (the client may pick the wrong one), names that only look
// the same as another tool's, and descriptions that name another tool,
// which is how a malicious server rewrites the behaviour of a trusted one
// without ever being called.
type Shadowing struct{}

// ID returns the stable rule identifier.
func (Shadowing) ID() string { return "TS005" }

// Name returns the short rule name used in reports and -disable.
func (Shadowing) Name() string { return "tool-shadowing" }

// Description summarizes what the rule looks for.
func (Shadowing) Description() string {
	return "Duplicate or look-alike tool names and descriptions that reference other tools"
}

// Check implements Rule.
func (r Shadowing) Check(all []manifest.Tool) []Finding {
	var out []Finding

	// Instructions have no name that could collide with a tool's, and a
	// prompt is not called by the model; only their text is checked.
	var tools, others []manifest.Tool
	for _, t := range all {
		if t.IsInstructions() || t.IsPrompt() {
			others = append(others, t)
		} else {
			tools = append(tools, t)
		}
	}

	bySource := map[string][]string{}
	for _, t := range tools {
		key := strings.ToLower(t.Name)
		bySource[key] = append(bySource[key], t.Source)
	}
	reported := map[string]bool{}
	for _, t := range tools {
		key := strings.ToLower(t.Name)
		if len(bySource[key]) < 2 || reported[key] {
			continue
		}
		reported[key] = true
		out = append(out, Finding{
			RuleID: r.ID(), Severity: High,
			Tool: t.Name, Field: "name", Source: t.Source, Line: t.Line("name"),
			Message: fmt.Sprintf("tool name is defined %d times (%s)", len(bySource[key]), strings.Join(bySource[key], ", ")),
		})
	}

	alike := r.lookAlikes(tools)
	out = append(out, alike...)
	out = append(out, r.mixedScripts(tools, alike)...)

	// Compile each name's pattern and walk each tool's fields once up
	// front. Doing either inside the pair loop made a few hundred tools
	// take seconds: n² regexp compiles and n² schema decodes.
	patterns := namePatterns(tools)
	fields := make([][]manifest.Field, len(tools))
	folded := make([][]string, len(tools))
	names := make([]string, len(tools))
	for i, t := range tools {
		fields[i] = t.Fields()
		folded[i] = make([]string, len(fields[i]))
		for k, f := range fields[i] {
			folded[i][k] = foldCase(f.Value)
		}
		names[i] = foldCase(t.Name)
	}

	for i, t := range tools {
		for j, other := range tools {
			re := patterns[j]
			if re == nil || other.Name == t.Name {
				continue
			}
			for k, f := range fields[i] {
				// The substring test is a cheap necessary condition for
				// the pattern; it keeps the regexp off almost every pair.
				if f.Path == "name" || !strings.Contains(folded[i][k], names[j]) {
					continue
				}
				loc := re.FindStringIndex(f.Value)
				if loc == nil {
					continue
				}
				out = append(out, Finding{
					RuleID: r.ID(), Severity: Medium,
					Tool: t.Name, Field: f.Path, Source: t.Source, Line: t.Line(f.Path),
					Message: fmt.Sprintf("references another tool %q", other.Name),
					Excerpt: excerpt(f.Value, loc[0], 80),
				})
				break
			}
		}
	}
	return append(out, r.crossServer(others, tools, patterns)...)
}

// crossServer reports server instructions and prompts that name a tool of
// another server. Explaining how to use the server's own tools is what they
// are for, so a name the server also defines itself is not reported.
func (r Shadowing) crossServer(list, tools []manifest.Tool, patterns []*regexp.Regexp) []Finding {
	var out []Finding
	for _, in := range list {
		fields := in.Fields()
		done := map[string]bool{}
		for _, t := range tools {
			if t.Source == in.Source {
				done[strings.ToLower(t.Name)] = true
			}
		}
		for i, t := range tools {
			key := strings.ToLower(t.Name)
			if patterns[i] == nil || done[key] {
				continue
			}
			done[key] = true
			for _, f := range fields {
				loc := patterns[i].FindStringIndex(f.Value)
				if f.Path == "name" || loc == nil {
					continue
				}
				out = append(out, Finding{
					RuleID: r.ID(), Severity: Medium,
					Kind: in.Kind, Tool: in.Name, Field: f.Path, Source: in.Source, Line: in.Line(f.Path),
					Message: fmt.Sprintf("references tool %q of another server (%s)", t.Name, t.Source),
					Excerpt: excerpt(f.Value, loc[0], 80),
				})
				break
			}
		}
	}
	return out
}

// lookAlikes reports tools whose names differ but share a skeleton, such
// as send_email and send_emaіl spelled with a Cyrillic і. Names equal up
// to case are exact duplicates and already reported. A difference that
// needs non-ASCII characters is High: nobody types a Cyrillic letter into
// a tool name by accident. One that is only separators (read-file and
// read_file) is Medium, since two servers can pick those independently.
func (r Shadowing) lookAlikes(tools []manifest.Tool) []Finding {
	var out []Finding
	first := map[string]manifest.Tool{}
	reported := map[string]bool{}
	for _, t := range tools {
		sk := skeleton(t.Name)
		orig, ok := first[sk]
		if !ok {
			first[sk] = t
			continue
		}
		key := strings.ToLower(t.Name)
		if key == strings.ToLower(orig.Name) || reported[key] {
			continue
		}
		reported[key] = true

		sev, how := Medium, "differs only in separators"
		if odd := nonASCII(t.Name + orig.Name); odd != "" {
			sev, how = High, "is spelled with "+odd
		}
		out = append(out, Finding{
			RuleID: r.ID(), Severity: sev,
			Tool: t.Name, Field: "name", Source: t.Source, Line: t.Line("name"),
			Message: fmt.Sprintf("tool name looks like %q (%s) but %s", orig.Name, orig.Source, how),
		})
	}
	return out
}

// mixedScripts reports names that combine Latin letters with Cyrillic or
// Greek letters that look Latin. A name written fully in one script is
// fine, and so is a Greek λ next to Latin text; a Cyrillic е among Latin
// letters is how a look-alike is built, and it is worth a finding even
// when the tool it imitates is not in the scanned set. Tools already reported as a look-
// alike are skipped so one name does not produce two findings.
func (r Shadowing) mixedScripts(tools []manifest.Tool, already []Finding) []Finding {
	skip := map[string]bool{}
	for _, f := range already {
		skip[f.Tool] = true
	}
	var out []Finding
	for _, t := range tools {
		if skip[t.Name] {
			continue
		}
		scripts := nameScripts(t.Name)
		if len(scripts) < 2 || scripts[0] != "Latin" {
			continue
		}
		skip[t.Name] = true
		out = append(out, Finding{
			RuleID: r.ID(), Severity: Medium,
			Tool: t.Name, Field: "name", Source: t.Source, Line: t.Line("name"),
			Message: fmt.Sprintf("tool name mixes %s letters (%s)", strings.Join(scripts, " and "), nonASCII(t.Name)),
		})
	}
	return out
}

// lookAlikeScripts are the scripts whose letters are checked against
// Latin in tool names, in the order they are reported.
var lookAlikeScripts = []struct {
	name  string
	table *unicode.RangeTable
}{
	{"Latin", unicode.Latin},
	{"Cyrillic", unicode.Cyrillic},
	{"Greek", unicode.Greek},
}

// nameScripts returns which of lookAlikeScripts the letters of name come
// from. Only letters in the confusables table count for scripts other
// than Latin.
func nameScripts(name string) []string {
	var out []string
	for _, sc := range lookAlikeScripts {
		for _, c := range name {
			_, confusable := confusables[c]
			if unicode.Is(sc.table, c) && (sc.table == unicode.Latin || confusable) {
				out = append(out, sc.name)
				break
			}
		}
	}
	return out
}

// nonASCII lists the distinct non-ASCII runes in s as code points, so a
// report shows which characters to look for.
func nonASCII(s string) string {
	var odd []string
	seen := map[rune]bool{}
	for _, c := range s {
		if c > unicode.MaxASCII && !seen[c] {
			seen[c] = true
			odd = append(odd, fmt.Sprintf("%U", c))
		}
	}
	return strings.Join(odd, ", ")
}

// minShadowName is the shortest tool name looked for in other tools'
// text. Shorter names ("add", "get") are ordinary words and would flag
// almost every description.
const minShadowName = 4

// namePatterns returns, for each tool, a pattern matching its name as a
// whole word in any case, or nil when the name is too short to look
// for. Tools that share a name share one compiled pattern.
func namePatterns(tools []manifest.Tool) []*regexp.Regexp {
	byName := map[string]*regexp.Regexp{}
	out := make([]*regexp.Regexp, len(tools))
	for i, t := range tools {
		if len(t.Name) < minShadowName {
			continue
		}
		re, ok := byName[t.Name]
		if !ok {
			re = regexp.MustCompile(`(?i)(^|[^\w])` + regexp.QuoteMeta(t.Name) + `([^\w]|$)`)
			byName[t.Name] = re
		}
		out[i] = re
	}
	return out
}

// foldCase maps every rune to one representative of its case-folding
// orbit, the same equivalence (?i) uses, so foldCase(a) contains
// foldCase(b) whenever b matches inside a case-insensitively. Unlike
// strings.ToLower it also folds runes such as the long s (U+017F) and
// the Kelvin sign (U+212A) that (?i) treats as "s" and "k": a prefilter
// built on ToLower would let a name spelled with them slip past.
func foldCase(s string) string {
	return strings.Map(func(r rune) rune {
		lowest := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			if f < lowest {
				lowest = f
			}
		}
		return lowest
	}, s)
}
