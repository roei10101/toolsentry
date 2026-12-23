package pin

import (
	"github.com/roei10101/toolsentry/internal/manifest"
	"github.com/roei10101/toolsentry/internal/scan"
)

// Drift is rule TS007. It only runs when a pin file is given, and reports
// tools whose definition no longer matches their pin (high) and tools that
// were not pinned at all (medium). Tools that disappeared are not
// reported: a server that offers less cannot poison anything new.
type Drift struct {
	Pins *File
}

// ID returns the stable rule identifier.
func (Drift) ID() string { return "TS007" }

// Name returns the short rule name used in reports and -disable.
func (Drift) Name() string { return "definition-drift" }

// Description summarizes what the rule looks for.
func (Drift) Description() string {
	return "Tools that changed or appeared since the definitions were pinned"
}

// Check implements scan.Rule.
func (r Drift) Check(tools []manifest.Tool) []scan.Finding {
	var out []scan.Finding
	seen := map[string]bool{}
	for _, t := range tools {
		if seen[t.Name] {
			continue
		}
		seen[t.Name] = true
		f := scan.Finding{RuleID: r.ID(), Tool: t.Name, Field: "definition", Source: t.Source, Line: t.Line("definition")}
		pinned, ok := r.Pins.Tools[t.Name]
		if !ok {
			f.Severity = scan.Medium
			f.Message = "tool is not in the pin file; review it and update the pins"
			out = append(out, f)
			continue
		}
		h, err := Hash(t)
		if err != nil {
			f.Severity = scan.High
			f.Message = "tool cannot be fingerprinted: " + err.Error()
			out = append(out, f)
			continue
		}
		if h != pinned {
			f.Severity = scan.High
			f.Message = "definition changed since it was pinned; diff it against the reviewed version before trusting it"
			out = append(out, f)
		}
	}
	return out
}
