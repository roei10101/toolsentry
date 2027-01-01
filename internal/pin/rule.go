package pin

import (
	"github.com/roei10101/toolsentry/internal/manifest"
	"github.com/roei10101/toolsentry/internal/scan"
)

// Drift is rule TS007. It only runs when a pin file is given, and reports
// tools whose definition no longer matches their pin (high) and tools that
// were not pinned at all (medium). Prompts and server instructions are
// compared the same way. Tools that disappeared are not reported: a server that offers less cannot poison anything new.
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
		if t.IsInstructions() {
			out = append(out, r.checkInstructions(t)...)
			continue
		}
		what, pins := "tool", r.Pins.Tools
		if t.IsPrompt() {
			what, pins = "prompt", r.Pins.Prompts
		}
		key := what + " " + t.Name
		if seen[key] {
			continue
		}
		seen[key] = true
		f := scan.Finding{RuleID: r.ID(), Kind: t.Kind, Tool: t.Name, Field: "definition", Source: t.Source, Line: t.Line("definition")}
		pinned, ok := pins[t.Name]
		if !ok {
			f.Severity = scan.Medium
			f.Message = what + " is not in the pin file; review it and update the pins"
			out = append(out, f)
			continue
		}
		h, err := Hash(t)
		if err != nil {
			f.Severity = scan.High
			f.Message = what + " cannot be fingerprinted: " + err.Error()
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

// checkInstructions looks for the instructions among the pinned ones. A
// pin file without any was written for a server that had none, or by a
// version that did not pin them, so that is reported as unreviewed rather
// than changed.
func (r Drift) checkInstructions(t manifest.Tool) []scan.Finding {
	h := hashInstructions(t.Instructions)
	for _, pinned := range r.Pins.Instructions {
		if pinned == h {
			return nil
		}
	}
	f := scan.Finding{
		RuleID: r.ID(), Severity: scan.High,
		Tool: t.Name, Field: "instructions", Source: t.Source, Line: t.Line("instructions"),
		Message: "server instructions do not match the pinned ones; diff them against the reviewed version before trusting them",
	}
	if len(r.Pins.Instructions) == 0 {
		f.Severity = scan.Medium
		f.Message = "server instructions are not in the pin file; review them and update the pins"
	}
	return []scan.Finding{f}
}
