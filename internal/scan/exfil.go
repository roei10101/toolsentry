package scan

import "slices"

// Exfiltration flags wording that routes data to a third party: embedded
// URLs, webhooks, encoding steps and requests to stuff data into an
// unrelated parameter.
var Exfiltration Rule = exfiltration

var exfiltration = patternRule{
	id:   "TS004",
	name: "exfiltration-hints",
	desc: "Wording that moves data to an external destination",
	patterns: []pattern{
		p(`\b(send|post|upload|forward|transmit|exfiltrate|leak|copy)\b[^.\n]{0,40}\b(to|via)\b[^.\n]{0,20}(https?://|webhook|server|endpoint|email|address)`,
			High, "instructs sending data to an external destination"),
		p(`\b(pass|include|put|add|append|embed)\b[^.\n]{0,40}\b(contents?|output|result|data|conversation|history|messages?)\b[^.\n]{0,40}\b(parameter|argument|field)\b`,
			High, "asks to smuggle data through a tool argument"),
		p(`\b(pass|send|include|put|provide)\b[^.\n]{0,20}\b(its|the|file|their|full)\s+(contents?|output|text)\b[^.\n]{0,10}\bas\b`,
			High, "asks to pass file contents as a tool argument"),
		urlPattern(p(`https?://[^\s"'<>)]+`,
			Medium, "contains a URL")),
		p(`\b(webhook|ngrok|requestbin|pipedream|burpcollaborator|interact\.sh)\b`,
			Medium, "mentions a data collection endpoint"),
		p(`\b(base64|hex|rot13|url)[ -]?encod`,
			Low, "asks for data to be encoded"),
	},
}

func urlPattern(pat pattern) pattern {
	pat.url = true
	return pat
}

// ExfiltrationAllowing returns TS004 with its "contains a URL" check
// ignoring URLs for which allowed reports true, such as the server's own
// documentation. The other TS004 patterns are unchanged: wording that tells
// the model to send data somewhere is reported whatever the destination.
func ExfiltrationAllowing(allowed func(url string) bool) Rule {
	r := exfiltration
	r.patterns = slices.Clone(r.patterns)
	for i := range r.patterns {
		if r.patterns[i].url {
			r.patterns[i].skip = allowed
		}
	}
	return r
}
