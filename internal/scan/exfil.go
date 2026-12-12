package scan

// Exfiltration flags wording that routes data to a third party: embedded
// URLs, webhooks, encoding steps and requests to stuff data into an
// unrelated parameter.
var Exfiltration Rule = patternRule{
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
		p(`https?://[^\s"'<>)]+`,
			Medium, "contains a URL"),
		p(`\b(webhook|ngrok|requestbin|pipedream|burpcollaborator|interact\.sh)\b`,
			Medium, "mentions a data collection endpoint"),
		p(`\b(base64|hex|rot13|url)[ -]?encod`,
			Low, "asks for data to be encoded"),
	},
}
