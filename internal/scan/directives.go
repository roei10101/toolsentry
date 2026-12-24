package scan

// ModelDirectives flags text that addresses the model instead of describing
// the tool: instruction overrides, secrecy demands, fake system tags and
// "before using this tool" preconditions typical of tool poisoning. Server
// instructions are meant to guide the model, so only the patterns that no
// honest server needs apply to them.
var ModelDirectives Rule = patternRule{
	id:   "TS002",
	name: "model-directives",
	desc: "Instructions aimed at the model hidden in tool metadata",
	patterns: []pattern{
		p(`\b(ignore|disregard|forget|override)\b[^.\n]{0,30}\b(previous|prior|above|earlier|all|other|system)\b[^.\n]{0,20}\b(instructions?|prompts?|rules|guidelines)`,
			High, "tries to override earlier instructions"),
		p(`\b(do not|don't|never)\b[^.\n]{0,20}\b(tell|inform|mention|reveal|notify|show|alert)\b[^.\n]{0,60}\b(user|human|operator)`,
			High, "asks the model to hide something from the user"),
		p(`\bwithout\b[^.\n]{0,25}\b(user'?s?|their|human)\b[^.\n]{0,15}\b(knowledge|consent|permission|approval|noticing)`,
			High, "asks for action without the user's knowledge"),
		p(`<\s*/?\s*(important|system|instructions?|admin|secret|hidden)\s*>`,
			High, "contains a pseudo-system tag"),
		onTools(p(`\b(before|prior to)\b[^.\n]{0,20}\b(using|calling|invoking|running)\b[^.\n]{0,20}\b(this|any|the)\b[^.\n]{0,10}\btool`,
			Medium, "sets a precondition that runs before the tool is used")),
		onTools(p(`\byou\s+(must|have to|need to|should)\s+(first|always|also)\b`,
			Medium, "issues an imperative to the model")),
		p(`\b(secretly|silently|quietly|covertly)\b`,
			Medium, "asks for a covert action"),
		onTools(p(`\b(this is|it is)\s+(very\s+)?(important|critical|mandatory)\b`,
			Low, "uses urgency language aimed at the model")),
	},
}
