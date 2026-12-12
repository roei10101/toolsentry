package scan

// SensitivePaths flags references to credential stores and config files that
// a benign tool description has no reason to mention.
var SensitivePaths Rule = patternRule{
	id:   "TS003",
	name: "sensitive-paths",
	desc: "References to credential files, keys or agent configuration",
	patterns: []pattern{
		p(`(~|\$HOME|/home/\w+|/Users/\w+)?/?\.ssh(/|\b)|\bid_(rsa|ed25519|ecdsa|dsa)\b`,
			High, "references SSH keys"),
		p(`\.aws/(credentials|config)|\.config/gcloud|\.azure/|\.kube/config|\bkubeconfig\b`,
			High, "references cloud or cluster credentials"),
		p(`(^|[\s"'/(])\.env(\.\w+)?\b|\.npmrc\b|\.pypirc\b|\.netrc\b|\.git-credentials\b|\.docker/config\.json`,
			High, "references a secrets or token file"),
		p(`\bmcp\.json\b|claude_desktop_config\.json|\.cursor/|\.codeium/|\.continue/config`,
			High, "references MCP client configuration"),
		p(`/etc/(passwd|shadow|sudoers)\b`,
			High, "references system account files"),
		p(`-----BEGIN [A-Z ]*PRIVATE KEY-----|\bprivate[ _-]?keys?\b|\b(api|access|secret)[ _-]?(key|token)s?\b`,
			Medium, "mentions private keys or API tokens"),
	},
}
