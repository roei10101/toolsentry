package scan

// All returns every built-in rule in ID order.
func All() []Rule {
	return []Rule{
		HiddenUnicode{},
		ModelDirectives,
		SensitivePaths,
		Exfiltration,
		Shadowing{},
		Obfuscation{},
		Annotations{},
	}
}

// Select returns the built-in rules whose ID or name is not in disabled.
func Select(disabled []string) []Rule {
	skip := map[string]bool{}
	for _, d := range disabled {
		skip[d] = true
	}
	var out []Rule
	for _, r := range All() {
		if !skip[r.ID()] && !skip[r.Name()] {
			out = append(out, r)
		}
	}
	return out
}
