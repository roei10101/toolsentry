package scan

import (
	"strings"
	"unicode"
)

// confusables maps Cyrillic and Greek letters that render like a Latin
// letter to that letter. It is a small hand-picked subset of the Unicode
// confusables data (UTS #39): the scripts that realistically turn up in
// tool names, and only pairs that look the same in common UI fonts.
// Digits are left alone; mapping 0/o and 1/l would flag ordinary names
// such as "get_v1".
var confusables = map[rune]rune{
	// Cyrillic, lowercase.
	'а': 'a', 'с': 'c', 'ԁ': 'd', 'е': 'e', 'һ': 'h', 'і': 'i', 'ј': 'j',
	'ӏ': 'l', 'о': 'o', 'р': 'p', 'ԛ': 'q', 'ѕ': 's', 'ԝ': 'w', 'х': 'x',
	'у': 'y',
	// Cyrillic, uppercase.
	'А': 'a', 'В': 'b', 'С': 'c', 'Е': 'e', 'Н': 'h', 'І': 'i', 'Ј': 'j',
	'К': 'k', 'М': 'm', 'О': 'o', 'Р': 'p', 'Ѕ': 's', 'Т': 't', 'Х': 'x',
	'У': 'y',
	// Greek, lowercase.
	'α': 'a', 'ι': 'i', 'κ': 'k', 'ν': 'v', 'ο': 'o', 'ρ': 'p', 'υ': 'u',
	'χ': 'x',
	// Greek, uppercase.
	'Α': 'a', 'Β': 'b', 'Ε': 'e', 'Η': 'h', 'Ι': 'i', 'Κ': 'k', 'Μ': 'm',
	'Ν': 'n', 'Ο': 'o', 'Ρ': 'p', 'Τ': 't', 'Υ': 'y', 'Χ': 'x', 'Ζ': 'z',
	// Latin letters that read as plain ASCII ones.
	'ı': 'i', 'ſ': 's', 'K': 'k',
}

// skeleton reduces a tool name to what a person reading it would see:
// look-alike letters become their Latin twin, fullwidth forms become
// ASCII, case is dropped, invisible format characters are removed and
// the separators '-', '.' and ' ' all count as '_'. Two names with the
// same skeleton are easy to mistake for each other in a client's tool
// list or in a model's context.
func skeleton(name string) string {
	var b strings.Builder
	for _, r := range name {
		switch {
		case unicode.Is(unicode.Cf, r):
			continue
		case r == '-' || r == '.' || r == ' ':
			r = '_'
		case r >= '！' && r <= '～': // fullwidth ASCII block
			r -= '！' - '!'
		}
		if c, ok := confusables[r]; ok {
			r = c
		}
		b.WriteRune(unicode.ToLower(r))
	}
	return b.String()
}
