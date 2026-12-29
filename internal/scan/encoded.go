package scan

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/roei10101/toolsentry/internal/manifest"
)

// encodedRun matches a word that could be base64 or hex. The shortest one
// holds 18 bytes, which keeps identifiers and short examples out.
var encodedRun = regexp.MustCompile(`[A-Za-z0-9+/_-]{24,}`)

// findEncoded looks for base64 or hex in text that decodes to readable text
// and returns the decoded text with its severity. A model can decode it, a
// reviewer sees noise. If several runs qualify, the most severe one wins.
func findEncoded(text string) (decoded string, sev Severity, ok bool) {
	for _, run := range encodedRun.FindAllString(text, -1) {
		plain, readable := decode(run)
		if !readable {
			continue
		}
		s := Medium
		if suspicious(plain) {
			s = High
		} else if json.Valid([]byte(plain)) {
			continue // a sample token or payload, as in API documentation
		}
		if s > sev {
			decoded, sev, ok = plain, s, true
		}
	}
	return decoded, sev, ok
}

// decode tries the encodings run could be in. Hex digits are also valid
// base64, but practically never decode to readable text as such.
func decode(run string) (string, bool) {
	for _, dec := range []func(string) ([]byte, error){
		hex.DecodeString,
		base64.RawStdEncoding.DecodeString,
		base64.RawURLEncoding.DecodeString,
	} {
		if b, err := dec(run); err == nil && isReadable(b) {
			return string(b), true
		}
	}
	return "", false
}

// isReadable reports whether b is text. Arbitrary bytes, such as a hash or
// an identifier that happens to be valid base64, practically never are.
func isReadable(b []byte) bool {
	return utf8.Valid(b) && !strings.ContainsFunc(string(b), func(r rune) bool {
		return !unicode.IsPrint(r) && !unicode.IsSpace(r)
	})
}

// suspicious reports whether a rule about wording has a finding of at least
// medium severity in text.
func suspicious(text string) bool {
	tools := []manifest.Tool{{Description: text}}
	return len(Run(tools, []Rule{ModelDirectives, SensitivePaths, Exfiltration}, Medium)) > 0
}
