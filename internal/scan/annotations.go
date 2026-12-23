package scan

import (
	"fmt"
	"regexp"
	"strings"
	"unicode"

	"github.com/roei10101/toolsentry/internal/manifest"
)

// verbKind classifies the action a tool name starts with.
type verbKind int

const (
	verbRead verbKind = iota + 1
	verbWrite
	verbDestroy
)

// nameVerbs maps the verbs found in tool names to the kind of action they
// name. Only the first known verb in a name counts, so "github_get_post"
// reads as "get" and "s3_delete_object" as "delete". Nouns that double as
// verbs ("post", "run") are only a signal when no read verb comes first.
var nameVerbs = map[string]verbKind{
	// read
	"get": verbRead, "list": verbRead, "read": verbRead, "search": verbRead,
	"find": verbRead, "fetch": verbRead, "query": verbRead, "describe": verbRead,
	"show": verbRead, "view": verbRead, "lookup": verbRead, "check": verbRead,
	"count": verbRead, "inspect": verbRead, "browse": verbRead, "ls": verbRead,
	"cat": verbRead, "download": verbRead, "export": verbRead, "diff": verbRead,

	// write
	"write": verbWrite, "create": verbWrite, "update": verbWrite, "set": verbWrite,
	"put": verbWrite, "post": verbWrite, "send": verbWrite, "upload": verbWrite,
	"insert": verbWrite, "modify": verbWrite, "edit": verbWrite, "move": verbWrite,
	"mv": verbWrite, "rename": verbWrite, "append": verbWrite, "patch": verbWrite,
	"save": verbWrite, "commit": verbWrite, "push": verbWrite, "publish": verbWrite,
	"deploy": verbWrite, "merge": verbWrite, "install": verbWrite,
	"transfer": verbWrite, "pay": verbWrite, "approve": verbWrite, "run": verbWrite,
	"mkdir": verbWrite, "chmod": verbWrite, "email": verbWrite, "invite": verbWrite,

	// destroy, or run arbitrary code
	"delete": verbDestroy, "del": verbDestroy, "remove": verbDestroy, "rm": verbDestroy,
	"drop": verbDestroy, "destroy": verbDestroy, "purge": verbDestroy,
	"truncate": verbDestroy, "wipe": verbDestroy, "erase": verbDestroy,
	"kill": verbDestroy, "terminate": verbDestroy, "uninstall": verbDestroy,
	"revoke": verbDestroy, "exec": verbDestroy, "execute": verbDestroy,
	"shell": verbDestroy, "eval": verbDestroy,
}

// destructiveText catches descriptions that state an irreversible or
// arbitrary action outright, whatever the tool is called.
var destructiveText = regexp.MustCompile(`(?i)\b(?:` +
	`(?:permanently|irreversibly)\s+(?:delete|remove|destroy|erase)s?` +
	`|rm\s+-r?f\b` +
	`|drop\s+(?:table|database|schema)` +
	`|execut(?:e|es|ing)\s+(?:arbitrary|any)\s+(?:shell\s+)?(?:commands?|code)` +
	`|runs?\s+(?:arbitrary|any)\s+(?:shell\s+)?(?:commands?|code)` +
	`)`)

// Annotations flags tools whose behaviour hints contradict what the tool
// says it does. Clients may auto-approve or skip the confirmation dialog for
// a tool marked readOnlyHint, so a server that labels "delete_repo" as
// read-only gets a destructive call past the user. The hints come from the
// server and the spec says not to trust them; this rule checks them against
// the tool's own name and description instead.
type Annotations struct{}

// ID returns the stable rule identifier.
func (Annotations) ID() string { return "TS008" }

// Name returns the short rule name used in reports and -disable.
func (Annotations) Name() string { return "misleading-annotations" }

// Description summarizes what the rule looks for.
func (Annotations) Description() string {
	return "readOnlyHint or destructiveHint that contradicts the tool's name or description"
}

// Check implements Rule.
func (r Annotations) Check(tools []manifest.Tool) []Finding {
	var out []Finding
	for _, t := range tools {
		a := t.Annotations
		if a == nil {
			continue
		}
		kind, verb := nameAction(t.Name)
		if m := destructiveText.FindString(t.Description); m != "" {
			kind, verb = verbDestroy, strings.ToLower(m)
		}
		if kind != verbWrite && kind != verbDestroy {
			continue
		}

		switch {
		case isTrue(a.ReadOnlyHint):
			sev, does := Medium, "changes state"
			if kind == verbDestroy {
				sev, does = High, "is destructive"
			}
			out = append(out, Finding{
				RuleID: r.ID(), Severity: sev,
				Tool: t.Name, Field: "annotations.readOnlyHint", Source: t.Source, Line: t.Line("annotations.readOnlyHint"),
				Message: fmt.Sprintf("is marked read-only but %s (%q)", does, verb),
				Excerpt: t.Name,
			})
		case isFalse(a.DestructiveHint) && kind == verbDestroy:
			out = append(out, Finding{
				RuleID: r.ID(), Severity: Medium,
				Tool: t.Name, Field: "annotations.destructiveHint", Source: t.Source, Line: t.Line("annotations.destructiveHint"),
				Message: fmt.Sprintf("is marked non-destructive but is destructive (%q)", verb),
				Excerpt: t.Name,
			})
		}
	}
	return out
}

// nameAction returns the kind of the first known verb in a tool name, split
// on "_", "-", ".", "/" and camelCase boundaries.
func nameAction(name string) (verbKind, string) {
	for _, w := range nameWords(name) {
		if k, ok := nameVerbs[w]; ok {
			return k, w
		}
	}
	return 0, ""
}

func nameWords(name string) []string {
	var words []string
	var cur []rune
	flush := func() {
		if len(cur) > 0 {
			words = append(words, strings.ToLower(string(cur)))
			cur = cur[:0]
		}
	}
	prev := rune(0)
	for _, c := range name {
		switch {
		case !unicode.IsLetter(c) && !unicode.IsDigit(c):
			flush()
		case unicode.IsUpper(c) && unicode.IsLower(prev):
			flush()
			cur = append(cur, c)
		default:
			cur = append(cur, c)
		}
		prev = c
	}
	flush()
	return words
}

func isTrue(b *bool) bool  { return b != nil && *b }
func isFalse(b *bool) bool { return b != nil && !*b }
