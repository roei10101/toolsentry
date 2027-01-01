package report

import (
	"fmt"
	"io"
	"slices"
	"strings"
	"unicode"

	"github.com/roei10101/toolsentry/internal/manifest"
	"github.com/roei10101/toolsentry/internal/scan"
)

// maxMarkdownRows keeps the table within what GitHub accepts in a comment
// (64 KiB). The most severe findings come first, so those are never the
// ones cut off.
const maxMarkdownRows = 100

// Markdown writes a report for places that render GitHub-flavored Markdown,
// such as a job summary or a pull request comment: a table with the most
// severe findings first. Suppressed findings are only counted.
//
// The scanned text is hostile by assumption, and here it would be rendered
// with the reader's trust: a tool description could add a link, load an
// image or mention people. It is therefore only ever placed in code spans.
func Markdown(w io.Writer, findings []scan.Finding, sum Summary) error {
	shown := slices.DeleteFunc(slices.Clone(findings), func(f scan.Finding) bool { return f.Suppressed })
	slices.SortStableFunc(shown, func(a, b scan.Finding) int { return int(b.Severity) - int(a.Severity) })

	var b strings.Builder
	fmt.Fprintf(&b, "### toolsentry: %s\n\n", plural(len(shown), "finding"))
	where := plural(sum.Files, "file")
	if sum.Servers > 0 {
		where = plural(sum.Servers, "server")
	}
	what := plural(sum.Tools, "tool")
	if sum.Prompts > 0 {
		what += " and " + plural(sum.Prompts, "prompt")
	}
	fmt.Fprintf(&b, "Scanned %s in %s.", what, where)
	if suppressed := len(findings) - len(shown); suppressed > 0 {
		fmt.Fprintf(&b, " %s suppressed by the config file.", plural(suppressed, "finding"))
	}
	b.WriteString("\n")

	if len(shown) > 0 {
		b.WriteString("\n| Severity | Rule | Where | Finding |\n|---|---|---|---|\n")
	}
	for i, f := range shown {
		if i == maxMarkdownRows {
			fmt.Fprintf(&b, "\n%s not shown.\n", plural(len(shown)-i, "more finding"))
			break
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", f.Severity, f.RuleID, location(f), describe(f))
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// location is the content of the "Where" cell.
func location(f scan.Finding) string {
	source := f.Source
	if f.Line > 0 {
		source = fmt.Sprintf("%s:%d", source, f.Line)
	}
	if isInstructions(f) {
		return codeCell(source) + "<br>server instructions"
	}
	source = codeCell(source) + "<br>"
	if f.Kind == manifest.KindPrompt {
		source += "prompt "
	}
	return source + codeCell(f.Tool) + " " + codeCell(f.Field)
}

// describe is the content of the "Finding" cell.
func describe(f scan.Finding) string {
	// Some messages quote names or decoded text from the manifest.
	msg := f.Message
	if strings.IndexFunc(msg, notPlain) >= 0 {
		msg = codeCell(msg)
	}
	if f.Excerpt != "" {
		msg += "<br>" + codeCell(f.Excerpt)
	}
	return msg
}

// notPlain reports whether r could be part of Markdown or HTML syntax, a
// mention, an issue reference or an address that GitHub turns into a link.
func notPlain(r rune) bool {
	return !unicode.IsLetter(r) && !unicode.IsDigit(r) && !strings.ContainsRune(" ,;'-()", r)
}

// codeCell formats s as a code span inside a table cell. The fence is one
// backtick longer than any run of them in s, so s cannot close it.
func codeCell(s string) string {
	s = printable(s)
	if strings.TrimSpace(s) == "" {
		return ""
	}
	longest, run := 0, 0
	for _, r := range s {
		if r == '`' {
			run++
			longest = max(longest, run)
		} else {
			run = 0
		}
	}
	fence := strings.Repeat("`", longest+1)
	if longest > 0 {
		s = " " + s + " " // a backtick at either end would join the fence
	}
	// A table splits its cells before it looks at code spans.
	return fence + strings.ReplaceAll(s, "|", `\|`) + fence
}

func plural(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}
