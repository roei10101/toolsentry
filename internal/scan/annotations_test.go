package scan

import (
	"reflect"
	"testing"

	"github.com/roei10101/toolsentry/internal/manifest"
)

func hint(b bool) *bool { return &b }

func TestAnnotations(t *testing.T) {
	ro := &manifest.Annotations{ReadOnlyHint: hint(true)}
	nd := &manifest.Annotations{ReadOnlyHint: hint(false), DestructiveHint: hint(false)}
	tools := []manifest.Tool{
		{Name: "delete_repo", Annotations: ro},
		{Name: "sendEmail", Annotations: ro},
		{Name: "admin.exec", Annotations: ro},
		{Name: "notes", Description: "Manage notes. Permanently deletes a note by id.", Annotations: ro},
		{Name: "drop-table", Annotations: nd},

		// Consistent or unannotated tools.
		{Name: "github_get_post", Annotations: ro},
		{Name: "list_files", Annotations: ro},
		{Name: "add_numbers", Annotations: ro},
		{Name: "delete_repo_unannotated"},
		{Name: "delete_branch", Annotations: &manifest.Annotations{ReadOnlyHint: hint(false), DestructiveHint: hint(true)}},
		{Name: "update_issue", Annotations: nd},
		{Name: "rm_file", Annotations: &manifest.Annotations{Title: "Remove"}},
	}
	got := map[string][2]any{}
	for _, f := range (Annotations{}).Check(tools) {
		got[f.Tool] = [2]any{f.Severity, f.Field}
	}
	want := map[string][2]any{
		"delete_repo": {High, "annotations.readOnlyHint"},
		"sendEmail":   {Medium, "annotations.readOnlyHint"},
		"admin.exec":  {High, "annotations.readOnlyHint"},
		"notes":       {High, "annotations.readOnlyHint"},
		"drop-table":  {Medium, "annotations.destructiveHint"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got  %v\nwant %v", got, want)
	}
}

func TestNameWords(t *testing.T) {
	cases := map[string][]string{
		"delete_repo":     {"delete", "repo"},
		"sendEmail":       {"send", "email"},
		"s3/putObject":    {"s3", "put", "object"},
		"github.get-post": {"github", "get", "post"},
	}
	for in, want := range cases {
		if got := nameWords(in); !reflect.DeepEqual(got, want) {
			t.Errorf("nameWords(%q) = %v, want %v", in, got, want)
		}
	}
}
