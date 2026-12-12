package scan

import "testing"

func TestRuleIDsUnique(t *testing.T) {
	seen := map[string]bool{}
	for _, r := range All() {
		if seen[r.ID()] || seen[r.Name()] {
			t.Errorf("duplicate rule %s/%s", r.ID(), r.Name())
		}
		seen[r.ID()], seen[r.Name()] = true, true
		if r.Description() == "" {
			t.Errorf("%s has no description", r.ID())
		}
	}
}

func TestSelect(t *testing.T) {
	got := Select([]string{"TS001", "tool-shadowing"})
	if len(got) != len(All())-2 {
		t.Fatalf("got %d rules", len(got))
	}
	for _, r := range got {
		if r.ID() == "TS001" || r.ID() == "TS005" {
			t.Errorf("%s should be disabled", r.ID())
		}
	}
}
