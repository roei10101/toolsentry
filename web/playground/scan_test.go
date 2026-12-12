package main

import (
	"encoding/json"
	"os"
	"testing"
)

type result struct {
	Error   string `json:"error"`
	Summary struct {
		Tools int `json:"tools"`
	} `json:"summary"`
	Findings []struct {
		Rule     string `json:"rule"`
		Severity string `json:"severity"`
		Tool     string `json:"tool"`
	} `json:"findings"`
}

func decode(t *testing.T, s string) result {
	t.Helper()
	var r result
	if err := json.Unmarshal([]byte(s), &r); err != nil {
		t.Fatalf("analyze returned invalid JSON: %v\n%s", err, s)
	}
	return r
}

func readExample(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile("../../examples/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestAnalyzeCleanExample(t *testing.T) {
	r := decode(t, analyze(readExample(t, "clean.json")))
	if r.Error != "" {
		t.Fatalf("unexpected error: %s", r.Error)
	}
	if r.Summary.Tools == 0 {
		t.Fatal("expected tools to be counted")
	}
	for _, f := range r.Findings {
		if f.Severity != "low" {
			t.Fatalf("clean example produced a %s finding: %+v", f.Severity, f)
		}
	}
}

func TestAnalyzePoisonedExample(t *testing.T) {
	r := decode(t, analyze(readExample(t, "poisoned.json")))
	high := 0
	for _, f := range r.Findings {
		if f.Severity == "high" {
			high++
		}
	}
	if high == 0 {
		t.Fatalf("poisoned example produced no high findings: %+v", r.Findings)
	}
}

func TestAnalyzeFindingsIsNeverNull(t *testing.T) {
	out := analyze(`[{"name": "add", "description": "Adds two numbers."}]`)
	var raw map[string]json.RawMessage
	if err := json.Unmarshal([]byte(out), &raw); err != nil {
		t.Fatal(err)
	}
	if string(raw["findings"]) == "null" {
		t.Fatal("findings must encode as an empty array so the page can iterate it")
	}
}

func TestAnalyzeReportsParseErrors(t *testing.T) {
	for _, in := range []string{"", "not json", "{}", `{"tools": [}`} {
		if r := decode(t, analyze(in)); r.Error == "" {
			t.Errorf("analyze(%q): expected an error", in)
		}
	}
}
