package report

import (
	"encoding/json"
	"io"
	"strings"

	"github.com/roei10101/toolsentry/internal/manifest"
	"github.com/roei10101/toolsentry/internal/scan"
)

// SARIF 2.1.0 output, enough for GitHub code scanning to show findings on
// the scanned manifest files.

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	InformationURI string      `json:"informationUri"`
	Version        string      `json:"version,omitempty"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string       `json:"id"`
	Name             string       `json:"name"`
	ShortDescription sarifMessage `json:"shortDescription"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifResult struct {
	RuleID       string             `json:"ruleId"`
	Level        string             `json:"level"`
	Message      sarifMessage       `json:"message"`
	Locations    []sarifLocation    `json:"locations"`
	Suppressions []sarifSuppression `json:"suppressions,omitempty"`
}

// sarifSuppression records a waiver from the config file. Code scanning
// shows such results as dismissed instead of open alerts.
type sarifSuppression struct {
	Kind          string `json:"kind"`
	Justification string `json:"justification,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation *sarifPhysical `json:"physicalLocation,omitempty"`
	LogicalLocations []sarifLogical `json:"logicalLocations,omitempty"`
}

type sarifPhysical struct {
	ArtifactLocation struct {
		URI string `json:"uri"`
	} `json:"artifactLocation"`
	Region *sarifRegion `json:"region,omitempty"`
}

// sarifRegion is what makes code scanning annotate the offending line
// instead of the top of the file.
type sarifRegion struct {
	StartLine int `json:"startLine"`
}

// liveSourcePrefixes mark tools listed by a live server (toolsentry -exec
// or -url) rather than read from a file.
var liveSourcePrefixes = []string{"exec:", "url:", "server:"}

func isLiveSource(source string) bool {
	for _, p := range liveSourcePrefixes {
		if strings.HasPrefix(source, p) {
			return true
		}
	}
	return false
}

type sarifLogical struct {
	Name               string `json:"name"`
	FullyQualifiedName string `json:"fullyQualifiedName"`
	Kind               string `json:"kind"`
}

func sarifLevel(s scan.Severity) string {
	switch s {
	case scan.High:
		return "error"
	case scan.Medium:
		return "warning"
	}
	return "note"
}

// SARIF writes findings as a SARIF 2.1.0 log.
func SARIF(w io.Writer, findings []scan.Finding, rules []scan.Rule, version string) error {
	driver := sarifDriver{
		Name:           "toolsentry",
		InformationURI: "https://github.com/roei10101/toolsentry",
		Version:        version,
	}
	for _, r := range rules {
		driver.Rules = append(driver.Rules, sarifRule{
			ID: r.ID(), Name: r.Name(),
			ShortDescription: sarifMessage{Text: r.Description()},
		})
	}
	results := make([]sarifResult, 0, len(findings))
	for _, f := range findings {
		msg := "Tool " + quote(f.Tool) + ", " + f.Field + ": " + f.Message
		switch {
		case isInstructions(f):
			msg = "Server instructions: " + f.Message
		case f.Kind == manifest.KindPrompt:
			msg = "Prompt " + quote(f.Tool) + ", " + f.Field + ": " + f.Message
		}
		if f.Excerpt != "" {
			msg += " (" + f.Excerpt + ")"
		}
		var loc sarifLocation
		// A server command line or endpoint is not a file in the
		// repository, so live findings only get the logical location.
		if !isLiveSource(f.Source) {
			loc.PhysicalLocation = &sarifPhysical{}
			loc.PhysicalLocation.ArtifactLocation.URI = f.Source
			if f.Line > 0 {
				loc.PhysicalLocation.Region = &sarifRegion{StartLine: f.Line}
			}
		}
		loc.LogicalLocations = []sarifLogical{{
			Name: f.Tool, FullyQualifiedName: f.Tool + "." + f.Field, Kind: "member",
		}}
		res := sarifResult{
			RuleID:    f.RuleID,
			Level:     sarifLevel(f.Severity),
			Message:   sarifMessage{Text: msg},
			Locations: []sarifLocation{loc},
		}
		if f.Suppressed {
			res.Suppressions = []sarifSuppression{{Kind: "external", Justification: f.Justification}}
		}
		results = append(results, res)
	}
	log := sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs:    []sarifRun{{Tool: sarifTool{Driver: driver}, Results: results}},
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(log)
}

func quote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}
