package report

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/roei10101/toolsentry/internal/scan"
)

func TestSARIF(t *testing.T) {
	var buf bytes.Buffer
	if err := SARIF(&buf, sample, scan.All(), "v0.1.0"); err != nil {
		t.Fatal(err)
	}
	var log struct {
		Version string
		Runs    []struct {
			Tool struct {
				Driver struct {
					Name  string
					Rules []struct{ ID string }
				}
			}
			Results []struct {
				RuleID    string
				Level     string
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct{ URI string }
					}
				}
			}
		}
	}
	if err := json.Unmarshal(buf.Bytes(), &log); err != nil {
		t.Fatal(err)
	}
	if log.Version != "2.1.0" || len(log.Runs) != 1 {
		t.Fatalf("log = %+v", log)
	}
	run := log.Runs[0]
	if run.Tool.Driver.Name != "toolsentry" || len(run.Tool.Driver.Rules) != len(scan.All()) {
		t.Errorf("driver = %+v", run.Tool.Driver)
	}
	if len(run.Results) != 2 || run.Results[0].Level != "error" || run.Results[1].Level != "warning" {
		t.Errorf("results = %+v", run.Results)
	}
	if run.Results[0].Locations[0].PhysicalLocation.ArtifactLocation.URI != "a.json" {
		t.Errorf("location = %+v", run.Results[0].Locations)
	}
}

func TestSARIFSuppression(t *testing.T) {
	findings := append([]scan.Finding{}, sample...)
	findings[1].Suppressed = true
	findings[1].Justification = "our docs"
	var buf bytes.Buffer
	if err := SARIF(&buf, findings, scan.All(), "dev"); err != nil {
		t.Fatal(err)
	}
	var log struct {
		Runs []struct {
			Results []struct {
				Suppressions []struct{ Kind, Justification string }
			}
		}
	}
	if err := json.Unmarshal(buf.Bytes(), &log); err != nil {
		t.Fatal(err)
	}
	res := log.Runs[0].Results
	if len(res[0].Suppressions) != 0 {
		t.Errorf("unsuppressed result has suppressions: %+v", res[0])
	}
	if len(res[1].Suppressions) != 1 || res[1].Suppressions[0].Kind != "external" || res[1].Suppressions[0].Justification != "our docs" {
		t.Errorf("suppressions = %+v", res[1].Suppressions)
	}
}

func TestSARIFLiveServerHasNoFileLocation(t *testing.T) {
	for _, source := range []string{"exec:npx -y server", "url:https://mcp.example.com/mcp", "server:files"} {
		findings := []scan.Finding{{RuleID: "TS002", Severity: scan.High, Tool: "add", Field: "description", Message: "m", Source: source}}
		var buf bytes.Buffer
		if err := SARIF(&buf, findings, scan.All(), "dev"); err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(buf.Bytes(), []byte("physicalLocation")) {
			t.Fatalf("%s: live finding got a file location:\n%s", source, buf.String())
		}
		if !bytes.Contains(buf.Bytes(), []byte(`"fullyQualifiedName": "add.description"`)) {
			t.Fatalf("%s: logical location missing:\n%s", source, buf.String())
		}
	}
}

func TestSARIFRegion(t *testing.T) {
	findings := append([]scan.Finding{}, sample...)
	findings[0].Line = 9
	var buf bytes.Buffer
	if err := SARIF(&buf, findings, scan.All(), "dev"); err != nil {
		t.Fatal(err)
	}
	var log struct {
		Runs []struct {
			Results []struct {
				Locations []struct {
					PhysicalLocation struct {
						Region *struct{ StartLine int }
					}
				}
			}
		}
	}
	if err := json.Unmarshal(buf.Bytes(), &log); err != nil {
		t.Fatal(err)
	}
	res := log.Runs[0].Results
	if r := res[0].Locations[0].PhysicalLocation.Region; r == nil || r.StartLine != 9 {
		t.Errorf("region = %+v, want line 9", r)
	}
	// startLine has a minimum of 1, so an unknown line has no region.
	if r := res[1].Locations[0].PhysicalLocation.Region; r != nil {
		t.Errorf("finding without a line got region %+v", r)
	}
}
