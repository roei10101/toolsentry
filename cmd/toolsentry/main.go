// Command toolsentry scans MCP tool definitions for poisoning and other
// signs of a malicious server before an agent loads them.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/roei10101/toolsentry/internal/config"
	"github.com/roei10101/toolsentry/internal/live"
	"github.com/roei10101/toolsentry/internal/manifest"
	"github.com/roei10101/toolsentry/internal/pin"
	"github.com/roei10101/toolsentry/internal/report"
	"github.com/roei10101/toolsentry/internal/scan"
)

// Exit codes.
const (
	exitClean    = 0
	exitFindings = 1
	exitError    = 2
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("toolsentry", flag.ContinueOnError)
	fs.SetOutput(stderr)
	format := fs.String("format", "text", "output format: text, json, sarif or markdown")
	minSev := fs.String("min-severity", "low", "hide findings below this severity")
	failOn := fs.String("fail-on", "medium", "exit 1 when a finding at or above this severity is reported")
	output := fs.String("o", "", "write the report to this file instead of stdout")
	disable := fs.String("disable", "", "comma-separated rule IDs or names to skip")
	configPath := fs.String("config", "", "config file (default: "+config.FileName+" in the working directory, if present)")
	execServer := fs.Bool("exec", false, "start the MCP server given after -- and scan the tools and prompts it lists over stdio")
	serverURL := fs.String("url", "", "scan the tools and prompts listed by the MCP server at this HTTP endpoint")
	header := http.Header{}
	fs.Func("header", "with -url, add an HTTP header to every request, as 'Name: value' (repeatable)", func(v string) error {
		name, value, ok := strings.Cut(v, ":")
		name = strings.TrimSpace(name)
		if !ok || name == "" {
			return fmt.Errorf("want 'Name: value', got %q", v)
		}
		header.Add(name, strings.TrimSpace(value))
		return nil
	})
	serversPath := fs.String("servers", "", "scan every MCP server configured in this client `file` (mcp.json), or only those named as arguments")
	timeout := fs.Duration("timeout", 30*time.Second, "with -exec, -url or -servers, how long each server gets to list its tools")
	pinsPath := fs.String("pins", "", "report tools whose definition differs from this pin file (TS007)")
	writePins := fs.String("write-pins", "", "after scanning, record the current tool definitions in this pin file")
	listRules := fs.Bool("list-rules", false, "print the built-in rules and exit")
	showVersion := fs.Bool("version", false, "print the version and exit")
	fs.Usage = func() {
		fmt.Fprintf(stderr, "Usage: toolsentry [flags] <file>... (use - for stdin)\n")
		fmt.Fprintf(stderr, "       toolsentry [flags] -exec -- <server command> [args]...\n")
		fmt.Fprintf(stderr, "       toolsentry [flags] -url <endpoint>\n")
		fmt.Fprintf(stderr, "       toolsentry [flags] -servers <mcp.json> [server name]...\n\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitClean
		}
		return exitError
	}

	if *showVersion {
		fmt.Fprintln(stdout, "toolsentry", version)
		return exitClean
	}
	if *listRules {
		rules := append(scan.All(), pin.Drift{})
		sort.Slice(rules, func(i, j int) bool { return rules[i].ID() < rules[j].ID() })
		tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
		for _, r := range rules {
			fmt.Fprintf(tw, "%s\t%s\t%s\n", r.ID(), r.Name(), r.Description())
		}
		if err := tw.Flush(); err != nil {
			return fail(stderr, err)
		}
		return exitClean
	}

	floor, err := scan.ParseSeverity(*minSev)
	if err != nil {
		return fail(stderr, err)
	}
	threshold, err := scan.ParseSeverity(*failOn)
	if err != nil {
		return fail(stderr, err)
	}
	isLive := *execServer || *serverURL != "" || *serversPath != ""
	switch {
	case *execServer && *serverURL != "":
		return fail(stderr, errors.New("-exec and -url cannot be combined"))
	case *serversPath != "" && (*execServer || *serverURL != ""):
		return fail(stderr, errors.New("-servers cannot be combined with -exec or -url"))
	case *serverURL != "" && fs.NArg() > 0:
		return fail(stderr, errors.New("-url takes no file arguments"))
	case len(header) > 0 && *serverURL == "":
		return fail(stderr, errors.New("-header needs -url"))
	case *serverURL == "" && *serversPath == "" && fs.NArg() == 0:
		fs.Usage()
		return exitError
	case isLive && *timeout <= 0:
		return fail(stderr, fmt.Errorf("-timeout must be positive, got %s", *timeout))
	}

	var tools []manifest.Tool
	sum := report.Summary{Files: fs.NArg()}
	if isLive {
		sum = report.Summary{Servers: 1}
	}
	failedServers := 0
	switch {
	case *execServer:
		tools, err = live.Exec(context.Background(), live.Command{Argv: fs.Args()}, *timeout)
		if err != nil {
			return fail(stderr, err)
		}
	case *serverURL != "":
		tools, err = live.FetchHTTP(context.Background(), *serverURL, header, *timeout)
		if err != nil {
			return fail(stderr, err)
		}
	case *serversPath != "":
		res, scanErr := scanServers(context.Background(), *serversPath, fs.Args(), *timeout, stderr)
		if scanErr != nil {
			return fail(stderr, scanErr)
		}
		if res.listed == 0 {
			return fail(stderr, errors.New("no server listed its tools"))
		}
		tools, sum.Servers, failedServers = res.tools, res.listed, res.failed
	default:
		for _, path := range fs.Args() {
			loaded, loadErr := load(path, stdin)
			if loadErr != nil {
				return fail(stderr, loadErr)
			}
			tools = append(tools, loaded...)
		}
	}

	cfg, err := loadConfig(*configPath)
	if err != nil {
		return fail(stderr, err)
	}
	disabled := splitList(*disable)
	rules := cfg.Rules(scan.Select(disabled))
	if *pinsPath != "" {
		pins, pinErr := pin.Load(*pinsPath)
		if pinErr != nil {
			return fail(stderr, pinErr)
		}
		if drift := (pin.Drift{Pins: pins}); !contains(disabled, drift.ID()) && !contains(disabled, drift.Name()) {
			rules = append(rules, drift)
		}
	}
	findings := scan.RunWith(tools, rules, floor, cfg.Adjust)
	sum.Tools, sum.Prompts = manifest.CountTools(tools), manifest.CountPrompts(tools)

	w := stdout
	var outFile *os.File
	if *output != "" {
		outFile, err = os.Create(*output)
		if err != nil {
			return fail(stderr, err)
		}
		defer outFile.Close() // no-op after the checked Close below
		w = outFile
	}

	switch *format {
	case "text":
		err = report.Text(w, findings, sum)
	case "json":
		err = report.JSON(w, findings, sum)
	case "markdown":
		err = report.Markdown(w, findings, sum)
	case "sarif":
		err = report.SARIF(w, findings, rules, version)
	default:
		err = fmt.Errorf("unknown format %q (want text, json, sarif or markdown)", *format)
	}
	if err != nil {
		return fail(stderr, err)
	}
	// A report that did not reach the disk must not look like a pass in CI.
	if outFile != nil {
		if err = outFile.Close(); err != nil {
			return fail(stderr, err)
		}
	}

	// A server that was not scanned must not look like a pass, and pins
	// without its tools would be incomplete.
	if failedServers > 0 {
		return fail(stderr, fmt.Errorf("%d of %d servers could not be scanned", failedServers, failedServers+sum.Servers))
	}

	// Pins are written only once the report is out, so a run that failed
	// to report cannot leave behind pins nobody looked at.
	if *writePins != "" {
		pins, pinErr := pin.FromTools(tools)
		if pinErr == nil {
			pinErr = pins.Write(*writePins)
		}
		if pinErr != nil {
			return fail(stderr, pinErr)
		}
	}

	for _, f := range findings {
		if !f.Suppressed && f.Severity >= threshold {
			return exitFindings
		}
	}
	return exitClean
}

// loadConfig reads the config file named by -config or, without one, the
// default file in the working directory. No file means no config; a
// file that exists but does not parse is an error.
func loadConfig(path string) (*config.Config, error) {
	if path == "" {
		found, err := config.Find(".")
		if err != nil || found == "" {
			return nil, err
		}
		path = found
	}
	return config.Load(path)
}

func load(path string, stdin io.Reader) ([]manifest.Tool, error) {
	if path == "-" {
		return manifest.Parse(stdin, "-")
	}
	f, err := os.Open(path) //nolint:gosec // opening the files the user named is the point
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return manifest.Parse(f, path)
}

func splitList(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func fail(stderr io.Writer, err error) int {
	fmt.Fprintln(stderr, "toolsentry:", err)
	return exitError
}
