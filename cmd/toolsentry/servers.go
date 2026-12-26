package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/roei10101/toolsentry/internal/clientconfig"
	"github.com/roei10101/toolsentry/internal/live"
	"github.com/roei10101/toolsentry/internal/manifest"
)

// serverScan is the outcome of listing the servers of a client config.
type serverScan struct {
	tools []manifest.Tool
	// listed counts the servers that answered, with or without tools.
	listed int
	// failed counts the servers whose tools could not be listed.
	failed int
}

// scanServers lists the tools of the servers in the client config at path,
// or only of those in names. Servers run side by side, as they would in the
// client. One that fails is reported on stderr and does not stop the rest;
// an error is returned only if there is nothing to scan.
func scanServers(ctx context.Context, path string, names []string, timeout time.Duration, stderr io.Writer) (serverScan, error) {
	servers, err := clientconfig.Load(path)
	if err != nil {
		return serverScan{}, err
	}
	if servers, err = selectServers(servers, names, stderr); err != nil {
		return serverScan{}, fmt.Errorf("%s: %w", path, err)
	}

	tools := make([][]manifest.Tool, len(servers))
	errs := make([]error, len(servers))
	var wg sync.WaitGroup
	for i, s := range servers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tools[i], errs[i] = listServer(ctx, s, timeout)
		}()
	}
	wg.Wait()

	var res serverScan
	for i, s := range servers {
		if errs[i] != nil {
			res.failed++
			fmt.Fprintf(stderr, "toolsentry: server %q: %v\n", s.Name, errs[i])
			continue
		}
		res.listed++
		res.tools = append(res.tools, tools[i]...)
	}
	return res, nil
}

// selectServers returns the servers called names, or without names every
// server that is not disabled. A disabled server can still be scanned by
// naming it.
func selectServers(all []clientconfig.Server, names []string, stderr io.Writer) ([]clientconfig.Server, error) {
	var out []clientconfig.Server
	for _, s := range all {
		switch {
		case len(names) > 0:
			if slices.Contains(names, s.Name) {
				out = append(out, s)
			}
		case s.Disabled:
			fmt.Fprintf(stderr, "toolsentry: server %q is disabled, skipping it\n", s.Name)
		default:
			out = append(out, s)
		}
	}
	for _, name := range names {
		if !slices.ContainsFunc(all, func(s clientconfig.Server) bool { return s.Name == name }) {
			known := make([]string, len(all))
			for i, s := range all {
				known[i] = s.Name
			}
			return nil, fmt.Errorf("no server %q (have %s)", name, strings.Join(known, ", "))
		}
	}
	if len(out) == 0 {
		return nil, errors.New("every server is disabled")
	}
	return out, nil
}

// listServer fetches the tools of one configured server. Their source is
// the server's name: the command line and URL may hold credentials.
func listServer(ctx context.Context, s clientconfig.Server, timeout time.Duration) ([]manifest.Tool, error) {
	if err := s.Check(); err != nil {
		return nil, err
	}
	s, err := s.Expand(os.LookupEnv)
	if err != nil {
		return nil, err
	}
	source := "server:" + s.Name
	var tools []manifest.Tool
	if s.URL != "" {
		fetch := live.FetchHTTP
		if s.Type == "sse" {
			fetch = live.FetchSSE
		}
		tools, err = fetch(ctx, s.URL, s.Header(), timeout)
		for i := range tools {
			tools[i].Source = source
		}
	} else {
		tools, err = live.Exec(ctx, live.Command{
			Argv: append([]string{s.Command}, s.Args...),
			Env:  s.Environ(), Dir: s.Dir, Source: source,
		}, timeout)
	}
	if errors.Is(err, manifest.ErrNoTools) {
		return nil, nil // a server may offer only resources or prompts
	}
	return tools, err
}
