package live

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/roei10101/toolsentry/internal/manifest"
)

// maxOutput caps what is read from the server, so a misbehaving server
// cannot make the scanner buffer without limit.
const maxOutput = 64 << 20

// shutdownGrace is how long the server gets to exit after its stdin is
// closed before it is killed.
const shutdownGrace = 2 * time.Second

// stderrTail is how much of the server's stderr is kept for error messages.
const stderrTail = 2048

// Command says how to start a stdio server.
type Command struct {
	Argv []string
	// Env holds KEY=value entries added to the scanner's environment.
	Env []string
	// Dir is the working directory, by default the scanner's.
	Dir string
	// Source is recorded on the returned tools. It defaults to
	// "exec:<command line>".
	Source string
}

// Exec starts c as an MCP server speaking stdio, lists its tools and stops
// it. The whole exchange must finish within timeout.
func Exec(ctx context.Context, c Command, timeout time.Duration) ([]manifest.Tool, error) {
	argv := c.Argv
	if len(argv) == 0 {
		return nil, errors.New("no server command given")
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...) //nolint:gosec // running the server the user named is the point
	cmd.WaitDelay = time.Second
	cmd.Dir = c.Dir
	if len(c.Env) > 0 {
		cmd.Env = append(os.Environ(), c.Env...)
	}
	stderr := &tailBuffer{max: stderrTail}
	cmd.Stderr = stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start server: %w", err)
	}

	source := c.Source
	if source == "" {
		source = "exec:" + strings.Join(argv, " ")
	}
	type result struct {
		tools []manifest.Tool
		err   error
	}
	done := make(chan result, 1)
	go func() {
		tools, err := listTools(io.LimitReader(stdout, maxOutput), stdin, source)
		done <- result{tools, err}
	}()
	var res result
	select {
	case res = <-done:
	case <-ctx.Done():
		res.err = fmt.Errorf("server did not list its tools within %s", timeout)
	}

	// MCP stdio shutdown: close the server's stdin and give it a moment to
	// exit, then kill it. WaitDelay closes the pipes even if a child process
	// the server started keeps them open, which also ends the reader.
	_ = stdin.Close()
	exited := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(exited)
	}()
	select {
	case <-exited:
	case <-time.After(shutdownGrace):
		cancel()
		<-exited
	}

	if res.err != nil {
		if tail := strings.TrimSpace(stderr.String()); tail != "" {
			res.err = fmt.Errorf("%w\nserver stderr:\n%s", res.err, tail)
		}
		return nil, res.err
	}
	return res.tools, nil
}

// tailBuffer keeps the last max bytes written to it.
type tailBuffer struct {
	mu  sync.Mutex
	max int
	buf bytes.Buffer
}

func (b *tailBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.buf.Write(p)
	if extra := b.buf.Len() - b.max; extra > 0 {
		b.buf.Next(extra)
	}
	return len(p), nil
}

func (b *tailBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
