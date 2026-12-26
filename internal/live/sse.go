package live

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"

	"github.com/roei10101/toolsentry/internal/manifest"
)

// sseConn carries JSON-RPC over HTTP+SSE, the remote transport of the
// 2024-11-05 revision that Streamable HTTP replaced. One GET stays open for
// the whole session and carries every message from the server; its first
// event names the URL that takes the client's messages.
type sseConn struct {
	ctx      context.Context
	client   *http.Client
	endpoint string // where messages are posted
	header   http.Header

	// events is fed by a goroutine that reads the stream, so a server that
	// waits for its answer to be read before it acknowledges the request
	// does not block the call. readErr is set before events is closed.
	events  chan event
	readErr error

	nextID int
}

// fetchSSE lists the tools of the server whose event stream is at u.
func fetchSSE(ctx context.Context, client *http.Client, u *url.URL, header http.Header, source string) ([]manifest.Tool, error) {
	// Ending the request is how a client leaves the session. It also stops
	// the reading goroutine.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	req, err := newRequest(ctx, http.MethodGet, u.String(), header, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "text/event-stream")
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("open event stream: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("open event stream: %w", statusError(resp))
	}
	if mediaType, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type")); mediaType != "text/event-stream" {
		return nil, fmt.Errorf("open event stream: unexpected response type %q", mediaType)
	}

	events := newEventReader(io.LimitReader(resp.Body, maxOutput))
	first, err := events.next()
	if err != nil {
		return nil, fmt.Errorf("open event stream: %w", err)
	}
	if first.name != "endpoint" {
		return nil, fmt.Errorf("open event stream: first event is %q, want \"endpoint\"", first.name)
	}
	endpoint, err := messageURL(u, first.data)
	if err != nil {
		return nil, err
	}

	c := &sseConn{ctx: ctx, client: client, endpoint: endpoint, header: header, events: make(chan event)}
	go c.read(events)
	return fetchTools(c, source)
}

// messageURL resolves the URL a server names for messages against the
// stream's own. It must have the same origin: the scan's headers, which
// usually hold a token, are sent there.
func messageURL(stream *url.URL, ref string) (string, error) {
	u, err := stream.Parse(strings.TrimSpace(ref))
	if err != nil {
		return "", fmt.Errorf("message endpoint: %w", err)
	}
	if origin(u) != origin(stream) {
		return "", fmt.Errorf("message endpoint %s is on another origin than the event stream", u.Redacted())
	}
	u.User = stream.User
	return u.String(), nil
}

// origin returns the scheme, host and port of u with the port spelled out.
func origin(u *url.URL) string {
	port := u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[u.Scheme]
	}
	return u.Scheme + "://" + strings.ToLower(u.Hostname()) + ":" + port
}

func (c *sseConn) read(events *eventReader) {
	defer close(c.events)
	for {
		ev, err := events.next()
		if err != nil {
			c.readErr = err
			return
		}
		select {
		case c.events <- ev:
		case <-c.ctx.Done():
			c.readErr = c.ctx.Err()
			return
		}
	}
}

func (c *sseConn) notify(method string, params any) error {
	return c.send(message{JSONRPC: "2.0", Method: method, Params: params}, method)
}

// send posts m. The server only acknowledges it; an answer arrives on the
// event stream.
func (c *sseConn) send(m message, what string) error {
	body, err := json.Marshal(m)
	if err != nil {
		return err
	}
	req, err := newRequest(c.ctx, http.MethodPost, c.endpoint, c.header, body)
	if err != nil {
		return err
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return fmt.Errorf("send %s: %w", what, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("send %s: %w", what, statusError(resp))
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, errorBodyLimit))
	return nil
}

func (c *sseConn) call(method string, params any, result any) error {
	c.nextID++
	id := json.RawMessage(fmt.Sprint(c.nextID))
	sent := make(chan error, 1)
	go func() {
		sent <- c.send(message{JSONRPC: "2.0", ID: id, Method: method, Params: params}, method)
	}()
	for {
		select {
		case err := <-sent:
			if err != nil {
				return err
			}
			sent = nil // acknowledged: only the answer is left to wait for
		case ev, ok := <-c.events:
			if !ok {
				return fmt.Errorf("read %s response: %w", method, c.readErr)
			}
			if ev.name != "" && ev.name != "message" {
				continue // such as the pings some servers send
			}
			m, err := ev.message()
			if err != nil {
				return fmt.Errorf("read %s response: %w", method, err)
			}
			raw, done, err := handleMessage(m, method, id, c.send)
			if err != nil {
				return err
			}
			if !done {
				continue
			}
			if err := json.Unmarshal(raw, result); err != nil {
				return fmt.Errorf("%s: decode result: %w", method, err)
			}
			return nil
		}
	}
}

// predatesStreamableHTTP reports whether err, from posting initialize, is
// what a server with only the HTTP+SSE transport answers: its stream URL
// does not take POST. The spec names these three statuses.
func predatesStreamableHTTP(err error) bool {
	var status *httpStatusError
	if !errors.As(err, &status) {
		return false
	}
	switch status.code {
	case http.StatusBadRequest, http.StatusNotFound, http.StatusMethodNotAllowed:
		return true
	}
	return false
}
