package live

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/roei10101/toolsentry/internal/manifest"
)

// Header names defined by the MCP Streamable HTTP transport.
const (
	sessionHeader  = "Mcp-Session-Id"
	protocolHeader = "MCP-Protocol-Version"
)

// errorBodyLimit is how much of an unexpected HTTP response body is quoted
// in the error message.
const errorBodyLimit = 512

// FetchHTTP lists the tools of the MCP server at endpoint. It speaks the
// Streamable HTTP transport and falls back to the older HTTP+SSE one if
// the server turns out not to know it. header is added to every request,
// for example to pass an Authorization token. The whole exchange must
// finish within timeout. The returned tools carry "url:<endpoint>" as
// their source, with any password in the URL redacted.
func FetchHTTP(ctx context.Context, endpoint string, header http.Header, timeout time.Duration) ([]manifest.Tool, error) {
	return fetchRemote(ctx, endpoint, timeout, func(ctx context.Context, u *url.URL, source string) ([]manifest.Tool, error) {
		c := &httpConn{ctx: ctx, client: http.DefaultClient, endpoint: u.String(), header: header}
		tools, err := fetchTools(c, source)
		c.close()
		if c.protocol != "" || !predatesStreamableHTTP(err) {
			return tools, err
		}
		tools, sseErr := fetchSSE(ctx, http.DefaultClient, u, header, source)
		if sseErr != nil {
			return nil, fmt.Errorf("%w (as an HTTP+SSE server: %w)", err, sseErr)
		}
		return tools, nil
	})
}

// FetchSSE is FetchHTTP for a server known to use the HTTP+SSE transport,
// with endpoint being the URL of its event stream.
func FetchSSE(ctx context.Context, endpoint string, header http.Header, timeout time.Duration) ([]manifest.Tool, error) {
	return fetchRemote(ctx, endpoint, timeout, func(ctx context.Context, u *url.URL, source string) ([]manifest.Tool, error) {
		return fetchSSE(ctx, http.DefaultClient, u, header, source)
	})
}

// fetchRemote runs fetch for the server at endpoint and stops it after
// timeout.
func fetchRemote(ctx context.Context, endpoint string, timeout time.Duration,
	fetch func(ctx context.Context, u *url.URL, source string) ([]manifest.Tool, error),
) ([]manifest.Tool, error) {
	u, err := url.Parse(endpoint)
	if err != nil {
		return nil, fmt.Errorf("server URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" || u.Host == "" {
		return nil, fmt.Errorf("server URL %q: want an absolute http or https URL", endpoint)
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	tools, err := fetch(ctx, u, "url:"+u.Redacted())
	if err != nil && ctx.Err() != nil {
		return nil, fmt.Errorf("server did not list its tools within %s: %w", timeout, err)
	}
	return tools, err
}

// httpConn carries JSON-RPC over MCP Streamable HTTP: every message is a
// POST to one endpoint, and the server answers a request either with a
// JSON body or with an SSE stream that ends in the response.
type httpConn struct {
	ctx      context.Context
	client   *http.Client
	endpoint string
	header   http.Header

	sessionID string // assigned by the server in the initialize response
	protocol  string // negotiated in initialize, sent on later requests
	nextID    int
}

func (c *httpConn) newRequest(method string, body []byte) (*http.Request, error) {
	req, err := newRequest(c.ctx, method, c.endpoint, c.header, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json, text/event-stream")
	if c.sessionID != "" {
		req.Header.Set(sessionHeader, c.sessionID)
	}
	if c.protocol != "" {
		req.Header.Set(protocolHeader, c.protocol)
	}
	return req, nil
}

// newRequest builds a request that carries header and, if body is not nil,
// a JSON body.
func newRequest(ctx context.Context, method, endpoint string, header http.Header, body []byte) (*http.Request, error) {
	var r io.Reader
	if body != nil {
		r = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, r)
	if err != nil {
		return nil, err
	}
	for k, vs := range header {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return req, nil
}

func (c *httpConn) post(m message) (*http.Response, error) {
	body, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	req, err := c.newRequest(http.MethodPost, body)
	if err != nil {
		return nil, err
	}
	return c.client.Do(req)
}

// notify posts a message that expects no JSON-RPC response; the server
// acknowledges it with 202 Accepted.
func (c *httpConn) notify(method string, params any) error {
	return c.send(message{JSONRPC: "2.0", Method: method, Params: params}, method)
}

func (c *httpConn) send(m message, what string) error {
	resp, err := c.post(m)
	if err != nil {
		return fmt.Errorf("send %s: %w", what, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted && resp.StatusCode != http.StatusOK {
		return fmt.Errorf("send %s: %w", what, statusError(resp))
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxOutput))
	return nil
}

func (c *httpConn) call(method string, params any, result any) error {
	c.nextID++
	id := json.RawMessage(fmt.Sprint(c.nextID))
	resp, err := c.post(message{JSONRPC: "2.0", ID: id, Method: method, Params: params})
	if err != nil {
		return fmt.Errorf("send %s: %w", method, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: %w", method, statusError(resp))
	}
	if sid := resp.Header.Get(sessionHeader); sid != "" {
		c.sessionID = sid
	}

	body := io.LimitReader(resp.Body, maxOutput)
	mediaType, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	var raw json.RawMessage
	switch mediaType {
	case "application/json":
		raw, err = c.readJSON(body, method, id)
	case "text/event-stream":
		raw, err = c.readStream(body, method, id)
	default:
		return fmt.Errorf("%s: unexpected response type %q", method, mediaType)
	}
	if err != nil {
		return err
	}
	if err := json.Unmarshal(raw, result); err != nil {
		return fmt.Errorf("%s: decode result: %w", method, err)
	}
	if method == "initialize" {
		var ack struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		if json.Unmarshal(raw, &ack) == nil {
			c.protocol = ack.ProtocolVersion
		}
	}
	return nil
}

func (c *httpConn) readJSON(body io.Reader, method string, id json.RawMessage) (json.RawMessage, error) {
	var m message
	if err := json.NewDecoder(body).Decode(&m); err != nil {
		return nil, fmt.Errorf("read %s response: %w", method, err)
	}
	raw, done, err := c.handle(m, method, id)
	if err == nil && !done {
		err = fmt.Errorf("%s: response body held no response", method)
	}
	return raw, err
}

// readStream reads SSE events until the response to id arrives. Each event's
// data is one JSON-RPC message; event names are ignored.
func (c *httpConn) readStream(body io.Reader, method string, id json.RawMessage) (json.RawMessage, error) {
	events := newEventReader(body)
	for {
		ev, err := events.next()
		if err != nil {
			return nil, fmt.Errorf("read %s response: %w", method, err)
		}
		m, err := ev.message()
		if err != nil {
			return nil, fmt.Errorf("read %s response: %w", method, err)
		}
		if raw, done, err := c.handle(m, method, id); err != nil || done {
			return raw, err
		}
	}
}

func (c *httpConn) handle(m message, method string, id json.RawMessage) (json.RawMessage, bool, error) {
	return handleMessage(m, method, id, c.send)
}

// handleMessage applies the same rules as the stdio session to a message
// that arrives while a call waits for the response to id: notifications
// are skipped, server requests are refused through send, and the response
// ends the call.
func handleMessage(m message, method string, id json.RawMessage, send func(m message, what string) error) (json.RawMessage, bool, error) {
	switch {
	case m.Method != "" && m.ID != nil:
		reply := message{JSONRPC: "2.0", ID: m.ID, Error: &RPCError{Code: codeMethodNotFound, Message: "method not supported by toolsentry"}}
		return nil, false, send(reply, "reply to "+m.Method)
	case m.Method != "":
		return nil, false, nil
	case string(m.ID) != string(id):
		return nil, false, fmt.Errorf("%s: response for unknown request id %s", method, m.ID)
	case m.Error != nil:
		return nil, false, fmt.Errorf("%s: %w", method, m.Error)
	}
	return m.Result, true, nil
}

// close ends the server-side session, if the server assigned one. It is
// best effort: servers may answer 405 when they do not allow clients to end
// sessions.
func (c *httpConn) close() {
	if c.sessionID == "" || c.ctx.Err() != nil {
		return
	}
	req, err := c.newRequest(http.MethodDelete, nil)
	if err != nil {
		return
	}
	if resp, err := c.client.Do(req); err == nil {
		_ = resp.Body.Close()
	}
}

// httpStatusError is an HTTP response with a status that ends the exchange.
type httpStatusError struct {
	code   int
	status string // such as "404 Not Found"
	detail string // what the body says, may be empty
}

func (e *httpStatusError) Error() string {
	if e.detail == "" {
		return "server answered " + e.status
	}
	return "server answered " + e.status + ": " + e.detail
}

// statusError describes a failed HTTP exchange. A short plain-text or JSON
// body usually says why (a missing token, a wrong path) and is quoted; an
// HTML error page is not, since it would only bury the status line.
func statusError(resp *http.Response) error {
	e := &httpStatusError{code: resp.StatusCode, status: resp.Status}
	mediaType, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if mediaType == "text/plain" || mediaType == "application/json" {
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, errorBodyLimit))
		e.detail = strings.Join(strings.Fields(string(snippet)), " ")
	}
	return e
}
