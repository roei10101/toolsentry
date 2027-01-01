// Package live fetches tool definitions from a running MCP server, so a
// server can be scanned without first saving its tools/list output.
package live

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/roei10101/toolsentry/internal/manifest"
)

// ProtocolVersion is the MCP revision offered in initialize. Servers that
// speak another revision answer with their own, and tools/list has the same
// shape in every revision so far.
const ProtocolVersion = "2025-06-18"

// maxPages bounds the pagination of each list, so a server that keeps returning
// a cursor cannot keep the scan going forever.
const maxPages = 100

// codeMethodNotFound is the JSON-RPC code for an unknown method.
const codeMethodNotFound = -32601

// RPCError is a JSON-RPC error returned by the server.
type RPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (e *RPCError) Error() string {
	return fmt.Sprintf("server error %d: %s", e.Code, e.Message)
}

type message struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  any             `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *RPCError       `json:"error,omitempty"`
}

// conn is one JSON-RPC exchange with a server, whatever carries it.
type conn interface {
	// call sends a request and decodes the matching response into result.
	call(method string, params any, result any) error
	// notify sends a notification, which gets no response.
	notify(method string, params any) error
}

// session speaks newline-delimited JSON-RPC 2.0, the MCP stdio framing.
type session struct {
	dec    *json.Decoder
	enc    *json.Encoder
	nextID int
}

func newSession(r io.Reader, w io.Writer) *session {
	return &session{dec: json.NewDecoder(r), enc: json.NewEncoder(w)}
}

func (s *session) notify(method string, params any) error {
	return s.enc.Encode(message{JSONRPC: "2.0", Method: method, Params: params})
}

// call sends a request and waits for its response. Notifications the server
// sends in the meantime (logs, progress) are skipped, and requests from the
// server are refused, since a scanner offers no client capabilities.
func (s *session) call(method string, params any, result any) error {
	s.nextID++
	id := json.RawMessage(fmt.Sprint(s.nextID))
	if err := s.enc.Encode(message{JSONRPC: "2.0", ID: id, Method: method, Params: params}); err != nil {
		return fmt.Errorf("send %s: %w", method, err)
	}
	for {
		var m message
		if err := s.dec.Decode(&m); err != nil {
			if errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF
			}
			return fmt.Errorf("read %s response: %w", method, err)
		}
		switch {
		case m.Method != "" && m.ID != nil:
			reply := message{JSONRPC: "2.0", ID: m.ID, Error: &RPCError{Code: codeMethodNotFound, Message: "method not supported by toolsentry"}}
			if err := s.enc.Encode(reply); err != nil {
				return fmt.Errorf("reply to %s: %w", m.Method, err)
			}
		case m.Method != "":
			// A notification: nothing to do.
		case string(m.ID) != string(id):
			return fmt.Errorf("%s: response for unknown request id %s", method, m.ID)
		case m.Error != nil:
			return fmt.Errorf("%s: %w", method, m.Error)
		default:
			if err := json.Unmarshal(m.Result, result); err != nil {
				return fmt.Errorf("%s: decode result: %w", method, err)
			}
			return nil
		}
	}
}

// listTools runs the handshake over stdio framing and collects every page
// of tools/list.
func listTools(r io.Reader, w io.Writer, source string) ([]manifest.Tool, error) {
	return fetchTools(newSession(r, w), source)
}

// fetchTools runs the MCP handshake on s and collects every page of
// tools/list, and of prompts/list if the server offers prompts, tagging
// each entry with source. Instructions in the initialize result come first
// in the list and prompts last.
func fetchTools(s conn, source string) ([]manifest.Tool, error) {
	var server struct {
		Instructions string `json:"instructions"`
		Capabilities struct {
			Prompts any `json:"prompts"`
		} `json:"capabilities"`
	}
	err := s.call("initialize", map[string]any{
		"protocolVersion": ProtocolVersion,
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]string{"name": "toolsentry", "version": "scan"},
	}, &server)
	if err != nil {
		return nil, err
	}
	if err = s.notify("notifications/initialized", nil); err != nil {
		return nil, fmt.Errorf("send initialized: %w", err)
	}

	var tools []manifest.Tool
	if server.Instructions != "" {
		tools = append(tools, manifest.NewInstructions(server.Instructions, source))
	}
	err = eachPage(s, "tools/list", func(p page) { tools = append(tools, p.Tools...) })
	if err != nil {
		return nil, err
	}
	for i := range tools {
		tools[i].Source = source
	}

	// Clients ask for prompts only if the server declares them, and some
	// servers do not answer methods they did not announce.
	if server.Capabilities.Prompts != nil {
		err = eachPage(s, "prompts/list", func(p page) {
			for _, prompt := range p.Prompts {
				tools = append(tools, manifest.NewPrompt(prompt, source))
			}
		})
		if err != nil {
			return nil, err
		}
	}

	if len(tools) == 0 {
		return nil, fmt.Errorf("%s: %w", source, manifest.ErrNoTools)
	}
	return tools, nil
}

// page is a page of tools/list or prompts/list.
type page struct {
	Tools      []manifest.Tool   `json:"tools"`
	Prompts    []manifest.Prompt `json:"prompts"`
	NextCursor string            `json:"nextCursor"`
}

// eachPage calls a list method until the server returns no further cursor
// and passes every page to add. A server without the method has no pages:
// one that offers only prompts may not implement tools/list.
func eachPage(s conn, method string, add func(page)) error {
	cursor := ""
	for n := 0; n < maxPages; n++ {
		var params any
		if cursor != "" {
			params = map[string]string{"cursor": cursor}
		}
		var res page
		if err := s.call(method, params, &res); err != nil {
			var rpcErr *RPCError
			if n == 0 && errors.As(err, &rpcErr) && rpcErr.Code == codeMethodNotFound {
				return nil
			}
			return err
		}
		add(res)
		if res.NextCursor == "" {
			return nil
		}
		if res.NextCursor == cursor {
			return fmt.Errorf("%s: server repeated cursor %q", method, cursor)
		}
		cursor = res.NextCursor
	}
	return fmt.Errorf("%s: gave up after %d pages", method, maxPages)
}
