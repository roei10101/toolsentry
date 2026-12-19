package live

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeHTTPServer is a minimal Streamable HTTP MCP server. respond decides
// how each request is answered; the server records what it received.
type fakeHTTPServer struct {
	t       *testing.T
	respond func(w http.ResponseWriter, m map[string]any)

	mu      sync.Mutex
	methods []string
	headers []http.Header
	deleted bool
	replies []map[string]any
}

func (f *fakeHTTPServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	locked := true
	defer func() {
		if locked {
			f.mu.Unlock()
		}
	}()
	if r.Method == http.MethodDelete {
		f.deleted = r.Header.Get(sessionHeader) == "sess-1"
		return
	}
	var m map[string]any
	if err := json.NewDecoder(r.Body).Decode(&m); err != nil {
		f.t.Errorf("decode request: %v", err)
		return
	}
	f.headers = append(f.headers, r.Header.Clone())
	if _, isReply := m["error"]; isReply {
		f.replies = append(f.replies, m)
		w.WriteHeader(http.StatusAccepted)
		return
	}
	f.methods = append(f.methods, m["method"].(string))
	if _, ok := m["id"]; !ok {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	// Unlock before answering: a streamed answer may make the client post
	// a reply while it is still being read.
	f.mu.Unlock()
	locked = false
	f.respond(w, m)
}

func writeJSON(w http.ResponseWriter, id any, result string) {
	w.Header().Set("Content-Type", "application/json")
	fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%v,"result":%s}`, id, result)
}

const initResult = `{"protocolVersion":"2025-03-26","capabilities":{"tools":{}},"serverInfo":{"name":"t","version":"1"}}`

func TestFetchHTTPJSONResponses(t *testing.T) {
	f := &fakeHTTPServer{t: t}
	f.respond = func(w http.ResponseWriter, m map[string]any) {
		switch m["method"] {
		case "initialize":
			w.Header().Set(sessionHeader, "sess-1")
			writeJSON(w, m["id"], initResult)
		case "tools/list":
			if params, _ := m["params"].(map[string]any); params["cursor"] == "p2" {
				writeJSON(w, m["id"], `{"tools":[{"name":"b","description":"B"}]}`)
				return
			}
			writeJSON(w, m["id"], `{"tools":[{"name":"a","description":"A"}],"nextCursor":"p2"}`)
		}
	}
	srv := httptest.NewServer(f)
	defer srv.Close()

	header := http.Header{"Authorization": {"Bearer t0k"}}
	tools, err := FetchHTTP(context.Background(), srv.URL+"/mcp", header, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if len(tools) != 2 || tools[0].Name != "a" || tools[1].Name != "b" || tools[0].Source != "url:"+srv.URL+"/mcp" {
		t.Fatalf("tools = %+v", tools)
	}
	if got, want := strings.Join(f.methods, " "), "initialize notifications/initialized tools/list tools/list"; got != want {
		t.Fatalf("methods = %q, want %q", got, want)
	}
	for i, h := range f.headers {
		if h.Get("Authorization") != "Bearer t0k" {
			t.Errorf("request %d: missing custom header", i)
		}
		if !strings.Contains(h.Get("Accept"), "text/event-stream") {
			t.Errorf("request %d: Accept = %q", i, h.Get("Accept"))
		}
		if i == 0 {
			if h.Get(sessionHeader) != "" || h.Get(protocolHeader) != "" {
				t.Error("initialize must not carry a session or protocol header")
			}
			continue
		}
		if h.Get(sessionHeader) != "sess-1" || h.Get(protocolHeader) != "2025-03-26" {
			t.Errorf("request %d: session %q, protocol %q", i, h.Get(sessionHeader), h.Get(protocolHeader))
		}
	}
	if !f.deleted {
		t.Error("session was not ended with DELETE")
	}
}

func TestFetchHTTPEventStream(t *testing.T) {
	f := &fakeHTTPServer{t: t}
	f.respond = func(w http.ResponseWriter, m map[string]any) {
		if m["method"] == "initialize" {
			writeJSON(w, m["id"], initResult)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		id := m["id"]
		fmt.Fprint(w, ": keep-alive\n\n")
		fmt.Fprint(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{}}\n\n")
		fmt.Fprint(w, "data: {\"jsonrpc\":\"2.0\",\"id\":\"srv-1\",\"method\":\"sampling/createMessage\",\"params\":{}}\r\n\r\n")
		// The response split over two data lines, without a final blank line.
		fmt.Fprintf(w, "id: 7\ndata: {\"jsonrpc\":\"2.0\",\"id\":%v,\ndata: \"result\":{\"tools\":[{\"name\":\"s\",\"description\":\"S\"}]}}", id)
	}
	srv := httptest.NewServer(f)
	defer srv.Close()

	tools, err := FetchHTTP(context.Background(), srv.URL, nil, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if len(tools) != 1 || tools[0].Name != "s" {
		t.Fatalf("tools = %+v", tools)
	}
	if len(f.replies) != 1 || f.replies[0]["id"] != "srv-1" {
		t.Fatalf("server request was not refused: %+v", f.replies)
	}
	if f.deleted {
		t.Error("DELETE sent without a session")
	}
}

func TestFetchHTTPErrors(t *testing.T) {
	cases := map[string]struct {
		handler http.HandlerFunc
		want    string
	}{
		"status": {
			handler: func(w http.ResponseWriter, _ *http.Request) {
				http.Error(w, "missing token", http.StatusUnauthorized)
			},
			want: "401 Unauthorized: missing token",
		},
		"html error page": {
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "text/html")
				w.WriteHeader(http.StatusNotFound)
				io.WriteString(w, "<!DOCTYPE html><p>Cannot POST /nope</p>")
			},
			want: "server answered 404 Not Found",
		},
		"content type": {
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "text/html")
				io.WriteString(w, "<html>")
			},
			want: `unexpected response type "text/html"`,
		},
		"rpc error": {
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				io.WriteString(w, `{"jsonrpc":"2.0","id":1,"error":{"code":-32600,"message":"bad"}}`)
			},
			want: "server error -32600: bad",
		},
		"stream ends early": {
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "text/event-stream")
				io.WriteString(w, ": nothing\n\n")
			},
			want: "unexpected EOF",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(tc.handler)
			defer srv.Close()
			_, err := FetchHTTP(context.Background(), srv.URL, nil, 5*time.Second)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestFetchHTTPTimeout(t *testing.T) {
	block := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-block:
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()
	defer close(block)

	_, err := FetchHTTP(context.Background(), srv.URL, nil, 100*time.Millisecond)
	if err == nil || !strings.Contains(err.Error(), "within 100ms") {
		t.Fatalf("err = %v", err)
	}
}

func TestFetchHTTPRejectsBadURLs(t *testing.T) {
	for _, u := range []string{"ftp://example.com/mcp", "/relative", "http://"} {
		if _, err := FetchHTTP(context.Background(), u, nil, time.Second); err == nil {
			t.Errorf("%q: expected an error", u)
		}
	}
}

func TestFetchHTTPRedactsPassword(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m map[string]any
		_ = json.NewDecoder(r.Body).Decode(&m)
		switch m["method"] {
		case "initialize":
			writeJSON(w, m["id"], initResult)
		case "tools/list":
			writeJSON(w, m["id"], `{"tools":[{"name":"a","description":"A"}]}`)
		default:
			w.WriteHeader(http.StatusAccepted)
		}
	}))
	defer srv.Close()

	u := strings.Replace(srv.URL, "http://", "http://user:s3cret@", 1)
	tools, err := FetchHTTP(context.Background(), u, nil, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(tools[0].Source, "s3cret") {
		t.Fatalf("source leaks the password: %s", tools[0].Source)
	}
}
