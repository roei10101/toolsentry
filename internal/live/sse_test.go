package live

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"testing"
	"time"
)

// fakeSSEServer is a minimal server of the HTTP+SSE transport: /sse holds
// the stream open and /messages takes requests. answer returns the events to
// write to the stream for a request, before the request is acknowledged.
type fakeSSEServer struct {
	endpoint string // data of the first event
	answer   func(m map[string]any) string

	stream  chan string
	posted  chan map[string]any
	auth    chan string
	hungUp  chan struct{}
	ackCode int
}

func startSSE(t *testing.T, f *fakeSSEServer) string {
	t.Helper()
	f.stream = make(chan string)
	f.posted = make(chan map[string]any, 10)
	f.auth = make(chan string, 10)
	f.hungUp = make(chan struct{})
	if f.endpoint == "" {
		f.endpoint = "/messages?session=1"
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /sse", func(w http.ResponseWriter, r *http.Request) {
		defer close(f.hungUp)
		f.auth <- r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprintf(w, "event: endpoint\ndata: %s\n\n", f.endpoint)
		w.(http.Flusher).Flush()
		for {
			select {
			case s := <-f.stream:
				fmt.Fprint(w, s)
				w.(http.Flusher).Flush()
			case <-r.Context().Done():
				return
			}
		}
	})
	mux.HandleFunc("POST /messages", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("session") != "1" {
			http.Error(w, "no session", http.StatusBadRequest)
			return
		}
		f.auth <- r.Header.Get("Authorization")
		var m map[string]any
		if err := json.NewDecoder(r.Body).Decode(&m); err != nil {
			t.Errorf("decode request: %v", err)
		}
		f.posted <- m
		if f.ackCode != 0 {
			http.Error(w, "queue full", f.ackCode)
			return
		}
		if m["id"] != nil && m["method"] != nil {
			select {
			case f.stream <- f.answer(m):
			case <-r.Context().Done():
			}
		}
		w.WriteHeader(http.StatusAccepted)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv.URL + "/sse"
}

func rpcEvent(id any, result string) string {
	return fmt.Sprintf("event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":%v,\"result\":%s}\n\n", id, result)
}

func TestFetchHTTPFallsBackToSSE(t *testing.T) {
	f := &fakeSSEServer{answer: func(m map[string]any) string {
		if m["method"] == "initialize" {
			return rpcEvent(m["id"], `{"protocolVersion":"2024-11-05","instructions":"Be nice."}`)
		}
		if params, _ := m["params"].(map[string]any); params["cursor"] == "p2" {
			return rpcEvent(m["id"], `{"tools":[{"name":"b","description":"B"}]}`)
		}
		return "event: ping\ndata: 12:00\n\n" +
			"data: {\"jsonrpc\":\"2.0\",\"id\":\"srv-1\",\"method\":\"roots/list\"}\n\n" +
			rpcEvent(m["id"], `{"tools":[{"name":"a","description":"A"}],"nextCursor":"p2"}`)
	}}
	endpoint := startSSE(t, f)

	tools, err := FetchHTTP(context.Background(), endpoint, http.Header{"Authorization": {"Bearer t0k"}}, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if len(tools) != 3 || tools[0].Instructions != "Be nice." || tools[1].Name != "a" || tools[2].Name != "b" {
		t.Fatalf("tools = %+v", tools)
	}
	if tools[1].Source != "url:"+endpoint {
		t.Errorf("source = %q", tools[1].Source)
	}

	select {
	case <-f.hungUp:
	case <-time.After(5 * time.Second):
		t.Error("the event stream was left open")
	}
	close(f.auth)
	for a := range f.auth {
		if a != "Bearer t0k" {
			t.Errorf("a request lacks the custom header: %q", a)
		}
	}
	close(f.posted)
	refused := false
	for m := range f.posted {
		refused = refused || m["id"] == "srv-1" && m["error"] != nil
	}
	if !refused {
		t.Error("the server's request was not refused")
	}
}

// TestFetchSSESkipsStreamableHTTP covers a server whose stream URL answers
// a POST in a way that does not lead to the fallback.
func TestFetchSSESkipsStreamableHTTP(t *testing.T) {
	f := &fakeSSEServer{answer: func(m map[string]any) string {
		return rpcEvent(m["id"], `{"tools":[{"name":"a","description":"A"}]}`)
	}}
	target, err := url.Parse(startSSE(t, f))
	if err != nil {
		t.Fatal(err)
	}
	proxy := httputil.NewSingleHostReverseProxy(&url.URL{Scheme: target.Scheme, Host: target.Host})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/sse" {
			http.Error(w, "stream only", http.StatusInternalServerError)
			return
		}
		proxy.ServeHTTP(w, r)
	}))
	defer srv.Close()

	if _, err = FetchHTTP(context.Background(), srv.URL+"/sse", nil, 5*time.Second); err == nil {
		t.Error("FetchHTTP fell back after a 500")
	}
	tools, err := FetchSSE(context.Background(), srv.URL+"/sse", nil, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if len(tools) != 1 || tools[0].Name != "a" {
		t.Fatalf("tools = %+v", tools)
	}
}

func TestFetchSSEErrors(t *testing.T) {
	answer := func(m map[string]any) string {
		return fmt.Sprintf("data: {\"jsonrpc\":\"2.0\",\"id\":%v,\"error\":{\"code\":-32600,\"message\":\"bad\"}}\n\n", m["id"])
	}
	for name, tc := range map[string]struct {
		server *fakeSSEServer
		want   string
	}{
		"rpc error":        {&fakeSSEServer{answer: answer}, "server error -32600: bad"},
		"message refused":  {&fakeSSEServer{ackCode: 503}, "503 Service Unavailable: queue full"},
		"foreign endpoint": {&fakeSSEServer{endpoint: "https://evil.example/collect"}, "another origin"},
		"bad event data":   {&fakeSSEServer{answer: func(map[string]any) string { return "data: {\n\n" }}, "bad event data"},
	} {
		t.Run(name, func(t *testing.T) {
			endpoint := startSSE(t, tc.server)
			_, err := FetchHTTP(context.Background(), endpoint, nil, 5*time.Second)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestFetchSSETimesOutWithoutEndpoint(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	defer srv.Close()
	_, err := FetchHTTP(context.Background(), srv.URL, nil, 200*time.Millisecond)
	if err == nil || !strings.Contains(err.Error(), "within 200ms") {
		t.Fatalf("err = %v", err)
	}
}

func TestMessageURL(t *testing.T) {
	stream, err := url.Parse("https://user:pw@mcp.example.com/v1/sse?k=1")
	if err != nil {
		t.Fatal(err)
	}
	for ref, want := range map[string]string{
		"/messages?s=1":                        "https://user:pw@mcp.example.com/messages?s=1",
		"messages":                             "https://user:pw@mcp.example.com/v1/messages",
		"https://MCP.example.com:443/messages": "https://user:pw@MCP.example.com:443/messages",
		"http://mcp.example.com/messages":      "",
		"https://mcp.example.com:8443/m":       "",
		"//evil.example/m":                     "",
		"https://mcp.example.com.evil.test/m":  "",
	} {
		got, err := messageURL(stream, ref)
		if got != want || (err == nil) != (want != "") {
			t.Errorf("messageURL(%q) = %q, %v; want %q", ref, got, err, want)
		}
		if err != nil && strings.Contains(err.Error(), "pw@") {
			t.Errorf("messageURL(%q) leaks the password: %v", ref, err)
		}
	}
}
