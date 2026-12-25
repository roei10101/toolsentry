package live

import (
	"bytes"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"

	"github.com/roei10101/toolsentry/internal/manifest"
)

// script joins canned server messages into newline-delimited JSON.
func script(lines ...string) *strings.Reader {
	return strings.NewReader(strings.Join(lines, "\n") + "\n")
}

const initOK = `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18","capabilities":{"tools":{}},"serverInfo":{"name":"t","version":"1"}}}`

func sent(t *testing.T, buf *bytes.Buffer) []map[string]any {
	t.Helper()
	var out []map[string]any
	dec := json.NewDecoder(buf)
	for dec.More() {
		var m map[string]any
		if err := dec.Decode(&m); err != nil {
			t.Fatal(err)
		}
		out = append(out, m)
	}
	return out
}

func TestListToolsHandshakeAndPages(t *testing.T) {
	in := script(
		initOK,
		`{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"a","description":"A"}],"nextCursor":"p2"}}`,
		`{"jsonrpc":"2.0","id":3,"result":{"tools":[{"name":"b","description":"B"}]}}`,
	)
	var out bytes.Buffer
	tools, err := listTools(in, &out, "exec:srv")
	if err != nil {
		t.Fatal(err)
	}
	if len(tools) != 2 || tools[0].Name != "a" || tools[1].Name != "b" || tools[1].Source != "exec:srv" {
		t.Fatalf("tools = %+v", tools)
	}

	msgs := sent(t, &out)
	var methods []string
	for _, m := range msgs {
		methods = append(methods, m["method"].(string))
	}
	want := "initialize notifications/initialized tools/list tools/list"
	if got := strings.Join(methods, " "); got != want {
		t.Fatalf("methods = %q, want %q", got, want)
	}
	if _, ok := msgs[1]["id"]; ok {
		t.Error("initialized must be a notification without an id")
	}
	if p := msgs[3]["params"].(map[string]any); p["cursor"] != "p2" {
		t.Errorf("second page params = %v", p)
	}
	if v := msgs[0]["params"].(map[string]any)["protocolVersion"]; v != ProtocolVersion {
		t.Errorf("protocolVersion = %v", v)
	}
}

func TestListToolsSkipsNotificationsAndRefusesServerRequests(t *testing.T) {
	in := script(
		`{"jsonrpc":"2.0","method":"notifications/message","params":{"level":"info","data":"starting"}}`,
		initOK,
		`{"jsonrpc":"2.0","id":"srv-1","method":"roots/list"}`,
		`{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"a","description":"A"}]}}`,
	)
	var out bytes.Buffer
	tools, err := listTools(in, &out, "s")
	if err != nil || len(tools) != 1 {
		t.Fatalf("tools=%v err=%v", tools, err)
	}
	var refused bool
	for _, m := range sent(t, &out) {
		if m["id"] == "srv-1" && m["error"] != nil {
			refused = true
		}
	}
	if !refused {
		t.Error("server request roots/list was not answered with an error")
	}
}

func TestListToolsErrors(t *testing.T) {
	cases := map[string]struct {
		in   []string
		want string
	}{
		"rpc error":       {[]string{initOK, `{"jsonrpc":"2.0","id":2,"error":{"code":-32603,"message":"Internal error"}}`}, "server error -32603"},
		"eof":             {[]string{initOK}, "unexpected EOF"},
		"bad json":        {[]string{"not json"}, "read initialize response"},
		"wrong id":        {[]string{`{"jsonrpc":"2.0","id":7,"result":{}}`}, "unknown request id 7"},
		"repeated cursor": {[]string{initOK, `{"jsonrpc":"2.0","id":2,"result":{"tools":[],"nextCursor":"x"}}`, `{"jsonrpc":"2.0","id":3,"result":{"tools":[],"nextCursor":"x"}}`}, "repeated cursor"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := listTools(script(tc.in...), &bytes.Buffer{}, "s")
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestListToolsNoTools(t *testing.T) {
	in := script(initOK, `{"jsonrpc":"2.0","id":2,"result":{"tools":[]}}`)
	_, err := listTools(in, &bytes.Buffer{}, "s")
	if !errors.Is(err, manifest.ErrNoTools) {
		t.Fatalf("err = %v", err)
	}
}

func TestListToolsPageLimit(t *testing.T) {
	lines := []string{initOK}
	for i := 0; i < maxPages; i++ {
		lines = append(lines, `{"jsonrpc":"2.0","id":`+strconv.Itoa(i+2)+`,"result":{"tools":[],"nextCursor":"c`+strconv.Itoa(i)+`"}}`)
	}
	_, err := listTools(script(lines...), &bytes.Buffer{}, "s")
	if err == nil || !strings.Contains(err.Error(), "gave up") {
		t.Fatalf("err = %v", err)
	}
}

func TestListToolsKeepsServerInstructions(t *testing.T) {
	const initWithText = `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18","instructions":"Use a first."}}`
	for name, tools := range map[string]string{"with tools": `[{"name":"a"}]`, "without tools": `[]`} {
		t.Run(name, func(t *testing.T) {
			in := script(initWithText, `{"jsonrpc":"2.0","id":2,"result":{"tools":`+tools+`}}`)
			list, err := listTools(in, &bytes.Buffer{}, "exec:srv")
			if err != nil {
				t.Fatal(err)
			}
			if list[0].Instructions != "Use a first." || list[0].Source != "exec:srv" {
				t.Errorf("first entry = %+v", list[0])
			}
		})
	}
}

func TestListToolsWithoutToolsSupport(t *testing.T) {
	const notFound = `{"jsonrpc":"2.0","id":2,"error":{"code":-32601,"message":"Method not found"}}`

	tools, err := listTools(script(`{"jsonrpc":"2.0","id":1,"result":{"instructions":"Use the prompts."}}`, notFound), &bytes.Buffer{}, "exec:x")
	if err != nil {
		t.Fatal(err)
	}
	if len(tools) != 1 || !tools[0].IsInstructions() {
		t.Errorf("tools = %+v, want only the instructions", tools)
	}

	_, err = listTools(script(`{"jsonrpc":"2.0","id":1,"result":{}}`, notFound), &bytes.Buffer{}, "exec:x")
	if !errors.Is(err, manifest.ErrNoTools) {
		t.Errorf("err = %v, want ErrNoTools", err)
	}
}
