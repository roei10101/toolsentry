package live

import (
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"
)

func TestEventReader(t *testing.T) {
	stream := ": comment\n\n" +
		"event: endpoint\ndata: /messages?id=1\n\n" +
		"event: ping\n\n" + // no data: dropped, and its name must not stick
		"id: 7\r\ndata:{\r\ndata: }\r\n\r\n" +
		"data: last" // cut off without a blank line
	r := newEventReader(strings.NewReader(stream))
	want := []event{
		{name: "endpoint", data: "/messages?id=1"},
		{data: "{\n}"},
		{data: "last"},
	}
	var got []event
	for {
		ev, err := r.next()
		if err != nil {
			if !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatalf("err = %v", err)
			}
			break
		}
		got = append(got, ev)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("events = %q, want %q", got, want)
	}
}
