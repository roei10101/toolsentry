package live

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

// event is one server-sent event. The id and retry fields are dropped,
// since a scan never resumes a stream.
type event struct {
	name string // empty means "message"
	data string
}

// message decodes the JSON-RPC message an event carries.
func (e event) message() (message, error) {
	var m message
	if err := json.Unmarshal([]byte(e.data), &m); err != nil {
		return message{}, fmt.Errorf("bad event data: %w", err)
	}
	return m, nil
}

// eventReader splits an SSE stream into events.
type eventReader struct{ r *bufio.Reader }

func newEventReader(r io.Reader) *eventReader {
	return &eventReader{r: bufio.NewReader(r)}
}

// next returns the next event that has data. An event cut short by the end
// of the stream still counts, because some servers leave out the final
// blank line. After the last one the error is io.ErrUnexpectedEOF: callers
// only read on while they are waiting for something.
func (e *eventReader) next() (event, error) {
	var ev event
	var data []string
	for {
		line, err := e.r.ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return event{}, err
		}
		eof := err != nil
		line = strings.TrimRight(line, "\r\n")
		field, value, _ := strings.Cut(line, ":")
		value = strings.TrimPrefix(value, " ")
		switch field {
		case "event":
			ev.name = value
		case "data":
			data = append(data, value)
		}
		if line != "" && !eof {
			continue
		}
		if len(data) > 0 {
			ev.data = strings.Join(data, "\n")
			return ev, nil
		}
		if eof {
			return event{}, io.ErrUnexpectedEOF
		}
		ev.name = "" // an event without data is dropped along with its name
	}
}
