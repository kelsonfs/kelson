package kelson

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

func decodeJSONReader(r io.Reader, out any) error {
	return json.NewDecoder(r).Decode(out)
}

// SSEStream reads generic Server-Sent Events frames from an HTTP response body.
type SSEStream struct {
	resp    *http.Response
	scanner *bufio.Scanner
}

func newSSEStream(resp *http.Response) *SSEStream {
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	return &SSEStream{resp: resp, scanner: sc}
}

// Next blocks until the next SSE event arrives, returning io.EOF when closed.
func (s *SSEStream) Next() (*SSEEvent, error) {
	eventName := "message"
	eventID := ""
	var dataLines []string

	for s.scanner.Scan() {
		line := strings.TrimSuffix(s.scanner.Text(), "\r")
		if strings.HasPrefix(line, ":") {
			continue
		}
		if line == "" {
			if len(dataLines) > 0 {
				return &SSEEvent{
					Event: eventName,
					ID:    eventID,
					Raw:   json.RawMessage(strings.Join(dataLines, "\n")),
				}, nil
			}
			eventName = "message"
			eventID = ""
			continue
		}
		switch {
		case strings.HasPrefix(line, "event:"):
			eventName = strings.TrimSpace(line[len("event:"):])
		case strings.HasPrefix(line, "id:"):
			eventID = strings.TrimSpace(line[len("id:"):])
		case strings.HasPrefix(line, "data:"):
			dataLines = append(dataLines, strings.TrimPrefix(line[len("data:"):], " "))
		}
	}
	if err := s.scanner.Err(); err != nil {
		return nil, err
	}
	if len(dataLines) > 0 {
		return &SSEEvent{
			Event: eventName,
			ID:    eventID,
			Raw:   json.RawMessage(strings.Join(dataLines, "\n")),
		}, nil
	}
	return nil, io.EOF
}

// Close closes the underlying HTTP response body.
func (s *SSEStream) Close() error {
	return s.resp.Body.Close()
}

// WatchStream reads Server-Sent Events from `/workspaces/{ws}/fs/watch`.
type WatchStream struct {
	inner *SSEStream
}

// Watch opens an SSE stream with optional `Last-Event-ID` / `since_generation` replay.
func (w *Workspace) Watch(ctx context.Context, opts WatchOptions) (*WatchStream, error) {
	if err := w.validateSelf(); err != nil {
		return nil, err
	}
	q := url.Values{"branch": {w.Branch}}
	if opts.SinceGeneration != nil {
		q.Set("since_generation", strconv.FormatUint(*opts.SinceGeneration, 10))
	}
	extra := map[string]string{}
	if opts.LastEventID != "" {
		extra["Last-Event-ID"] = opts.LastEventID
	}
	// Disable client timeout on long-lived SSE stream; rely on ctx cancellation.
	sseClient := *w.client.httpClient
	sseClient.Timeout = 0
	reqClient := *w.client
	reqClient.httpClient = &sseClient

	resp, err := reqClient.doRaw(ctx, http.MethodGet, w.wsPath("/fs/watch"), q, nil, "", "text/event-stream", extra)
	if err != nil {
		return nil, err
	}
	return &WatchStream{inner: newSSEStream(resp)}, nil
}

// Next blocks until the next WatchEvent arrives, returning io.EOF when closed.
func (s *WatchStream) Next() (*WatchEvent, error) {
	ev, err := s.inner.Next()
	if err != nil {
		return nil, err
	}
	return buildWatchEvent(ev.Event, ev.ID, ev.Raw), nil
}

// Close closes the underlying HTTP response body.
func (s *WatchStream) Close() error {
	return s.inner.Close()
}

func buildWatchEvent(eventName, eventID string, rawData json.RawMessage) *WatchEvent {
	ev := &WatchEvent{
		Event: eventName,
		ID:    eventID,
		Raw:   rawData,
	}
	var payload struct {
		WorkspaceID string `json:"workspace_id"`
		Branch      string `json:"branch"`
		Head        string `json:"head"`
		Generation  uint64 `json:"generation"`
		Deleted     *bool  `json:"deleted"`
	}
	if json.Unmarshal(rawData, &payload) == nil {
		ev.WorkspaceID = payload.WorkspaceID
		ev.Branch = payload.Branch
		ev.Head = payload.Head
		ev.Generation = payload.Generation
		ev.Deleted = payload.Deleted
	}
	return ev
}
