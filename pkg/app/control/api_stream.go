package control

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/authreins/ztg/internal/auth/login"
	"github.com/authreins/ztg/internal/httpjson"
	"github.com/authreins/ztg/internal/store/postgres"
	"github.com/authreins/ztg/pkg/contracts"
)

const (
	// livePause is how long a new event may wait before it goes to the console.
	livePause = 500 * time.Millisecond
	// livePing is how often a quiet stream shows that it is alive, and how long a user who
	// has signed out can still read it.
	livePing = 15 * time.Second
	// liveWrite is how long a browser may take to accept an event.
	liveWrite = 10 * time.Second
	// liveBacklog is the most that a stream sends at once. It is what the console keeps.
	liveBacklog = 500
	// maxStreams is per tenant and replica.
	maxStreams = 100
)

// streamCount counts the open streams of each tenant.
type streamCount struct {
	mu   sync.Mutex
	open map[contracts.TenantID]int
}

func (s *streamCount) enter(id contracts.TenantID) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.open[id] >= maxStreams {
		return false
	}
	if s.open == nil {
		s.open = map[contracts.TenantID]int{}
	}
	s.open[id]++
	return true
}

func (s *streamCount) leave(id contracts.TenantID) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.open[id]--; s.open[id] == 0 {
		delete(s.open, id)
	}
}

// streamEvent is one server-sent event. A browser that reconnects names the last ID it got.
type streamEvent struct {
	id   string
	data any
}

// stream sends what next returns as server-sent events, until the browser goes away or its user
// has signed out. next is asked again and again, for what came after its last answer.
func (a *App) stream(r *request, kind string, next func() ([]streamEvent, error)) (any, error) {
	if !a.streams.enter(r.tenant) {
		return nil, &httpjson.Problem{Status: http.StatusTooManyRequests, Code: "TOO_MANY_STREAMS", Message: "Too many live views are open. Close one first."}
	}
	defer a.streams.leave(r.tenant)
	events, err := next()
	if err != nil {
		return nil, err
	}

	r.w.Header().Set("Content-Type", "text/event-stream")
	// The console's own server would compress the stream, and so hold events back.
	r.w.Header().Set("Cache-Control", "no-store, no-transform")
	r.w.Header().Set("X-Accel-Buffering", "no") // a proxy such as nginx must pass events on at once
	out := http.NewResponseController(r.w)
	send := func(text string) error {
		if err := out.SetWriteDeadline(time.Now().Add(liveWrite)); err != nil && !errors.Is(err, http.ErrNotSupported) {
			return err
		}
		if _, err := r.w.Write([]byte(text)); err != nil {
			return err
		}
		return out.Flush()
	}
	if send("retry: 1000\n\n") != nil {
		return streamed{}, nil
	}
	pause := time.NewTicker(livePause)
	defer pause.Stop()
	ping := time.NewTicker(cmp.Or(a.cfg.livePing, livePing))
	defer ping.Stop()
	for {
		for _, e := range events {
			data, err := json.Marshal(e.data) // on one line, as the format needs
			if err != nil {
				a.log.ErrorContext(r.Context(), "live_stream_failed", "id", e.id, "error", err)
				return streamed{}, nil
			}
			if send(fmt.Sprintf("id: %s\nevent: %s\ndata: %s\n\n", e.id, kind, data)) != nil {
				return streamed{}, nil
			}
		}
		events = nil
		select {
		case <-r.Context().Done():
			return streamed{}, nil
		case <-a.stopping:
			return streamed{}, nil
		case <-ping.C:
			if !login.StillSignedIn(a.auth, a.store, r.Request, contracts.RoleViewer) || send(": ping\n\n") != nil {
				return streamed{}, nil
			}
		case <-pause.C:
			if events, err = next(); err != nil {
				if r.Context().Err() == nil {
					a.log.ErrorContext(r.Context(), "live_stream_failed", "error", err)
				}
				return streamed{}, nil
			}
		}
	}
}

// resumeAfter is the ID of the last event that the browser has, or empty.
func resumeAfter(r *request) string {
	return cmp.Or(r.Header.Get("Last-Event-ID"), r.URL.Query().Get("after"))
}

// streamLive sends each new row of the audit log. The event's ID is the row's sequence number,
// which has no gaps. A browser that missed more than liveBacklog gets the newest. Without an ID,
// the stream starts with the next event.
//
// shortcut: each stream asks Postgres twice a second, revisit when hundreds are open.
func (a *App) streamLive(r *request) (any, error) {
	after := resumeAfter(r)
	last, err := strconv.ParseInt(cmp.Or(after, "0"), 10, 64)
	if err != nil || last < 0 {
		return nil, invalid("after must be the sequence number of an event.")
	}
	newest, err := a.store.AuditEntries(r.Context(), postgres.AuditFilter{Limit: 1})
	if err != nil {
		return nil, err
	}
	head := int64(0)
	if len(newest) > 0 {
		head = newest[0].Seq
	}
	if after == "" || last > head { // the log is shorter if the database was restored
		last = head
	}
	return a.stream(r, "audit", func() ([]streamEvent, error) {
		entries, err := a.store.AuditEntries(r.Context(), postgres.AuditFilter{After: last, Limit: liveBacklog})
		var events []streamEvent
		for _, e := range slices.Backward(entries) {
			last = e.Seq
			events = append(events, streamEvent{strconv.FormatInt(e.Seq, 10), viewEntry(e)})
		}
		return events, err
	})
}

var logID = regexp.MustCompile(`^[0-9]{1,19}-[0-9]{1,19}$`)

// streamLogs sends what the runtimes have logged about the tenant's calls. Without an ID, it
// starts with the newest lines that are there.
//
// shortcut: each stream asks Redis twice a second, revisit when hundreds are open.
func (a *App) streamLogs(r *request) (any, error) {
	last := resumeAfter(r)
	if last != "" && !logID.MatchString(last) {
		return nil, invalid("after must be the ID of a log line.")
	}
	return a.stream(r, "log", func() ([]streamEvent, error) {
		ctx, cancel := r.status()
		defer cancel()
		entries, err := a.bus.Logs(ctx, r.tenant, last, liveBacklog)
		var events []streamEvent
		for _, e := range entries {
			last = e.ID
			events = append(events, streamEvent{e.ID, e.LogLine})
		}
		return events, err
	})
}
