package control

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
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

// streamLive sends each new row of the audit log as a server-sent event. The event's ID is
// the row's sequence number, which has no gaps. A browser that reconnects sends the last one
// it got, and goes on from there. If it missed more than liveBacklog, it gets the newest.
//
// shortcut: each stream asks Postgres twice a second, revisit when hundreds are open.
func (a *App) streamLive(r *request) (any, error) {
	last, resume, err := streamStart(r)
	if err != nil {
		return nil, err
	}
	if !a.streams.enter(r.tenant) {
		return nil, &httpjson.Problem{Status: http.StatusTooManyRequests, Code: "TOO_MANY_STREAMS", Message: "Too many live views are open. Close one first."}
	}
	defer a.streams.leave(r.tenant)
	newest, err := a.store.AuditEntries(r.Context(), postgres.AuditFilter{Limit: 1})
	if err != nil {
		return nil, err
	}
	head := int64(0)
	if len(newest) > 0 {
		head = newest[0].Seq
	}
	if !resume || last > head { // the log is shorter if the database was restored
		last = head
	}

	r.w.Header().Set("Content-Type", "text/event-stream")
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
		entries, err := a.store.AuditEntries(r.Context(), postgres.AuditFilter{After: last, Limit: liveBacklog})
		if err != nil {
			if r.Context().Err() == nil {
				a.log.ErrorContext(r.Context(), "live_stream_failed", "error", err)
			}
			return streamed{}, nil
		}
		for _, e := range slices.Backward(entries) {
			data, err := json.Marshal(viewEntry(e)) // on one line, as the format needs
			if err != nil {
				a.log.ErrorContext(r.Context(), "live_stream_failed", "seq", e.Seq, "error", err)
				return streamed{}, nil
			}
			if send(fmt.Sprintf("id: %d\nevent: audit\ndata: %s\n\n", e.Seq, data)) != nil {
				return streamed{}, nil
			}
			last = e.Seq
		}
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
		}
	}
}

// streamStart returns the last event that the browser has. Without one, the stream starts
// with the next event.
func streamStart(r *request) (last int64, resume bool, err error) {
	s := cmp.Or(r.Header.Get("Last-Event-ID"), r.URL.Query().Get("after"))
	if s == "" {
		return 0, false, nil
	}
	last, err = strconv.ParseInt(s, 10, 64)
	if err != nil || last < 0 {
		return 0, false, invalid("after must be the sequence number of an event.")
	}
	return last, true, nil
}
