package redis

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	goredis "github.com/redis/go-redis/v9"

	"github.com/authreins/ztg/pkg/contracts"
)

const (
	// maxLogLines is roughly how many lines a tenant's log keeps, and logKeep for how long
	// after the last one.
	maxLogLines = 1000
	logKeep     = 24 * time.Hour
)

// TenantLog is a line that one tenant may see. Its text must already be redacted.
type TenantLog struct {
	Tenant contracts.TenantID
	Line   contracts.LogLine
}

// LogEntry is a line of a tenant's log. A later one has a higher ID.
type LogEntry struct {
	ID string
	contracts.LogLine
}

func logKey(id contracts.TenantID) string { return tenantPrefix(id) + "runtime:logs" }

// AppendLogs adds each line to its tenant's log. After engine.ErrCoordUnavailable it is worth
// trying again, and some lines may then be there twice. After any other error it is not.
func (b *Bus) AppendLogs(ctx context.Context, lines []TenantLog) error {
	pipe := b.rdb.Pipeline()
	for _, l := range lines {
		if l.Tenant.IsZero() {
			return errors.New("a log line needs a tenant")
		}
		data, err := json.Marshal(l.Line)
		if err != nil {
			return fmt.Errorf("encode a log line: %w", err)
		}
		pipe.XAdd(ctx, &goredis.XAddArgs{Stream: logKey(l.Tenant), MaxLen: maxLogLines, Approx: true, Values: []string{"line", string(data)}})
		pipe.Expire(ctx, logKey(l.Tenant), logKeep)
	}
	_, err := pipe.Exec(ctx)
	if refusal, ok := errors.AsType[goredis.Error](err); ok {
		return fmt.Errorf("redis refused a log line: %w", refusal)
	}
	if err != nil {
		return unavailable(err)
	}
	return nil
}

// Logs returns the newest lines of a tenant that came after the entry with the ID after, the
// oldest first. An empty ID stands for the beginning.
func (b *Bus) Logs(ctx context.Context, tenant contracts.TenantID, after string, limit int64) ([]LogEntry, error) {
	if tenant.IsZero() {
		return nil, errors.New("a tenant is required")
	}
	from := "-"
	if after != "" {
		from = "(" + after
	}
	messages, err := b.rdb.XRevRangeN(ctx, logKey(tenant), "+", from, limit).Result()
	if err != nil {
		return nil, unavailable(err)
	}
	var entries []LogEntry
	for _, m := range slices.Backward(messages) {
		e := LogEntry{ID: m.ID}
		// Newer runtimes may say more than this knows.
		if err := json.Unmarshal([]byte(field(m, "line")), &e.LogLine); err != nil {
			e.LogLine = contracts.LogLine{Level: "ERROR", Message: "this log line cannot be read"}
		}
		entries = append(entries, e)
	}
	return entries, nil
}
