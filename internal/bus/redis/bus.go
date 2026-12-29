package redis

import (
	"context"
	"embed"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"time"

	goredis "github.com/redis/go-redis/v9"
	"github.com/redis/go-redis/v9/logging"

	"github.com/authreins/ztg/internal/engine"
	"github.com/authreins/ztg/pkg/contracts"
)

// go-redis prints every failed connection to stderr. The callers log the same errors, but in
// ZTG's own format and not on every try.
func init() { logging.Disable() }

//go:embed scripts/*.lua
var scriptFiles embed.FS

func script(name string) *goredis.Script {
	src := ""
	for _, file := range []string{"common", name} {
		data, err := scriptFiles.ReadFile("scripts/" + file + ".lua")
		if err != nil {
			panic(err) // the file is missing from the binary
		}
		src += string(data) + "\n"
	}
	return goredis.NewScript(src)
}

var (
	reserveScript = script("reserve")
	sendScript    = script("send")
	settleScript  = script("settle")
	sweepScript   = script("sweep")
	revokeScript  = script("revoke")
	decideScript  = script("decide")
	bundleScript  = script("bundle")
	restoreScript = script("restore")
)

// Bus is the state that all runtimes and ztg-control share. Every change to a tenant's
// state is one atomic script, so parallel calls on any number of runtimes cannot overspend.
type Bus struct {
	rdb goredis.UniversalClient
	// Tests change these. A nil now means Redis's own clock.
	now              func() time.Time
	poll, auditRetry time.Duration
}

var _ engine.Bus = (*Bus)(nil)

func NewBus(rdb goredis.UniversalClient) *Bus {
	return &Bus{rdb: rdb, poll: approvalPoll, auditRetry: auditRetry}
}

// Open connects on first use, so it succeeds even while Redis is down.
func Open(url string) (*Bus, error) {
	o, err := ParseURL(url)
	if err != nil {
		return nil, err
	}
	return NewBus(goredis.NewClient(o)), nil
}

func (b *Bus) Close() error { return b.rdb.Close() }

// ParseURL reads redis://user:password@host:port/database, or rediss:// for TLS.
func ParseURL(url string) (*goredis.Options, error) {
	o, err := goredis.ParseURL(url)
	if err != nil {
		// The cause stays out, because it can quote the password.
		return nil, errors.New("must look like redis://user:password@host:6379/0")
	}
	return o, nil
}

// tenantPrefix starts every key of a tenant. The braces are part of the key: they keep a
// tenant's keys together in a Redis Cluster, which scripts need.
func tenantPrefix(id contracts.TenantID) string { return "ztg:{" + id.String() + "}:" }

// args is the input of every script. Durations and times are in milliseconds.
type args struct {
	Now       int64      `json:"now,omitempty"`
	ID        string     `json:"id,omitempty"`
	Audit     string     `json:"audit,omitempty"`
	Agent     string     `json:"agent,omitempty"`
	Token     string     `json:"token,omitempty"`
	Print     string     `json:"print,omitempty"`
	Write     bool       `json:"write"`
	RetrySafe bool       `json:"retry_safe"`
	Quotas    []quotaArg `json:"quotas"`
	Cents     int64      `json:"cents"`
	Hold      int64      `json:"hold,omitempty"`
	Keep      int64      `json:"keep,omitempty"`
	Attempt   string     `json:"attempt,omitempty"`
	Timeout   int64      `json:"timeout,omitempty"`
	To        string     `json:"to,omitempty"`
	Reconcile bool       `json:"reconcile"`
	Unsent    bool       `json:"unsent"`
	Target    string     `json:"target,omitempty"`
	On        bool       `json:"on"`
	Version   int64      `json:"version,omitempty"`
	Approval  string     `json:"approval,omitempty"`
	Permit    string     `json:"permit,omitempty"`
	SHA       string     `json:"sha,omitempty"`
	Lease     int64      `json:"lease,omitempty"`
	Bundle    string     `json:"bundle,omitempty"`
	Calls     []pastArg  `json:"calls,omitempty"`
	Done      bool       `json:"done"`
}

func (b *Bus) run(ctx context.Context, s *goredis.Script, tenant contracts.TenantID, a args) ([]string, error) {
	if tenant.IsZero() {
		return nil, errors.New("a tenant is required")
	}
	if b.now != nil {
		a.Now = b.now().UnixMilli()
	}
	arg, err := json.Marshal(a)
	if err != nil {
		return nil, err
	}
	reply, err := s.Run(ctx, b.rdb, []string{tenantPrefix(tenant) + "coord:ready"}, arg).StringSlice()
	if err != nil {
		return nil, unavailable(err)
	}
	return reply, nil
}

func unavailable(err error) error { return fmt.Errorf("%w: %w", engine.ErrCoordUnavailable, err) }

// decodeStrict refuses unknown fields and trailing data.
func decodeStrict(data []byte, v any) error {
	return jsonv2.Unmarshal(data, v, jsonv2.RejectUnknownMembers(true))
}
