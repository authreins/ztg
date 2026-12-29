package proxy

import (
	"context"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/authreins/ztg/internal/engine"
	"github.com/authreins/ztg/internal/policy"
	"github.com/authreins/ztg/pkg/contracts"
	"github.com/authreins/ztg/pkg/ext"
)

const (
	// listFresh is how long a tool can be called after its upstream has changed it.
	listFresh = time.Minute
	// failFresh keeps a broken upstream from being asked for every call.
	failFresh = 5 * time.Second
)

// catalog remembers what the MCP servers offer, so that not every call has to ask.
type catalog struct {
	client  *http.Client
	secrets ext.SecretResolver
	log     *slog.Logger
	now     func() time.Time

	mu      sync.Mutex
	servers map[server]*listing
}

type server struct {
	tenant contracts.TenantID
	slug   string
}

// listing is what one server has offered. Whoever holds its turn may use the other fields.
type listing struct {
	turn chan struct{}

	address string
	secret  contracts.SecretRef
	until   time.Time
	offer
	err error
}

// offer is never changed, so callers may share it.
type offer struct {
	tools []policy.Definition
	// version is the protocol that the server speaks.
	version string
}

// sha256 returns the hash of a tool's definition, or "" if the server does not offer it.
func (o offer) sha256(tool string) string {
	for _, t := range o.tools {
		if t.Name == tool {
			return t.SHA256
		}
	}
	return ""
}

// offer returns what a server offers now, give or take listFresh. Calls that come at the same
// time ask only once.
func (c *catalog) offer(ctx context.Context, conn *policy.Connector) (offer, error) {
	key := server{conn.Tenant, conn.Slug}
	c.mu.Lock()
	l := c.servers[key]
	if l == nil {
		l = &listing{turn: make(chan struct{}, 1)}
		if c.servers == nil {
			c.servers = map[server]*listing{}
		}
		c.servers[key] = l
	}
	c.mu.Unlock()

	select {
	case l.turn <- struct{}{}:
	case <-ctx.Done():
		return offer{}, ctx.Err()
	}
	defer func() { <-l.turn }()
	if l.address == conn.BaseURL && l.secret.Equal(conn.Secret) && c.now().Before(l.until) {
		return l.offer, l.err
	}
	l.address, l.secret = conn.BaseURL, conn.Secret
	// Others may wait for the answer, so it does not depend on this caller.
	l.offer, l.err = c.ask(context.WithoutCancel(ctx), conn)
	fresh := listFresh
	if l.err != nil {
		fresh = failFresh
	}
	l.until = c.now().Add(fresh)
	return l.offer, l.err
}

func (c *catalog) ask(ctx context.Context, conn *policy.Connector) (offer, error) {
	ctx, cancel := context.WithTimeout(ctx, discoverTime)
	defer cancel()
	secret, err := c.secrets.Resolve(ctx, conn.Tenant, conn.Secret)
	defer clear(secret)
	if err != nil {
		c.log.ErrorContext(ctx, "secret_unavailable", "tenant", conn.Tenant.String(), "connector", conn.Slug, "error", err)
		return offer{}, engine.ErrSecretUnavailable
	}
	tools, version, err := discover(ctx, c.client, conn.BaseURL, secret)
	if err != nil {
		c.log.WarnContext(ctx, "tools_unavailable", "tenant", conn.Tenant.String(), "connector", conn.Slug, "error", err)
		return offer{}, engine.ErrUpstreamUnavailable
	}
	return offer{tools, version}, nil
}
