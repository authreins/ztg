package runtime

import (
	"context"
	"crypto/ed25519"
	"errors"
	"log/slog"
	"math/rand/v2"
	"sync"
	"time"

	"github.com/authreins/ztg/internal/bus/redis"
	"github.com/authreins/ztg/internal/engine"
	"github.com/authreins/ztg/internal/policy"
	"github.com/authreins/ztg/internal/secrets"
	"github.com/authreins/ztg/pkg/contracts"
)

const (
	// pollPause is how often a runtime looks for changes that it has not heard of.
	pollPause = 30 * time.Second
	// streamWait is also how long a shutdown can take, because Redis does not let go earlier.
	streamWait = time.Second
	// retryPause is for a Redis that is down.
	retryPause = time.Second
	// loadTime limits one look at Redis for one tenant.
	loadTime = 5 * time.Second
	// logPause keeps an outage from filling the log.
	logPause = 10 * time.Second
)

// errStarting means that the runtime cannot hear of changes yet.
var errStarting = errors.New("the runtime is still starting")

// state is what a runtime knows about its tenants. It loads a tenant when the first agent with a
// valid token calls, and keeps it up to date from then on.
//
// shortcut: a tenant stays in memory for good, revisit when one gateway has thousands of them.
type state struct {
	bus         *redis.Bus
	policyKey   ed25519.PublicKey
	secrets     secrets.Router
	revocations *engine.Revocations
	log         *slog.Logger

	// listening is closed once both streams are followed. A change after that is not missed.
	listening chan struct{}

	mu      sync.Mutex
	tenants map[contracts.TenantID]*tenant
}

type tenant struct {
	*policy.Holder
	// turn is held while the tenant is loaded for the first time.
	turn   chan struct{}
	loaded bool
}

// policyOf returns a tenant's current policy, and loads the tenant if this is its first call.
func (s *state) policyOf(ctx context.Context, id contracts.TenantID) (*policy.Compiled, error) {
	if !s.ready() {
		return nil, errStarting
	}
	s.mu.Lock()
	t := s.tenants[id]
	if t == nil {
		t = &tenant{Holder: policy.NewHolder(id, s.policyKey), turn: make(chan struct{}, 1)}
		s.tenants[id] = t
	}
	s.mu.Unlock()
	select {
	case t.turn <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	defer func() { <-t.turn }()
	if !t.loaded {
		if err := s.load(ctx, id, t); err != nil {
			return nil, err
		}
		t.loaded = true
	}
	return t.Current(time.Now())
}

func (s *state) load(ctx context.Context, id contracts.TenantID, t *tenant) error {
	// Twice, because a change that arrives before the first is done has nowhere to go: the
	// second one finds it in Redis.
	for range 2 {
		if err := s.loadSwitches(ctx, id); err != nil {
			return err
		}
	}
	return s.loadPolicy(ctx, id, t)
}

func (s *state) loadSwitches(ctx context.Context, id contracts.TenantID) error {
	ctx, cancel := context.WithTimeout(ctx, loadTime)
	defer cancel()
	switches, err := s.bus.KillSwitches(ctx, id)
	if err != nil {
		return err
	}
	s.revocations.Load(id, switches)
	for _, k := range switches {
		if k.On {
			s.secrets.Evict(id) // its change may have been missed
			break
		}
	}
	return nil
}

func (s *state) loadPolicy(ctx context.Context, id contracts.TenantID, t *tenant) error {
	ctx, cancel := context.WithTimeout(ctx, loadTime)
	defer cancel()
	b, err := s.bus.LatestBundle(ctx, id)
	if err != nil {
		return err
	}
	before := t.Version()
	if err := t.Accept(b); err != nil && !errors.Is(err, policy.ErrStaleBundle) {
		return err
	}
	if t.Version() != before {
		s.secrets.Evict(id) // a connector may have lost its access
	}
	return nil
}

// current is for the engine, which asks only about tenants that are loaded.
func (s *state) current(id contracts.TenantID) (*policy.Compiled, error) {
	s.mu.Lock()
	t := s.tenants[id]
	s.mu.Unlock()
	if t == nil {
		return nil, policy.ErrNoBundle
	}
	return t.Current(time.Now())
}

func (s *state) ready() bool {
	select {
	case <-s.listening:
		return true
	default:
		return false
	}
}

// known returns the tenants that some agent has asked for.
func (s *state) known() map[contracts.TenantID]*tenant {
	s.mu.Lock()
	defer s.mu.Unlock()
	all := map[contracts.TenantID]*tenant{}
	for id, t := range s.tenants {
		all[id] = t
	}
	return all
}

// follow applies the changes of both streams until ctx ends.
func (s *state) follow(ctx context.Context) {
	var wg, started sync.WaitGroup
	for stream, apply := range map[string]func(context.Context, redis.Change) error{redis.PolicyStream: s.applyPolicy, redis.KillSwitchStream: s.applySwitch} {
		started.Add(1)
		wg.Go(func() { s.followStream(ctx, stream, started.Done, apply) })
	}
	wg.Go(func() {
		started.Wait()
		close(s.listening)
	})
	wg.Wait()
}

func (s *state) followStream(ctx context.Context, stream string, started func(), apply func(context.Context, redis.Change) error) {
	log := s.quietLog("stream", stream)
	var f *redis.Follower
	for ctx.Err() == nil {
		var err error
		if f, err = s.bus.Follow(ctx, stream); err == nil {
			break
		}
		log(ctx, err)
		pause(ctx, retryPause)
	}
	started() // also if ctx has ended, so that follow can end
	for ctx.Err() == nil {
		changes, err := f.Next(ctx, streamWait)
		for _, c := range changes {
			err = errors.Join(err, apply(ctx, c))
		}
		if err != nil && ctx.Err() == nil {
			log(ctx, err)
			if len(changes) == 0 {
				pause(ctx, retryPause)
			}
		}
	}
}

func (s *state) applyPolicy(ctx context.Context, c redis.Change) error {
	if t := s.known()[c.Tenant]; t != nil {
		return s.loadPolicy(ctx, c.Tenant, t)
	}
	return nil
}

func (s *state) applySwitch(_ context.Context, c redis.Change) error {
	if err := s.revocations.Apply(c.Tenant, *c.KillSwitch, c.Version); err != nil {
		return err
	}
	if c.KillSwitch.On {
		s.secrets.Evict(c.Tenant)
	}
	return nil
}

// poll looks for changes that the streams did not bring, until ctx ends.
//
// shortcut: it asks only Redis, which ztg-control refills within seconds after a loss. Asking
// ztg-control directly would keep reads going when Redis stays down for longer than a policy's
// lease, revisit when somebody needs that.
func (s *state) poll(ctx context.Context, every time.Duration) {
	log := s.quietLog("stream", "poll")
	for {
		// The jitter keeps many runtimes from asking at the same time.
		pause(ctx, every*3/4+rand.N(every/2))
		if ctx.Err() != nil {
			return
		}
		for id, t := range s.known() {
			// A tenant without a marker has lost its data. What is in memory still counts.
			err := s.loadSwitches(ctx, id)
			if errors.Is(err, engine.ErrCoordUninitialized) {
				err = nil
			}
			if err = errors.Join(err, s.loadPolicy(ctx, id, t)); err != nil && !errors.Is(err, policy.ErrNoBundle) && ctx.Err() == nil {
				log(ctx, err)
			}
		}
	}
}

// quietLog returns a function that logs an error at most every logPause.
func (s *state) quietLog(attrs ...any) func(context.Context, error) {
	var last time.Time
	return func(ctx context.Context, err error) {
		if time.Since(last) >= logPause {
			s.log.With(attrs...).ErrorContext(ctx, "cannot follow changes, and tries again", "error", err)
			last = time.Now()
		}
	}
}

func pause(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}
