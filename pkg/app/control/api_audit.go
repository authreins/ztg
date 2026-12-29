package control

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"

	"github.com/authreins/ztg/internal/audit"
	"github.com/authreins/ztg/internal/auth"
	"github.com/authreins/ztg/internal/httpjson"
	"github.com/authreins/ztg/internal/policy"
	"github.com/authreins/ztg/internal/store/postgres"
	"github.com/authreins/ztg/internal/tenant"
	"github.com/authreins/ztg/pkg/contracts"
)

const (
	auditPage    = 50
	maxAuditPage = 200
	verifyBatch  = 1000
)

type auditView struct {
	Seq       int64           `json:"seq"`
	Hash      string          `json:"hash"`
	Agent     string          `json:"agent"`
	DecidedBy string          `json:"decided_by,omitempty"`
	Event     json.RawMessage `json:"event"`
}

func viewEntry(e postgres.AuditEntry) auditView {
	return auditView{e.Seq, hex.EncodeToString(e.Hash), e.Agent, e.DecidedBy, e.Payload}
}

func (a *App) listAudit(r *request) (any, error) {
	q := r.URL.Query()
	f := postgres.AuditFilter{Agent: q.Get("agent"), Decision: q.Get("decision"), Limit: auditPage}
	if s := q.Get("limit"); s != "" {
		n, err := strconv.ParseInt(s, 10, 32)
		if err != nil || n < 1 || n > maxAuditPage {
			return nil, invalid("limit must be from 1 to %d.", maxAuditPage)
		}
		f.Limit = int32(n)
	}
	if s := q.Get("before"); s != "" {
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil || n < 1 {
			return nil, invalid("before must be the sequence number of an event.")
		}
		f.Before = n
	}
	if f.Agent != "" && !policy.ValidSlug(f.Agent) {
		return nil, invalid("agent must be the slug of an agent.")
	}
	if f.Decision != "" && new(contracts.Effect).UnmarshalText([]byte(f.Decision)) != nil {
		return nil, invalid("decision must be ALLOW, DENY or REQUIRE_APPROVAL.")
	}
	entries, err := a.store.AuditEntries(r.Context(), f)
	if err != nil {
		return nil, err
	}
	answer := struct {
		Events []auditView `json:"events"`
		// Next is the value of before for the next page, if there may be one.
		Next int64 `json:"next_before,omitzero"`
	}{Events: []auditView{}}
	for _, e := range entries {
		answer.Events = append(answer.Events, viewEntry(e))
	}
	if len(entries) == int(f.Limit) {
		answer.Next = entries[len(entries)-1].Seq
	}
	return answer, nil
}

// verifyAudit reads the whole log, so each replica does it for one user at a time.
func (a *App) verifyAudit(r *request) (any, error) {
	if !a.verifying.TryLock() {
		return nil, &httpjson.Problem{Status: http.StatusTooManyRequests, Code: "BUSY", Message: "The audit log is being verified already. Try again in a moment."}
	}
	defer a.verifying.Unlock()
	head, err := verifyChain(r.Context(), a.store, a.keys.Audit.Public().Key())
	answer := struct {
		OK bool `json:"ok"`
		// Verified is how many rows are in order, counted from the first.
		Verified int64  `json:"verified"`
		Hash     string `json:"hash"`
		Problem  string `json:"problem,omitempty"`
	}{OK: err == nil, Verified: head.Seq, Hash: hex.EncodeToString(head.Hash[:])}
	if errors.Is(err, audit.ErrChainBroken) {
		a.log.ErrorContext(r.Context(), "the audit log was changed", "error", err)
		answer.Problem = err.Error()
	} else if err != nil {
		return nil, err
	}
	return answer, nil
}

// VerifyAudit checks the audit log of the local login's tenant. It returns how many rows are
// in order, counted from the first, and the hash of the last of them.
func VerifyAudit(ctx context.Context, cfg Config) (rows int64, hash string, err error) {
	keys, err := auth.DeriveKeys(cfg.MasterKey)
	if err != nil {
		return 0, "", err
	}
	store, err := openStore(ctx, cfg)
	if err != nil {
		return 0, "", err
	}
	defer store.Close()
	t, err := store.LookupTenant(ctx, defaultSlug)
	if err != nil {
		return 0, "", err
	}
	head, err := verifyChain(tenant.NewContext(ctx, t.ID), store, keys.Audit.Public().Key())
	return head.Seq, hex.EncodeToString(head.Hash[:]), err
}

// verifyChain checks every row up to the last one, and that there are no others. It returns
// the last row that is in order. Somebody who can also change the stored head can still cut
// rows off the end: only a copy of the head that is kept elsewhere shows that.
func verifyChain(ctx context.Context, store *postgres.Store, key ed25519.PublicKey) (audit.Head, error) {
	last, count, err := store.AuditHead(ctx)
	at := audit.Head{Tenant: last.Tenant}
	if err != nil {
		return at, err
	}
	for at.Seq < last.Seq {
		rows, err := store.AuditRows(ctx, at.Seq, int32(min(verifyBatch, last.Seq-at.Seq)))
		if err != nil {
			return at, err
		}
		if len(rows) == 0 {
			return at, fmt.Errorf("%w: the rows after %d are missing", audit.ErrChainBroken, at.Seq)
		}
		for _, r := range rows {
			if at, err = audit.Verify(key, at, r); err != nil {
				return at, err
			}
		}
	}
	switch {
	case at != last:
		return at, fmt.Errorf("%w: row %d is not the one that was added last", audit.ErrChainBroken, at.Seq)
	case count != last.Seq:
		return at, fmt.Errorf("%w: there are %d rows instead of %d", audit.ErrChainBroken, count, last.Seq)
	}
	return at, nil
}
