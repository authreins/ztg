package contracts

import (
	"errors"
	"fmt"
	"uuid"
)

// ErrInvalidID reports an ID that is missing, all zero or not a canonical UUID.
var ErrInvalidID = errors.New("invalid ID")

// ID is a UUID that belongs to one kind of object, so a TenantID cannot be passed
// where an AgentID is expected. The zero value is invalid and never marshals.
type ID[kind any] struct{ u uuid.UUID }

type (
	tenantKind struct{}
	agentKind  struct{}
	auditKind  struct{}

	TenantID = ID[tenantKind]
	AgentID  = ID[agentKind]
	AuditID  = ID[auditKind]
)

func NewTenantID() TenantID { return TenantID{uuid.NewV7()} }
func NewAgentID() AgentID   { return AgentID{uuid.NewV7()} }
func NewAuditID() AuditID   { return AuditID{uuid.NewV7()} }

func ParseTenantID(s string) (TenantID, error) { return parseID[tenantKind](s) }
func ParseAgentID(s string) (AgentID, error)   { return parseID[agentKind](s) }
func ParseAuditID(s string) (AuditID, error)   { return parseID[auditKind](s) }

// parseID accepts only the canonical lowercase form. uuid.Parse also takes braces,
// URNs and undashed input, which would give one tenant several spellings.
func parseID[kind any](s string) (ID[kind], error) {
	u, err := uuid.Parse(s)
	if err != nil || u == uuid.Nil() || u.String() != s {
		return ID[kind]{}, fmt.Errorf("%w: %q", ErrInvalidID, s)
	}
	return ID[kind]{u}, nil
}

func (id ID[kind]) IsZero() bool   { return id.u == uuid.Nil() }
func (id ID[kind]) String() string { return id.u.String() }

// Bytes returns the 16 raw bytes, for signing.
func (id ID[kind]) Bytes() [16]byte { return id.u }

func (id ID[kind]) MarshalText() ([]byte, error) {
	if id.IsZero() {
		return nil, fmt.Errorf("%w: not set", ErrInvalidID)
	}
	return []byte(id.String()), nil
}

func (id *ID[kind]) UnmarshalText(text []byte) error {
	parsed, err := parseID[kind](string(text))
	if err != nil {
		return err
	}
	*id = parsed
	return nil
}
