package contracts

import (
	"database/sql/driver"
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
	tenantKind      struct{}
	agentKind       struct{}
	auditKind       struct{}
	packKind        struct{}
	tokenKind       struct{}
	userKind        struct{}
	reservationKind struct{}
	approvalKind    struct{}
	nodeKind        struct{}

	TenantID      = ID[tenantKind]
	AgentID       = ID[agentKind]
	AuditID       = ID[auditKind]
	PackID        = ID[packKind]
	TokenID       = ID[tokenKind]
	ReservationID = ID[reservationKind]
	UserID        = ID[userKind]
	ApprovalID    = ID[approvalKind]
	NodeID        = ID[nodeKind]
)

func NewTenantID() TenantID           { return TenantID{uuid.NewV7()} }
func NewAgentID() AgentID             { return AgentID{uuid.NewV7()} }
func NewApprovalID() ApprovalID       { return ApprovalID{uuid.NewV7()} }
func NewAuditID() AuditID             { return AuditID{uuid.NewV7()} }
func NewNodeID() NodeID               { return NodeID{uuid.NewV7()} }
func NewPackID() PackID               { return PackID{uuid.NewV7()} }
func NewReservationID() ReservationID { return ReservationID{uuid.NewV7()} }
func NewTokenID() TokenID             { return TokenID{uuid.NewV7()} }
func NewUserID() UserID               { return UserID{uuid.NewV7()} }

func ParseTenantID(s string) (TenantID, error)           { return parseID[tenantKind](s) }
func ParseAgentID(s string) (AgentID, error)             { return parseID[agentKind](s) }
func ParseApprovalID(s string) (ApprovalID, error)       { return parseID[approvalKind](s) }
func ParseAuditID(s string) (AuditID, error)             { return parseID[auditKind](s) }
func ParseReservationID(s string) (ReservationID, error) { return parseID[reservationKind](s) }
func ParseTokenID(s string) (TokenID, error)             { return parseID[tokenKind](s) }
func ParseUserID(s string) (UserID, error)               { return parseID[userKind](s) }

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

// Value and Scan store the ID in a database column. Like the text form, a missing or
// zero ID is an error.
func (id ID[kind]) Value() (driver.Value, error) {
	text, err := id.MarshalText()
	return string(text), err
}

func (id *ID[kind]) Scan(src any) error {
	s, ok := src.(string)
	if !ok {
		return fmt.Errorf("%w: cannot read it from %T", ErrInvalidID, src)
	}
	return id.UnmarshalText([]byte(s))
}
