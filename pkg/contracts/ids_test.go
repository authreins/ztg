package contracts

import (
	"encoding/json"
	"testing"
)

const canonicalID = "0190a000-0000-7000-8000-000000000001"

func TestParseID(t *testing.T) {
	tests := []struct {
		name, in string
		ok       bool
	}{
		{"canonical", canonicalID, true},
		{"uppercase", "0190A000-0000-7000-8000-000000000001", false},
		{"no dashes", "0190a000000070008000000000000001", false},
		{"braces", "{" + canonicalID + "}", false},
		{"urn", "urn:uuid:" + canonicalID, false},
		{"trailing newline", canonicalID + "\n", false},
		{"all zero", "00000000-0000-0000-0000-000000000000", false},
		{"empty", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			id, err := ParseTenantID(tt.in)
			if (err == nil) != tt.ok {
				t.Fatalf("ParseTenantID(%q) error = %v, want ok = %v", tt.in, err, tt.ok)
			}
			if tt.ok && id.String() != tt.in {
				t.Errorf("String() = %q, want %q", id, tt.in)
			}
			if !tt.ok && !id.IsZero() {
				t.Errorf("failed parse returned non-zero ID %q", id)
			}

			quoted, _ := json.Marshal(tt.in)
			var viaJSON TenantID
			if err := json.Unmarshal(quoted, &viaJSON); (err == nil) != tt.ok {
				t.Errorf("json.Unmarshal(%s) error = %v, want ok = %v", quoted, err, tt.ok)
			}
		})
	}
}

func TestNewIDIsUsable(t *testing.T) {
	id := NewAgentID()
	if parsed, err := ParseAgentID(id.String()); err != nil || parsed != id {
		t.Fatalf("round trip of %q = %q, %v", id, parsed, err)
	}
	uid := NewUserID()
	if parsed, err := ParseUserID(uid.String()); err != nil || parsed != uid {
		t.Fatalf("round trip of user %q = %q, %v", uid, parsed, err)
	}
	if _, err := ParseUserID("not-a-uuid"); err == nil {
		t.Fatal("ParseUserID accepted invalid UUID")
	}
}

func TestZeroIDDoesNotMarshal(t *testing.T) {
	if b, err := json.Marshal(TenantID{}); err == nil {
		t.Fatalf("zero ID marshalled to %s, want an error", b)
	}
}

func TestIDInDatabase(t *testing.T) {
	id := NewTenantID()
	v, err := id.Value()
	if err != nil {
		t.Fatal(err)
	}
	var back TenantID
	if err := back.Scan(v); err != nil || back != id {
		t.Fatalf("round trip of %q = %q, %v", id, back, err)
	}
	if v, err := (TenantID{}).Value(); err == nil {
		t.Errorf("zero ID was stored as %v, want an error", v)
	}
	for _, bad := range []any{nil, "", "00000000-0000-0000-0000-000000000000", 7} {
		if err := new(TenantID).Scan(bad); err == nil {
			t.Errorf("Scan(%v) succeeded, want an error", bad)
		}
	}
}
