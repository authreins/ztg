package contracts

import (
	"encoding/json"
	"errors"
	"math"
	"testing"
)

func TestCentsAdd(t *testing.T) {
	tests := []struct {
		name    string
		a, b    Cents
		want    Cents
		wantErr error
	}{
		{"sum", 150, 250, 400, nil},
		{"zero", 0, 0, 0, nil},
		{"up to the maximum", math.MaxInt64 - 1, 1, math.MaxInt64, nil},
		{"overflow", math.MaxInt64, 1, 0, ErrCentsOverflow},
		{"negative left", -1, 5, 0, ErrNegativeCents},
		{"negative right", 5, -1, 0, ErrNegativeCents},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := tt.a.Add(tt.b)
			if got != tt.want || !errors.Is(err, tt.wantErr) {
				t.Errorf("%d.Add(%d) = %d, %v; want %d, %v", tt.a, tt.b, got, err, tt.want, tt.wantErr)
			}
		})
	}
}

func TestCentsRejectsNonIntegerJSON(t *testing.T) {
	for _, in := range []string{`12.5`, `1e2`, `"500"`, `9223372036854775808`} {
		var c Cents
		if err := json.Unmarshal([]byte(in), &c); err == nil {
			t.Errorf("json.Unmarshal(%s) = %d, want an error", in, c)
		}
	}
}
