package contracts

import (
	"errors"
	"math"
)

var (
	ErrCentsOverflow = errors.New("cents overflow")
	ErrNegativeCents = errors.New("negative cents")
)

// Cents is an amount of money in the currency's minor unit.
type Cents int64

// Add returns c + d. It rejects negative amounts, which would otherwise lower the
// spend counted against a quota.
func (c Cents) Add(d Cents) (Cents, error) {
	if c < 0 || d < 0 {
		return 0, ErrNegativeCents
	}
	if c > math.MaxInt64-d {
		return 0, ErrCentsOverflow
	}
	return c + d, nil
}
