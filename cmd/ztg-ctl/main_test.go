package main

import (
	"errors"
	"io"
	"strings"
	"testing"
)

func TestRunRefusesBadInput(t *testing.T) {
	none := func(string) string { return "" }
	for _, args := range [][]string{nil, {"help"}, {"reset-password"}, {"reset-password", "a@example.com", "b"}, {"other", "a@example.com"}, {"verify-audit", "x"}} {
		if err := run(t.Context(), args, none, io.Discard); !errors.Is(err, errUsage) {
			t.Errorf("run(%q) = %v, want the usage", args, err)
		}
	}
	for _, args := range [][]string{{"reset-password", "a@example.com"}, {"verify-audit"}} {
		if err := run(t.Context(), args, none, io.Discard); err == nil || !strings.Contains(err.Error(), "ZTG_MASTER_KEY") {
			t.Errorf("run(%q) without settings = %v, want the missing variables", args, err)
		}
	}
}
