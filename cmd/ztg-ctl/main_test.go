package main

import (
	"errors"
	"io"
	"strings"
	"testing"
)

func TestRunRefusesBadInput(t *testing.T) {
	none := func(string) string { return "" }
	for _, args := range [][]string{nil, {"help"}, {"reset-password"}, {"reset-password", "a@example.com", "b"}, {"other", "a@example.com"}} {
		if err := run(t.Context(), args, none, io.Discard); !errors.Is(err, errUsage) {
			t.Errorf("run(%q) = %v, want the usage", args, err)
		}
	}
	if err := run(t.Context(), []string{"reset-password", "a@example.com"}, none, io.Discard); err == nil || !strings.Contains(err.Error(), "ZTG_MASTER_KEY") {
		t.Errorf("run without settings = %v, want the missing variables", err)
	}
}
