package main

import (
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"

	"github.com/authreins/ztg/pkg/app/control"
	"github.com/authreins/ztg/pkg/contracts"
)

func TestRunRefusesBadInput(t *testing.T) {
	none := func(string) string { return "" }
	for _, args := range [][]string{nil, {"help"}, {"reset-password"}, {"reset-password", "a@example.com", "b"}, {"other", "a@example.com"}, {"verify-audit", "x"}, {"public-keys", "x"},
		{"mint-token"}, {"mint-token", "--trigger", "cron"}, {"mint-token", "a", "b"}, {"mint-token", "a", "-h"}, {"mint-token", "a", "--x"}, {"mint-token", "a", "--trigger", "x"}, {"mint-token", "a", "--ttl", "1"},
		{"simulate", "a", "b"}, {"simulate", "a", "b", "--tainted"}, {"simulate", "a", "b", "c", "d"}, {"simulate", "a", "b", "c", "--args", ""}, {"simulate", "a", "b", "c", "--trigger", "manual"},
	} {
		if err := run(t.Context(), args, none, io.Discard, io.Discard); !errors.Is(err, errUsage) {
			t.Errorf("run(%q) = %v, want the usage", args, err)
		}
	}
	for _, args := range [][]string{{"reset-password", "a@example.com"}, {"verify-audit"}, {"public-keys"}, {"mint-token", "a", "--trigger", "cron"}, {"simulate", "a", "b", "c", "--trigger", "cron"}} {
		if err := run(t.Context(), args, none, io.Discard, io.Discard); err == nil || !strings.Contains(err.Error(), "ZTG_MASTER_KEY") {
			t.Errorf("run(%q) without settings = %v, want the missing variables", args, err)
		}
	}
}

// TestHelp makes sure that asking for help does not look like a mistake.
func TestHelp(t *testing.T) {
	if _, err := tokenRequest([]string{"bot", "-h"}); err != errUsage {
		t.Errorf("err = %v, want only the usage", err)
	}
}

func TestPublicKeys(t *testing.T) {
	const master = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA="
	var out strings.Builder
	if err := run(t.Context(), []string{"public-keys"}, func(name string) string { return map[string]string{"ZTG_MASTER_KEY": master}[name] }, &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(out.String(), "ZTG_RUNTIME_KEYS=jwt=") || strings.Contains(out.String(), master) {
		t.Errorf("printed %q", out.String())
	}
}

func TestTokenRequest(t *testing.T) {
	in, err := tokenRequest([]string{"bot", "--trigger", "webhook", "--name", "my laptop", "--ttl", "2160h", "--human", "ann", "--group", "ops", "--group=dev"})
	want := control.TokenRequest{Name: "my laptop", Trigger: contracts.TriggerWebhook, TTL: 90 * 24 * 60 * 60, Human: &control.Human{Sub: "ann", Groups: []string{"ops", "dev"}}}
	if err != nil || !reflect.DeepEqual(in, want) {
		t.Errorf("request = %+v, %v", in, err)
	}
	if in, err := tokenRequest([]string{"bot"}); err != nil || in != (control.TokenRequest{}) {
		t.Errorf("without flags = %+v, %v", in, err)
	}
	for _, args := range [][]string{{"bot", "--group", "ops"}, {"bot", "--ttl", "-1h"}, {"bot", "--ttl", "2161h"}, {"bot", "--ttl", "1193047h"}} { // the last would fit 32 bits again
		if _, err := tokenRequest(args); err == nil || errors.Is(err, errUsage) {
			t.Errorf("%q = %v, want the reason", args, err)
		}
	}
}

func TestSimulatedCall(t *testing.T) {
	in, err := simulatedCall([]string{"bot", "shop", "buy", "--trigger", "interactive", "--args", `{"n":1}`, "--tainted", "--group", "ops"})
	want := control.SimulatedCall{Agent: "bot", Connector: "shop", Tool: "buy", Args: []byte(`{"n":1}`), Trigger: contracts.TriggerInteractive, Groups: []string{"ops"}, Tainted: true}
	if err != nil || !reflect.DeepEqual(in, want) {
		t.Errorf("call = %+v, %v", in, err)
	}
}
