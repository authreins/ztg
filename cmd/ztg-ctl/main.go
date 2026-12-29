// Command ztg-ctl is the ZTG command-line tool.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/authreins/ztg/pkg/app/control"
)

var errUsage = errors.New(`usage: ztg-ctl <command>

commands:
  mint-token <agent> --trigger interactive|cron|webhook [--name <text>]
             [--ttl 720h] [--human <id> [--group <name>]...]
      print a new token for an agent. --human is for shared bots: the person
      behind the token
  simulate <agent> <connector> <tool> --trigger interactive|cron|webhook
           [--args <json>] [--tainted] [--group <name>]...
      show as JSON what the published policy and the draft say about a call,
      without making it
  reset-password <email>
      give a console user a new random password, end their sessions and lift a
      lock after too many tries
  verify-audit
      check that nobody has changed the audit log
  public-keys
      print ZTG_RUNTIME_KEYS, which every ztg-runtime needs. It reads only
      ZTG_MASTER_KEY

It reads the same ZTG_ variables as ztg-control`)

// maxTTL also keeps a lifetime in range for the seconds of a request.
const maxTTL = 90 * 24 * time.Hour

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := run(ctx, os.Args[1:], os.Getenv, os.Stdout, os.Stderr)
	stop()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// run writes the result to out, so that a script can use it, and what a person should know to
// notes.
func run(ctx context.Context, args []string, getenv func(string) string, out, notes io.Writer) error {
	if len(args) == 0 {
		return errUsage
	}
	name, args := args[0], args[1:]
	if name == "public-keys" && len(args) == 0 {
		keys, err := control.PublicKeys(getenv("ZTG_MASTER_KEY"))
		if err != nil {
			return fmt.Errorf("ZTG_MASTER_KEY: %w", err)
		}
		_, err = fmt.Fprintln(out, "ZTG_RUNTIME_KEYS="+keys)
		return err
	}
	var do func(control.Config) error
	switch {
	case name == "mint-token" && len(args) >= 1:
		in, err := tokenRequest(args)
		if err != nil {
			return err
		}
		do = func(cfg control.Config) error { return mintToken(ctx, cfg, args[0], in, out, notes) }
	case name == "simulate" && len(args) >= 3:
		in, err := simulatedCall(args)
		if err != nil {
			return err
		}
		do = func(cfg control.Config) error { return simulate(ctx, cfg, in, out) }
	case name == "verify-audit" && len(args) == 0:
		do = func(cfg control.Config) error { return verifyAudit(ctx, cfg, out) }
	case name == "reset-password" && len(args) == 1:
		do = func(cfg control.Config) error { return resetPassword(ctx, cfg, args[0], out) }
	default:
		return errUsage
	}
	cfg, err := control.ConfigFromEnv(getenv)
	if err != nil {
		return err
	}
	return do(cfg)
}

// parse reads the first n arguments as they are, and the flags after them.
func parse(f *flag.FlagSet, args []string, n int) error {
	f.SetOutput(io.Discard)
	for _, a := range args[:n] {
		if strings.HasPrefix(a, "-") {
			return errUsage
		}
	}
	err := f.Parse(args[n:])
	if errors.Is(err, flag.ErrHelp) || err == nil && f.NArg() > 0 {
		return errUsage
	}
	if err != nil {
		return fmt.Errorf("%w\n\n%w", err, errUsage)
	}
	return nil
}

func groupFlag(f *flag.FlagSet, groups *[]string) {
	f.Func("group", "", func(s string) error { *groups = append(*groups, s); return nil })
}

func tokenRequest(args []string) (in control.TokenRequest, err error) {
	var human control.Human
	f := flag.NewFlagSet("mint-token", flag.ContinueOnError)
	f.StringVar(&in.Name, "name", "", "")
	f.Func("trigger", "", func(s string) error { return in.Trigger.UnmarshalText([]byte(s)) })
	ttl := f.Duration("ttl", 0, "")
	f.StringVar(&human.Sub, "human", "", "")
	groupFlag(f, &human.Groups)
	if err := parse(f, args, 1); err != nil {
		return in, err
	}
	switch {
	case *ttl < 0 || *ttl > maxTTL:
		return in, errors.New("--ttl must be from 15m to 2160h, which is 90 days")
	case human.Sub != "":
		in.Human = &human
	case len(human.Groups) > 0:
		return in, errors.New("--group needs --human, whose groups they are")
	}
	in.TTL = int32(*ttl / time.Second)
	return in, nil
}

func mintToken(ctx context.Context, cfg control.Config, agent string, in control.TokenRequest, out, notes io.Writer) error {
	token, expires, err := control.MintToken(ctx, cfg, agent, in)
	if err != nil {
		return fmt.Errorf("make a token for %q: %w", agent, err)
	}
	if _, err := fmt.Fprintln(out, token); err != nil {
		return err
	}
	_, err = fmt.Fprintf(notes, "The token works until %s. It cannot be shown again.\n", expires.Format(time.RFC3339))
	return err
}

func simulatedCall(args []string) (control.SimulatedCall, error) {
	in := control.SimulatedCall{Agent: args[0], Connector: args[1], Tool: args[2]}
	f := flag.NewFlagSet("simulate", flag.ContinueOnError)
	f.Func("trigger", "", func(s string) error { return in.Trigger.UnmarshalText([]byte(s)) })
	f.Func("args", "", func(s string) error {
		if s == "" { // such as an unset variable, which must not pass as a call without arguments
			return errors.New("it must be a JSON object")
		}
		in.Args = json.RawMessage(s)
		return nil
	})
	f.BoolVar(&in.Tainted, "tainted", false, "")
	groupFlag(f, &in.Groups)
	err := parse(f, args, 3)
	return in, err
}

func simulate(ctx context.Context, cfg control.Config, in control.SimulatedCall, out io.Writer) error {
	answer, err := control.Simulate(ctx, cfg, in)
	if err != nil {
		return fmt.Errorf("simulate a call of %q: %w", in.Agent, err)
	}
	_, err = fmt.Fprintf(out, "%s\n", answer)
	return err
}

func verifyAudit(ctx context.Context, cfg control.Config, out io.Writer) error {
	rows, hash, err := control.VerifyAudit(ctx, cfg)
	if err != nil {
		return fmt.Errorf("verify the audit log: %w", err)
	}
	_, err = fmt.Fprintf(out, "The audit log is intact: %d rows, the last with the hash %s\n", rows, hash)
	return err
}

func resetPassword(ctx context.Context, cfg control.Config, email string, out io.Writer) error {
	password, err := control.ResetPassword(ctx, cfg, email)
	if err != nil {
		return fmt.Errorf("reset the password of %s: %w", email, err)
	}
	_, err = fmt.Fprintln(out, "New password:", password)
	return err
}
