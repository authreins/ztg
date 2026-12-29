// Command ztg-ctl is the ZTG command-line tool.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"slices"
	"syscall"

	"github.com/authreins/ztg/pkg/app/control"
)

var errUsage = errors.New(`usage: ztg-ctl <command>

commands:
  reset-password <email>   give a console user a new random password, end their
                           sessions and lift a lock after too many tries
  verify-audit             check that nobody has changed the audit log
  public-keys              print ZTG_RUNTIME_KEYS, which every ztg-runtime needs. It
                           reads only ZTG_MASTER_KEY

It reads the same ZTG_ variables as ztg-control`)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := run(ctx, os.Args[1:], os.Getenv, os.Stdout)
	stop()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, getenv func(string) string, out io.Writer) error {
	if slices.Equal(args, []string{"public-keys"}) {
		keys, err := control.PublicKeys(getenv("ZTG_MASTER_KEY"))
		if err != nil {
			return fmt.Errorf("ZTG_MASTER_KEY: %w", err)
		}
		_, err = fmt.Fprintln(out, "ZTG_RUNTIME_KEYS="+keys)
		return err
	}
	reset := len(args) == 2 && args[0] == "reset-password"
	if !reset && !slices.Equal(args, []string{"verify-audit"}) {
		return errUsage
	}
	cfg, err := control.ConfigFromEnv(getenv)
	if err != nil {
		return err
	}
	if !reset {
		rows, hash, err := control.VerifyAudit(ctx, cfg)
		if err != nil {
			return fmt.Errorf("verify the audit log: %w", err)
		}
		_, err = fmt.Fprintf(out, "The audit log is intact: %d rows, the last with the hash %s\n", rows, hash)
		return err
	}
	password, err := control.ResetPassword(ctx, cfg, args[1])
	if err != nil {
		return fmt.Errorf("reset the password of %s: %w", args[1], err)
	}
	_, err = fmt.Fprintln(out, "New password:", password)
	return err
}
