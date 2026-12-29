// Command ztg-ctl is the ZTG command-line tool.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/authreins/ztg/pkg/app/control"
)

var errUsage = errors.New(`usage: ztg-ctl <command>

commands:
  reset-password <email>   give a console user a new random password, end their
                           sessions and lift a lock after too many tries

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
	if len(args) != 2 || args[0] != "reset-password" {
		return errUsage
	}
	cfg, err := control.ConfigFromEnv(getenv)
	if err != nil {
		return err
	}
	password, err := control.ResetPassword(ctx, cfg, args[1])
	if err != nil {
		return fmt.Errorf("reset the password of %s: %w", args[1], err)
	}
	_, err = fmt.Fprintln(out, "New password:", password)
	return err
}
