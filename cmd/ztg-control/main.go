// Command ztg-control is the management plane server.
package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/authreins/ztg/pkg/app/control"
	"github.com/authreins/ztg/pkg/ext"
)

func main() {
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	if err := run(log); err != nil {
		log.Error("ztg-control stopped", "error", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	cfg, err := control.ConfigFromEnv(os.Getenv)
	if err != nil {
		return err
	}
	app, err := control.NewControlApp(ctx, cfg, ext.Defaults().Control, log)
	if err != nil {
		return err
	}
	return app.Run(ctx)
}
