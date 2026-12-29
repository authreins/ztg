// Command ztg-runtime is the stateless runtime proxy.
package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/authreins/ztg/pkg/app/runtime"
	"github.com/authreins/ztg/pkg/ext"
)

func main() {
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	if err := run(log); err != nil {
		log.Error("ztg-runtime stopped", "error", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	cfg, err := runtime.ConfigFromEnv(os.Getenv)
	if err != nil {
		return err
	}
	app, err := runtime.NewRuntimeApp(ctx, cfg, ext.Defaults().Runtime, log)
	if err != nil {
		return err
	}
	return app.Run(ctx)
}
