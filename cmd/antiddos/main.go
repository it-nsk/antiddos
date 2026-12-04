package main

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/it-nsk/antiddos/internal/app"
)

func main() {
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := execute(ctx, os.Args[1:], logger); err != nil {
		if errors.Is(err, app.ErrConfigRestart) {
			logger.Info("applying saved configuration")
			os.Exit(75)
		}
		logger.Error("command failed", "error", err)
		os.Exit(1)
	}
}
