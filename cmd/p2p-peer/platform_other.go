//go:build !windows

package main

import (
	"context"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/mindsu-suki/meshlink/internal/peer"
)

func setupPlatformLog(string) io.Closer { return nil }

func acquireSingleInstance() bool { return true }

func waitForProcessExit(int) {}

func showMessage(string) {}

// runPlatform keeps the engine in the foreground until the process is
// interrupted, which is how terminal platforms stop the client.
func runPlatform(app *peer.App, _ string, _ platformOptions) error {
	if app == nil {
		return nil
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return app.Run(ctx)
}
