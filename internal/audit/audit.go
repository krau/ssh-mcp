package audit

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
)

// Event represents a single structured audit record.
// Sensitive data (private keys, passphrases, auth tokens, file contents) must never be placed here.
type Event struct {
	Tool       string
	Host       string
	Command    string
	Path       string
	ExitCode   *int
	DurationMS int64
	Allowed    bool
	Truncated  bool
	Error      string
}

// Logger writes structured JSON audit events.
type Logger struct {
	slog *slog.Logger
}

// New creates a Logger writing JSON lines to w.
func New(w io.Writer) *Logger {
	h := slog.NewJSONHandler(w, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	})
	return &Logger{slog: slog.New(h)}
}

// NewFromPath opens path in append mode (0600) or defaults to os.Stderr when path is empty.
func NewFromPath(filePath string) (*Logger, func() error, error) {
	if filePath == "" {
		return New(os.Stderr), func() error { return nil }, nil
	}
	f, err := os.OpenFile(filePath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, nil, fmt.Errorf("open audit log %q: %w", filePath, err)
	}
	return New(f), f.Close, nil
}

// Log emits a structured audit log entry.
func (l *Logger) Log(ctx context.Context, ev Event) {
	if l == nil || l.slog == nil {
		return
	}
	attrs := []any{
		slog.String("tool", ev.Tool),
		slog.String("host", ev.Host),
		slog.Bool("allowed", ev.Allowed),
		slog.Int64("duration_ms", ev.DurationMS),
	}
	if ev.Command != "" {
		attrs = append(attrs, slog.String("command", ev.Command))
	}
	if ev.Path != "" {
		attrs = append(attrs, slog.String("path", ev.Path))
	}
	if ev.ExitCode != nil {
		attrs = append(attrs, slog.Int("exit_code", *ev.ExitCode))
	}
	if ev.Truncated {
		attrs = append(attrs, slog.Bool("truncated", true))
	}
	if ev.Error != "" {
		attrs = append(attrs, slog.String("error", ev.Error))
	}
	l.slog.InfoContext(ctx, "audit", attrs...)
}
