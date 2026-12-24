package audit

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"runtime"
	"strings"
	"sync"
)

const maxAuditFieldBytes = 4096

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

type reportingWriter struct {
	mu          sync.Mutex
	dst         io.Writer
	fallbackErr io.Writer
	warned      bool
}

func (w *reportingWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	n, err := w.dst.Write(p)
	if err != nil && w.fallbackErr != nil && !w.warned {
		w.warned = true
		_, _ = fmt.Fprintf(w.fallbackErr, "ssh-mcp audit log write error: %v\n", err)
	}
	return n, err
}

// New creates a Logger writing JSON lines to w.
func New(w io.Writer) *Logger {
	var target io.Writer = w
	if w != nil && w != os.Stderr {
		target = &reportingWriter{dst: w, fallbackErr: os.Stderr}
	}
	h := slog.NewJSONHandler(target, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	})
	return &Logger{slog: slog.New(h)}
}

// NewFromPath opens path in append mode (0600, refusing symlinks) or defaults to os.Stderr when empty.
func NewFromPath(filePath string) (*Logger, func() error, error) {
	filePath = strings.TrimSpace(filePath)
	if filePath == "" {
		return New(os.Stderr), func() error { return nil }, nil
	}
	if info, err := os.Lstat(filePath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, nil, fmt.Errorf("audit log path %q must not be a symlink", filePath)
		}
		if info.IsDir() {
			return nil, nil, fmt.Errorf("audit log path %q is a directory", filePath)
		}
	} else if !os.IsNotExist(err) {
		return nil, nil, fmt.Errorf("stat audit log %q: %w", filePath, err)
	}

	f, err := os.OpenFile(filePath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, nil, fmt.Errorf("open audit log %q: %w", filePath, err)
	}
	if runtime.GOOS != "windows" {
		if err := f.Chmod(0o600); err != nil {
			_ = f.Close()
			return nil, nil, fmt.Errorf("chmod audit log %q: %w", filePath, err)
		}
	}
	return New(f), f.Close, nil
}

// Log emits a structured audit log entry with bounded field sizes.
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
		attrs = append(attrs, slog.String("command", clampField(ev.Command, maxAuditFieldBytes)))
	}
	if ev.Path != "" {
		attrs = append(attrs, slog.String("path", clampField(ev.Path, maxAuditFieldBytes)))
	}
	if ev.ExitCode != nil {
		attrs = append(attrs, slog.Int("exit_code", *ev.ExitCode))
	}
	if ev.Truncated {
		attrs = append(attrs, slog.Bool("truncated", true))
	}
	if ev.Error != "" {
		attrs = append(attrs, slog.String("error", clampField(ev.Error, maxAuditFieldBytes)))
	}
	l.slog.InfoContext(ctx, "audit", attrs...)
}

func clampField(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	return s[:maxBytes] + "...[truncated]"
}
