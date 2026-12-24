package sshpool

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

// ExecResult holds the result of a remote command execution.
type ExecResult struct {
	ExitCode        int    `json:"exit_code"`
	DurationMS      int64  `json:"duration_ms"`
	Stdout          string `json:"stdout"`
	Stderr          string `json:"stderr"`
	StdoutTruncated bool   `json:"stdout_truncated"`
	StderrTruncated bool   `json:"stderr_truncated"`
}

// ReadFileResult holds the result of a bounded SFTP file read.
type ReadFileResult struct {
	Path      string `json:"path"`
	Size      int64  `json:"size"`
	Truncated bool   `json:"truncated"`
	Content   string `json:"content"`
}

// WriteFileResult holds the result of an SFTP file write.
type WriteFileResult struct {
	Path         string `json:"path"`
	BytesWritten int    `json:"bytes_written"`
}

// limitedBuffer caps stored bytes while silently discarding excess writes so
// remote commands never receive EPIPE when output exceeds maxBytes.
type limitedBuffer struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	maxBytes  int
	truncated bool
}

func newLimitedBuffer(maxBytes int) *limitedBuffer {
	return &limitedBuffer{maxBytes: maxBytes}
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.maxBytes <= 0 {
		if len(p) > 0 {
			b.truncated = true
		}
		return len(p), nil
	}
	remaining := b.maxBytes - b.buf.Len()
	if remaining <= 0 {
		if len(p) > 0 {
			b.truncated = true
		}
		return len(p), nil
	}
	if len(p) > remaining {
		_, _ = b.buf.Write(p[:remaining])
		b.truncated = true
	} else {
		_, _ = b.buf.Write(p)
	}
	return len(p), nil
}

func (b *limitedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func (b *limitedBuffer) Truncated() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.truncated
}

// Exec runs a non-interactive command on host with timeout and bounded output capture.
func (p *Pool) Exec(ctx context.Context, host, command string, timeout time.Duration, maxOutputBytes int) (*ExecResult, error) {
	if timeout <= 0 {
		timeout = p.cfg.Defaults.ExecTimeout.Std()
	}
	if maxOutputBytes <= 0 {
		maxOutputBytes = p.cfg.Defaults.MaxOutputBytes
	}

	execCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var (
		session *ssh.Session
		release func()
		err     error
	)

	// Open session with one automatic reconnect attempt if a pooled connection went stale.
	for attempt := range 2 {
		var client *ssh.Client
		client, release, err = p.acquire(execCtx, host)
		if err != nil {
			return nil, err
		}
		session, err = client.NewSession()
		if err == nil {
			break
		}
		release()
		p.evictClient(host, client)
		if attempt == 1 {
			return nil, fmt.Errorf("open ssh session on %q: %w", host, err)
		}
	}
	defer release()
	defer session.Close()

	stdoutBuf := newLimitedBuffer(maxOutputBytes)
	stderrBuf := newLimitedBuffer(maxOutputBytes)
	session.Stdout = stdoutBuf
	session.Stderr = stderrBuf

	start := time.Now()
	if err := session.Start(command); err != nil {
		return nil, fmt.Errorf("start command on %q: %w", host, err)
	}

	waitDone := make(chan error, 1)
	go func() {
		waitDone <- session.Wait()
	}()

	var waitErr error
	select {
	case waitErr = <-waitDone:
	case <-execCtx.Done():
		_ = session.Signal(ssh.SIGKILL)
		_ = session.Close()
		select {
		case <-waitDone:
		case <-time.After(2 * time.Second):
		}
		duration := time.Since(start).Milliseconds()
		return &ExecResult{
			ExitCode:        -1,
			DurationMS:      duration,
			Stdout:          stdoutBuf.String(),
			Stderr:          stderrBuf.String(),
			StdoutTruncated: stdoutBuf.Truncated(),
			StderrTruncated: stderrBuf.Truncated(),
		}, fmt.Errorf("command timed out or canceled after %dms: %w", duration, execCtx.Err())
	}

	duration := time.Since(start).Milliseconds()
	exitCode := 0
	if waitErr != nil {
		if exitErr, ok := errors.AsType[*ssh.ExitError](waitErr); ok {
			exitCode = exitErr.ExitStatus()
		} else {
			if _, ok := errors.AsType[*ssh.ExitMissingError](waitErr); ok {
				exitCode = -1
			} else {
				return nil, fmt.Errorf("command execution failed on %q: %w", host, waitErr)
			}
		}
	}

	return &ExecResult{
		ExitCode:        exitCode,
		DurationMS:      duration,
		Stdout:          stdoutBuf.String(),
		Stderr:          stderrBuf.String(),
		StdoutTruncated: stdoutBuf.Truncated(),
		StderrTruncated: stderrBuf.Truncated(),
	}, nil
}

func (p *Pool) openSFTP(ctx context.Context, host string) (*sftp.Client, func(), error) {
	for attempt := range 2 {
		client, release, err := p.acquire(ctx, host)
		if err != nil {
			return nil, nil, err
		}
		sc, err := sftp.NewClient(client)
		if err == nil {
			cleanup := func() {
				_ = sc.Close()
				release()
			}
			return sc, cleanup, nil
		}
		release()
		p.evictClient(host, client)
		if attempt == 1 {
			return nil, nil, fmt.Errorf("open sftp subsystem on %q: %w", host, err)
		}
	}
	return nil, nil, fmt.Errorf("open sftp subsystem on %q: exhausted retries", host)
}

// ReadFile reads a remote file via SFTP, bounded to maxBytes.
func (p *Pool) ReadFile(ctx context.Context, host, remotePath string, maxBytes int) (*ReadFileResult, error) {
	if maxBytes <= 0 || maxBytes > p.cfg.Defaults.MaxFileBytes {
		maxBytes = p.cfg.Defaults.MaxFileBytes
	}

	sc, cleanup, err := p.openSFTP(ctx, host)
	if err != nil {
		return nil, err
	}
	defer cleanup()

	f, err := sc.Open(remotePath)
	if err != nil {
		return nil, fmt.Errorf("open remote file %q on %q: %w", remotePath, host, err)
	}
	defer f.Close()

	var totalSize int64 = -1
	if info, statErr := f.Stat(); statErr == nil {
		if info.IsDir() {
			return nil, fmt.Errorf("remote path %q on %q is a directory", remotePath, host)
		}
		totalSize = info.Size()
	}

	data, err := io.ReadAll(io.LimitReader(f, int64(maxBytes)+1))
	if err != nil {
		return nil, fmt.Errorf("read remote file %q on %q: %w", remotePath, host, err)
	}

	truncated := false
	if len(data) > maxBytes {
		data = data[:maxBytes]
		truncated = true
	}
	if totalSize < 0 {
		totalSize = int64(len(data))
	}

	return &ReadFileResult{
		Path:      remotePath,
		Size:      totalSize,
		Truncated: truncated,
		Content:   string(data),
	}, nil
}

// WriteFile writes content to a remote file via SFTP.
func (p *Pool) WriteFile(ctx context.Context, host, remotePath string, content []byte, perm os.FileMode) (*WriteFileResult, error) {
	sc, cleanup, err := p.openSFTP(ctx, host)
	if err != nil {
		return nil, err
	}
	defer cleanup()

	f, err := sc.OpenFile(remotePath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
	if err != nil {
		return nil, fmt.Errorf("open remote file %q for writing on %q: %w", remotePath, host, err)
	}

	n, writeErr := f.Write(content)
	closeErr := f.Close()
	if writeErr != nil {
		return nil, fmt.Errorf("write remote file %q on %q: %w", remotePath, host, writeErr)
	}
	if closeErr != nil {
		return nil, fmt.Errorf("close remote file %q on %q: %w", remotePath, host, closeErr)
	}
	if perm != 0 {
		if err := sc.Chmod(remotePath, perm); err != nil {
			return nil, fmt.Errorf("chmod remote file %q on %q: %w", remotePath, host, err)
		}
	}

	return &WriteFileResult{
		Path:         remotePath,
		BytesWritten: n,
	}, nil
}
