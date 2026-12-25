package sshpool

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strings"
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
	cfg := p.currentConfig()
	if timeout <= 0 {
		timeout = cfg.Defaults.ExecTimeout.Std()
	}
	if maxOutputBytes <= 0 {
		maxOutputBytes = cfg.Defaults.MaxOutputBytes
	}

	execCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var (
		client  *ssh.Client
		session *ssh.Session
		release func()
		err     error
	)

	// Open session with one automatic reconnect attempt if a pooled connection went stale.
	for attempt := range 2 {
		client, release, err = p.acquire(execCtx, host)
		if err != nil {
			return nil, err
		}
		session, err = openSessionWithContext(execCtx, client)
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

	// Bind execCtx cancellation so blocked session.Start / session.Wait abort promptly.
	stopSessionCancel := context.AfterFunc(execCtx, func() {
		_ = session.Signal(ssh.SIGKILL)
		_ = session.Close()
	})
	defer stopSessionCancel()

	if err := session.Start(command); err != nil {
		if execCtx.Err() != nil {
			p.evictClient(host, client)
			return nil, fmt.Errorf("start command on %q timed out or canceled: %w", host, execCtx.Err())
		}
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
			// Connection appears half-open/hung; evict so future calls reconnect and close unblocks Wait.
			p.evictClient(host, client)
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

func openSessionWithContext(ctx context.Context, client *ssh.Client) (*ssh.Session, error) {
	type result struct {
		sess *ssh.Session
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		s, err := client.NewSession()
		ch <- result{sess: s, err: err}
	}()

	select {
	case r := <-ch:
		return r.sess, r.err
	case <-ctx.Done():
		go func() {
			if r := <-ch; r.sess != nil {
				_ = r.sess.Close()
			}
		}()
		return nil, ctx.Err()
	}
}

func (p *Pool) openSFTP(ctx context.Context, host string) (*sftp.Client, *ssh.Client, func(), error) {
	for attempt := range 2 {
		client, release, err := p.acquire(ctx, host)
		if err != nil {
			return nil, nil, nil, err
		}
		sc, err := newSFTPWithContext(ctx, client)
		if err == nil {
			cleanup := func() {
				_ = sc.Close()
				release()
			}
			return sc, client, cleanup, nil
		}
		release()
		p.evictClient(host, client)
		if attempt == 1 {
			return nil, nil, nil, fmt.Errorf("open sftp subsystem on %q: %w", host, err)
		}
	}
	return nil, nil, nil, fmt.Errorf("open sftp subsystem on %q: exhausted retries", host)
}

func newSFTPWithContext(ctx context.Context, client *ssh.Client) (*sftp.Client, error) {
	type result struct {
		sc  *sftp.Client
		err error
	}
	ch := make(chan result, 1)
	go func() {
		sc, err := sftp.NewClient(client)
		ch <- result{sc: sc, err: err}
	}()

	select {
	case r := <-ch:
		return r.sc, r.err
	case <-ctx.Done():
		go func() {
			if r := <-ch; r.sc != nil {
				_ = r.sc.Close()
			}
		}()
		return nil, ctx.Err()
	}
}

// withDefaultOpTimeout ensures SFTP operations have a bounded timeout even if caller omits one.
func (p *Pool) withDefaultOpTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	if _, hasDeadline := ctx.Deadline(); hasDeadline {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, p.currentConfig().Defaults.ExecTimeout.Std())
}

// verifyCanonicalAllowed checks that canonicalPath lies within the host's configured
// allowed_paths (evaluating canonical remote allowed_paths via RealPath when they exist
// so OS symlinks like /var/run -> /run work while escaping symlinks are rejected).
func (p *Pool) verifyCanonicalAllowed(sc *sftp.Client, host, canonicalPath string) error {
	hcfg, ok := p.currentConfig().Host(host)
	if !ok {
		return fmt.Errorf("unknown host %q", host)
	}
	if len(hcfg.AllowedPaths) == 0 {
		return fmt.Errorf("file access denied: no allowed_paths configured for host %q", host)
	}
	cleaned := path.Clean(canonicalPath)
	for _, allowed := range hcfg.AllowedPaths {
		base := path.Clean(allowed)
		if pathWithin(cleaned, base) {
			return nil
		}
		if resolvedBase, err := sc.RealPath(base); err == nil {
			if pathWithin(cleaned, path.Clean(resolvedBase)) {
				return nil
			}
		}
	}
	return fmt.Errorf("resolved path %q is outside allowed_paths for host %q", cleaned, host)
}

func pathWithin(target, base string) bool {
	return base == "/" || target == base || strings.HasPrefix(target, base+"/")
}

// ReadFile reads a regular remote file via SFTP, verifying canonical path containment
// (preventing symlink escapes), enforcing timeouts/cancellation, and bounding read bytes.
func (p *Pool) ReadFile(ctx context.Context, host, remotePath string, maxBytes int) (*ReadFileResult, error) {
	defaultMax := p.currentConfig().Defaults.MaxFileBytes
	if maxBytes <= 0 || maxBytes > defaultMax {
		maxBytes = defaultMax
	}

	opCtx, cancel := p.withDefaultOpTimeout(ctx)
	defer cancel()

	sc, _, cleanup, err := p.openSFTP(opCtx, host)
	if err != nil {
		return nil, err
	}
	defer cleanup()

	stopCancel := context.AfterFunc(opCtx, func() {
		_ = sc.Close()
	})
	defer stopCancel()

	canonicalPath, err := sc.RealPath(remotePath)
	if err != nil {
		if opCtx.Err() != nil {
			return nil, fmt.Errorf("read_file %q on %q canceled: %w", remotePath, host, opCtx.Err())
		}
		return nil, fmt.Errorf("resolve remote path %q on %q: %w", remotePath, host, err)
	}
	if err := p.verifyCanonicalAllowed(sc, host, canonicalPath); err != nil {
		return nil, err
	}

	f, err := sc.Open(canonicalPath)
	if err != nil {
		return nil, fmt.Errorf("open remote file %q on %q: %w", remotePath, host, err)
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat remote file %q on %q: %w", remotePath, host, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("remote path %q on %q is not a regular file", remotePath, host)
	}

	data, err := io.ReadAll(io.LimitReader(f, int64(maxBytes)+1))
	if err != nil {
		if opCtx.Err() != nil {
			return nil, fmt.Errorf("read remote file %q on %q timed out or canceled: %w", remotePath, host, opCtx.Err())
		}
		return nil, fmt.Errorf("read remote file %q on %q: %w", remotePath, host, err)
	}

	truncated := false
	if len(data) > maxBytes {
		data = data[:maxBytes]
		truncated = true
	}

	return &ReadFileResult{
		Path:      remotePath,
		Size:      info.Size(),
		Truncated: truncated,
		Content:   string(data),
	}, nil
}

// WriteFile atomically writes content to a remote file via SFTP, verifying canonical
// parent directory containment, rejecting symlink targets, and setting permissions
// on the temporary file before writing content (preventing TOCTOU exposure).
func (p *Pool) WriteFile(ctx context.Context, host, remotePath string, content []byte, perm *os.FileMode) (*WriteFileResult, error) {
	opCtx, cancel := p.withDefaultOpTimeout(ctx)
	defer cancel()

	sc, _, cleanup, err := p.openSFTP(opCtx, host)
	if err != nil {
		return nil, err
	}
	defer cleanup()

	stopCancel := context.AfterFunc(opCtx, func() {
		_ = sc.Close()
	})
	defer stopCancel()

	parentDir := path.Dir(remotePath)
	baseName := path.Base(remotePath)
	if baseName == "" || baseName == "." || baseName == "/" {
		return nil, fmt.Errorf("invalid target file path %q", remotePath)
	}

	canonicalDir, err := sc.RealPath(parentDir)
	if err != nil {
		if opCtx.Err() != nil {
			return nil, fmt.Errorf("write_file %q on %q canceled: %w", remotePath, host, opCtx.Err())
		}
		return nil, fmt.Errorf("resolve parent directory %q on %q: %w", parentDir, host, err)
	}
	canonicalTarget := path.Join(canonicalDir, baseName)
	if err := p.verifyCanonicalAllowed(sc, host, canonicalTarget); err != nil {
		return nil, err
	}

	// Refuse writing over symlinks or directories; preserve existing permissions when perm == nil.
	var targetPerm os.FileMode = 0o600
	if perm != nil {
		targetPerm = *perm
	}
	if info, lstatErr := sc.Lstat(canonicalTarget); lstatErr == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("refusing to write through symlink %q on %q", remotePath, host)
		}
		if info.IsDir() {
			return nil, fmt.Errorf("remote path %q on %q is a directory", remotePath, host)
		}
		if perm == nil {
			targetPerm = info.Mode().Perm()
		}
	} else if !errors.Is(lstatErr, os.ErrNotExist) {
		return nil, fmt.Errorf("lstat remote file %q on %q: %w", remotePath, host, lstatErr)
	}

	tmpPath, err := uniqueTempPath(canonicalDir)
	if err != nil {
		return nil, err
	}

	tmpFile, err := sc.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
	if err != nil {
		return nil, fmt.Errorf("create temp file for %q on %q: %w", remotePath, host, err)
	}

	cleanupTmp := true
	defer func() {
		if !cleanupTmp {
			return
		}
		if err := sc.Remove(tmpPath); err != nil && opCtx.Err() != nil {
			// sc was closed by cancellation; best-effort cleanup on a fresh short-lived SFTP session.
			cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cleanCancel()
			if sc2, _, cleanup2, openErr := p.openSFTP(cleanCtx, host); openErr == nil {
				_ = sc2.Remove(tmpPath)
				cleanup2()
			}
		}
	}()

	// Apply restrictive/requested permissions on the open handle BEFORE writing content.
	if err := tmpFile.Chmod(targetPerm); err != nil {
		_ = tmpFile.Close()
		return nil, fmt.Errorf("chmod temp file for %q on %q: %w", remotePath, host, err)
	}

	n, writeErr := tmpFile.Write(content)
	closeErr := tmpFile.Close()
	if writeErr != nil {
		return nil, fmt.Errorf("write remote file %q on %q: %w", remotePath, host, writeErr)
	}
	if closeErr != nil {
		return nil, fmt.Errorf("close remote file %q on %q: %w", remotePath, host, closeErr)
	}

	// Atomically replace target via POSIX rename; fall back to standard SFTP rename if unsupported.
	if err := sc.PosixRename(tmpPath, canonicalTarget); err != nil {
		if renameErr := sc.Rename(tmpPath, canonicalTarget); renameErr != nil {
			return nil, fmt.Errorf("replace remote file %q on %q: %w", remotePath, host, renameErr)
		}
	}
	cleanupTmp = false

	return &WriteFileResult{
		Path:         remotePath,
		BytesWritten: n,
	}, nil
}

func uniqueTempPath(dir string) (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate temp filename: %w", err)
	}
	return path.Join(dir, ".ssh-mcp-"+hex.EncodeToString(b[:])+".tmp"), nil
}
