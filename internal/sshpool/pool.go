package sshpool

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/krau/ssh-mcp/internal/config"
)

const keepaliveProbeInterval = 30 * time.Second

// dummyProbeKey is a static public key used only to query knownhosts.KeyError.Want
// for the algorithms configured in known_hosts for a host.
var dummyProbeKey = mustNewDummyProbeKey()

func mustNewDummyProbeKey() ssh.PublicKey {
	pub := ed25519.PublicKey(make([]byte, ed25519.PublicKeySize))
	k, err := ssh.NewPublicKey(pub)
	if err != nil {
		panic(err)
	}
	return k
}

// Runner abstracts remote SSH/SFTP operations so MCP tools can be unit-tested with fakes.
type Runner interface {
	Exec(ctx context.Context, host, command string, timeout time.Duration, maxOutputBytes int) (*ExecResult, error)
	HostStatus(ctx context.Context, host string, timeout time.Duration) (*HostStatus, error)
	ReadFile(ctx context.Context, host, remotePath string, maxBytes int) (*ReadFileResult, error)
	WriteFile(ctx context.Context, host, remotePath string, content []byte, perm *os.FileMode) (*WriteFileResult, error)
	Close() error
}

type pooledConn struct {
	client    *ssh.Client
	lastUsed  time.Time
	active    int
	closeOnce sync.Once
	closeErr  error
}

func (pc *pooledConn) close() error {
	pc.closeOnce.Do(func() {
		pc.closeErr = pc.client.Close()
	})
	return pc.closeErr
}

// Pool manages reusable SSH connections per host with idle expiration and auto-reconnect.
type Pool struct {
	cfg       *config.Config
	mu        sync.Mutex
	conns     map[string]*pooledConn
	hostLocks map[string]*sync.Mutex
	closed    bool
	stopCh    chan struct{}
	wg        sync.WaitGroup
}

// New creates a Pool and starts its background idle connection reaper.
func New(cfg *config.Config) *Pool {
	hostLocks := make(map[string]*sync.Mutex, len(cfg.Hosts))
	for name := range cfg.Hosts {
		hostLocks[name] = &sync.Mutex{}
	}
	p := &Pool{
		cfg:       cfg,
		conns:     make(map[string]*pooledConn),
		hostLocks: hostLocks,
		stopCh:    make(chan struct{}),
	}
	p.wg.Add(1)
	go p.reapLoop()
	return p
}

// Close stops the reaper and closes all pooled SSH connections at most once.
func (p *Pool) Close() error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.closed = true
	close(p.stopCh)
	conns := p.conns
	p.conns = make(map[string]*pooledConn)
	p.mu.Unlock()

	p.wg.Wait()

	var firstErr error
	for _, pc := range conns {
		if err := pc.close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (p *Pool) currentConfig() *config.Config {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.cfg
}

func (p *Pool) hostLock(host string) *sync.Mutex {
	p.mu.Lock()
	defer p.mu.Unlock()
	l, ok := p.hostLocks[host]
	if !ok {
		l = &sync.Mutex{}
		p.hostLocks[host] = l
	}
	return l
}

// Reload swaps the pool's Config atomically, detaching pooled connections for any removed
// or connection-modified hosts while letting in-flight active sessions drain cleanly.
func (p *Pool) Reload(newCfg *config.Config) {
	var toClose []*pooledConn

	p.mu.Lock()
	oldCfg := p.cfg
	p.cfg = newCfg
	for name := range newCfg.Hosts {
		if _, ok := p.hostLocks[name]; !ok {
			p.hostLocks[name] = &sync.Mutex{}
		}
	}
	for name, pc := range p.conns {
		newHost, exists := newCfg.Hosts[name]
		oldHost := oldCfg.Hosts[name]
		if !exists || hostConnChanged(oldHost, newHost) {
			delete(p.conns, name)
			if pc.active == 0 {
				toClose = append(toClose, pc)
			}
		}
	}
	p.mu.Unlock()

	for _, pc := range toClose {
		_ = pc.close()
	}
}

func hostConnChanged(a, b *config.HostConfig) bool {
	if a == nil || b == nil {
		return true
	}
	return a.Host != b.Host ||
		a.Port != b.Port ||
		a.User != b.User ||
		a.KeyPath != b.KeyPath ||
		a.KeyPassphraseEnv != b.KeyPassphraseEnv ||
		a.UseAgent != b.UseAgent ||
		a.KnownHostsPath != b.KnownHostsPath ||
		a.InsecureIgnoreHostKey != b.InsecureIgnoreHostKey
}

func (p *Pool) reapLoop() {
	defer p.wg.Done()
	idleTimeout := p.currentConfig().Defaults.IdleTimeout.Std()
	interval := max(min(idleTimeout/2, 30*time.Second), time.Second)

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-p.stopCh:
			return
		case now := <-ticker.C:
			p.evictIdle(now, p.currentConfig().Defaults.IdleTimeout.Std())
		}
	}
}

func (p *Pool) evictIdle(now time.Time, idleTimeout time.Duration) {
	var toClose []*pooledConn
	p.mu.Lock()
	for name, pc := range p.conns {
		if pc.active == 0 && now.Sub(pc.lastUsed) >= idleTimeout {
			toClose = append(toClose, pc)
			delete(p.conns, name)
		}
	}
	p.mu.Unlock()

	for _, pc := range toClose {
		_ = pc.close()
	}
}

func (p *Pool) acquire(ctx context.Context, host string) (*ssh.Client, func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	hcfg, ok := p.currentConfig().Host(host)
	if !ok {
		return nil, nil, fmt.Errorf("unknown host %q", host)
	}

	// Fast path: reuse a recently active connection without per-host serialization,
	// preserving SSH channel multiplexing for concurrent requests.
	now := time.Now()
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil, nil, errors.New("ssh pool is closed")
	}
	if pc := p.conns[host]; pc != nil && now.Sub(pc.lastUsed) < keepaliveProbeInterval {
		pc.active++
		pc.lastUsed = now
		client := pc.client
		p.mu.Unlock()
		return client, func() { p.release(host, pc) }, nil
	}
	p.mu.Unlock()

	// Slow path: serialize probe or dial per host to avoid thundering herd.
	hlock := p.hostLock(host)
	hlock.Lock()
	defer hlock.Unlock()

	// Re-fetch latest host config after acquiring per-host lock in case Reload ran.
	hcfg, ok = p.currentConfig().Host(host)
	if !ok {
		return nil, nil, fmt.Errorf("unknown host %q", host)
	}

	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}

	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil, nil, errors.New("ssh pool is closed")
	}
	pc := p.conns[host]
	if pc != nil {
		pc.active++
		needProbe := time.Since(pc.lastUsed) >= keepaliveProbeInterval
		pc.lastUsed = time.Now()
		client := pc.client
		p.mu.Unlock()

		if !needProbe {
			return client, func() { p.release(host, pc) }, nil
		}

		alive, probeErr := isClientAlive(ctx, client)
		if alive {
			return client, func() { p.release(host, pc) }, nil
		}
		if probeErr != nil {
			// Caller canceled; do not evict a potentially healthy shared connection.
			p.release(host, pc)
			return nil, nil, probeErr
		}
		// Connection is stale; detach and reconnect.
		p.releaseAndEvict(host, pc)
	} else {
		p.mu.Unlock()
	}

	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}

	client, err := p.dial(ctx, hcfg)
	if err != nil {
		return nil, nil, err
	}

	newPC := &pooledConn{
		client:   client,
		lastUsed: time.Now(),
		active:   1,
	}
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		_ = newPC.close()
		return nil, nil, errors.New("ssh pool is closed")
	}
	p.conns[host] = newPC
	p.mu.Unlock()

	return client, func() { p.release(host, newPC) }, nil
}

func (p *Pool) release(host string, pc *pooledConn) {
	var shouldClose bool
	p.mu.Lock()
	if pc.active > 0 {
		pc.active--
	}
	pc.lastUsed = time.Now()
	if p.conns[host] != pc && pc.active == 0 {
		shouldClose = true
	}
	p.mu.Unlock()

	if shouldClose {
		_ = pc.close()
	}
}

func (p *Pool) releaseAndEvict(host string, pc *pooledConn) {
	var shouldClose bool
	p.mu.Lock()
	if pc.active > 0 {
		pc.active--
	}
	if p.conns[host] == pc {
		delete(p.conns, host)
	}
	if pc.active == 0 {
		shouldClose = true
	}
	p.mu.Unlock()

	if shouldClose {
		_ = pc.close()
	}
}

// evictClient removes a broken client from the pool so the next acquire reconnects.
func (p *Pool) evictClient(host string, client *ssh.Client) {
	var toClose *pooledConn
	p.mu.Lock()
	if pc, ok := p.conns[host]; ok && pc.client == client {
		delete(p.conns, host)
		if pc.active == 0 {
			toClose = pc
		}
	}
	p.mu.Unlock()

	if toClose != nil {
		_ = toClose.close()
	}
}

// isClientAlive probes the SSH connection. It returns (false, ctxErr) when caller's
// context is canceled so callers can distinguish cancellation from a dead connection.
func isClientAlive(ctx context.Context, client *ssh.Client) (bool, error) {
	done := make(chan bool, 1)
	go func() {
		_, _, err := client.SendRequest("keepalive@openssh.com", true, nil)
		done <- (err == nil)
	}()

	timer := time.NewTimer(3 * time.Second)
	defer timer.Stop()

	select {
	case ok := <-done:
		return ok, nil
	case <-timer.C:
		return false, nil
	case <-ctx.Done():
		return false, ctx.Err()
	}
}

func (p *Pool) dial(ctx context.Context, h *config.HostConfig) (*ssh.Client, error) {
	connectTimeout := p.currentConfig().Defaults.ConnectTimeout.Std()
	dialCtx, cancel := context.WithTimeout(ctx, connectTimeout)
	defer cancel()

	authMethods, cleanupAgent, err := buildAuthMethods(dialCtx, h)
	if err != nil {
		return nil, fmt.Errorf("host %q auth setup: %w", h.Name, err)
	}
	defer cleanupAgent()

	addr := net.JoinHostPort(h.Host, strconv.Itoa(h.Port))
	hostKeyCallback, hostKeyAlgos, err := buildHostKeyCallback(h, addr)
	if err != nil {
		return nil, fmt.Errorf("host %q host key setup: %w", h.Name, err)
	}

	sshCfg := &ssh.ClientConfig{
		User:              h.User,
		Auth:              authMethods,
		HostKeyCallback:   hostKeyCallback,
		HostKeyAlgorithms: hostKeyAlgos,
	}

	rawConn, err := (&net.Dialer{}).DialContext(dialCtx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("dial %s (%s): %w", h.Name, addr, err)
	}

	if deadline, ok := dialCtx.Deadline(); ok {
		_ = rawConn.SetDeadline(deadline)
	}

	// Ensure cancellation aborts an in-flight SSH handshake.
	stopCancel := context.AfterFunc(dialCtx, func() {
		_ = rawConn.Close()
	})

	c, chans, reqs, err := ssh.NewClientConn(rawConn, addr, sshCfg)
	if err != nil {
		stopCancel()
		_ = rawConn.Close()
		return nil, fmt.Errorf("ssh handshake %s (%s): %w", h.Name, addr, err)
	}
	// If dialCtx fired between NewClientConn succeeding and stopCancel, rawConn
	// may already be closing; reject rather than pooling a broken connection.
	if !stopCancel() {
		_ = c.Close()
		return nil, fmt.Errorf("ssh handshake %s (%s): %w", h.Name, addr, dialCtx.Err())
	}
	_ = rawConn.SetDeadline(time.Time{})

	return ssh.NewClient(c, chans, reqs), nil
}

func buildAuthMethods(ctx context.Context, h *config.HostConfig) ([]ssh.AuthMethod, func(), error) {
	var methods []ssh.AuthMethod
	var agentConn net.Conn
	cleanup := func() {
		if agentConn != nil {
			_ = agentConn.Close()
		}
	}

	if h.KeyPath != "" {
		keyBytes, err := os.ReadFile(h.KeyPath)
		if err != nil {
			// Avoid leaking local private key path in returned errors or audit logs.
			return nil, cleanup, errors.New("failed to read configured private key")
		}
		var signer ssh.Signer
		if h.KeyPassphraseEnv != "" {
			pass := os.Getenv(h.KeyPassphraseEnv)
			if pass == "" {
				return nil, cleanup, errors.New("configured key passphrase environment variable is empty")
			}
			signer, err = ssh.ParsePrivateKeyWithPassphrase(keyBytes, []byte(pass))
		} else {
			signer, err = ssh.ParsePrivateKey(keyBytes)
		}
		if err != nil {
			return nil, cleanup, errors.New("failed to parse configured private key")
		}
		methods = append(methods, ssh.PublicKeys(signer))
	}

	if h.UseAgent {
		sock := os.Getenv("SSH_AUTH_SOCK")
		if sock == "" {
			if len(methods) == 0 {
				return nil, cleanup, errors.New("use_agent enabled but SSH_AUTH_SOCK is not set")
			}
		} else {
			conn, err := (&net.Dialer{}).DialContext(ctx, "unix", sock)
			if err != nil {
				if len(methods) == 0 {
					return nil, cleanup, errors.New("failed to connect to ssh-agent")
				}
			} else {
				if deadline, ok := ctx.Deadline(); ok {
					_ = conn.SetDeadline(deadline)
				}
				agentConn = conn
				ag := agent.NewClient(conn)
				methods = append(methods, ssh.PublicKeysCallback(ag.Signers))
			}
		}
	}

	if len(methods) == 0 {
		cleanup()
		return nil, func() {}, errors.New("no usable ssh authentication method available")
	}
	return methods, cleanup, nil
}

func buildHostKeyCallback(h *config.HostConfig, addr string) (ssh.HostKeyCallback, []string, error) {
	if h.InsecureIgnoreHostKey {
		return ssh.InsecureIgnoreHostKey(), nil, nil
	}
	cb, err := knownhosts.New(h.KnownHostsPath)
	if err != nil {
		return nil, nil, errors.New("failed to load configured known_hosts file (configure known_hosts or set insecure_ignore_host_key: true)")
	}
	return cb, knownHostAlgorithms(cb, addr), nil
}

// knownHostAlgorithms discovers which host key algorithms are recorded in known_hosts
// for addr so SSH handshake negotiates a matching algorithm instead of failing with key mismatch.
func knownHostAlgorithms(cb ssh.HostKeyCallback, addr string) []string {
	err := cb(addr, &net.TCPAddr{}, dummyProbeKey)
	var keyErr *knownhosts.KeyError
	if !errors.As(err, &keyErr) || len(keyErr.Want) == 0 {
		return nil
	}

	seen := make(map[string]struct{}, len(keyErr.Want)*2)
	var algos []string
	add := func(a string) {
		if _, ok := seen[a]; !ok {
			seen[a] = struct{}{}
			algos = append(algos, a)
		}
	}
	for _, want := range keyErr.Want {
		kt := want.Key.Type()
		if kt == ssh.KeyAlgoRSA {
			add(ssh.KeyAlgoRSASHA512)
			add(ssh.KeyAlgoRSASHA256)
			add(ssh.KeyAlgoRSA)
		} else {
			add(kt)
		}
	}
	return algos
}
