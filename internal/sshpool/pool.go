package sshpool

import (
	"context"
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

// Runner abstracts remote SSH/SFTP operations so MCP tools can be unit-tested with fakes.
type Runner interface {
	Exec(ctx context.Context, host, command string, timeout time.Duration, maxOutputBytes int) (*ExecResult, error)
	HostStatus(ctx context.Context, host string, timeout time.Duration) (*HostStatus, error)
	ReadFile(ctx context.Context, host, remotePath string, maxBytes int) (*ReadFileResult, error)
	WriteFile(ctx context.Context, host, remotePath string, content []byte, perm os.FileMode) (*WriteFileResult, error)
	Close() error
}

type pooledConn struct {
	client   *ssh.Client
	lastUsed time.Time
	active   int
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

// Close stops the reaper and closes all pooled SSH connections.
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
		if err := pc.client.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (p *Pool) reapLoop() {
	defer p.wg.Done()
	idleTimeout := p.cfg.Defaults.IdleTimeout.Std()
	interval := max(min(idleTimeout/2, 30*time.Second), time.Second)

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-p.stopCh:
			return
		case now := <-ticker.C:
			p.evictIdle(now, idleTimeout)
		}
	}
}

func (p *Pool) evictIdle(now time.Time, idleTimeout time.Duration) {
	var toClose []*ssh.Client
	p.mu.Lock()
	for name, pc := range p.conns {
		if pc.active == 0 && now.Sub(pc.lastUsed) >= idleTimeout {
			toClose = append(toClose, pc.client)
			delete(p.conns, name)
		}
	}
	p.mu.Unlock()

	for _, c := range toClose {
		_ = c.Close()
	}
}

func (p *Pool) acquire(ctx context.Context, host string) (*ssh.Client, func(), error) {
	hcfg, ok := p.cfg.Host(host)
	if !ok {
		return nil, nil, fmt.Errorf("unknown host %q", host)
	}

	hlock := p.hostLocks[host]
	hlock.Lock()
	defer hlock.Unlock()

	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil, nil, errors.New("ssh pool is closed")
	}
	pc := p.conns[host]
	if pc != nil {
		pc.active++
		pc.lastUsed = time.Now()
		client := pc.client
		p.mu.Unlock()

		if isClientAlive(ctx, client) {
			return client, func() { p.release(host, pc) }, nil
		}
		// Connection is stale; detach and reconnect.
		p.releaseAndEvict(host, pc)
	} else {
		p.mu.Unlock()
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
		_ = client.Close()
		return nil, nil, errors.New("ssh pool is closed")
	}
	p.conns[host] = newPC
	p.mu.Unlock()

	return client, func() { p.release(host, newPC) }, nil
}

func (p *Pool) release(host string, pc *pooledConn) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if pc.active > 0 {
		pc.active--
	}
	pc.lastUsed = time.Now()
	if p.conns[host] != pc && pc.active == 0 {
		go func(c *ssh.Client) { _ = c.Close() }(pc.client)
	}
}

func (p *Pool) releaseAndEvict(host string, pc *pooledConn) {
	var toClose *ssh.Client
	p.mu.Lock()
	if pc.active > 0 {
		pc.active--
	}
	if p.conns[host] == pc {
		delete(p.conns, host)
	}
	if pc.active == 0 {
		toClose = pc.client
	}
	p.mu.Unlock()

	if toClose != nil {
		_ = toClose.Close()
	}
}

// evictClient removes a broken client from the pool so the next acquire reconnects.
func (p *Pool) evictClient(host string, client *ssh.Client) {
	var toClose *ssh.Client
	p.mu.Lock()
	if pc, ok := p.conns[host]; ok && pc.client == client {
		delete(p.conns, host)
		if pc.active == 0 {
			toClose = pc.client
		}
	}
	p.mu.Unlock()

	if toClose != nil {
		_ = toClose.Close()
	}
}

func isClientAlive(ctx context.Context, client *ssh.Client) bool {
	done := make(chan bool, 1)
	go func() {
		_, _, err := client.SendRequest("keepalive@openssh.com", true, nil)
		done <- (err == nil)
	}()

	timer := time.NewTimer(3 * time.Second)
	defer timer.Stop()

	select {
	case ok := <-done:
		return ok
	case <-timer.C:
		return false
	case <-ctx.Done():
		return false
	}
}

func (p *Pool) dial(ctx context.Context, h *config.HostConfig) (*ssh.Client, error) {
	authMethods, cleanupAgent, err := buildAuthMethods(h)
	if err != nil {
		return nil, fmt.Errorf("host %q auth setup: %w", h.Name, err)
	}
	defer cleanupAgent()

	hostKeyCallback, err := buildHostKeyCallback(h)
	if err != nil {
		return nil, fmt.Errorf("host %q host key setup: %w", h.Name, err)
	}

	connectTimeout := p.cfg.Defaults.ConnectTimeout.Std()
	sshCfg := &ssh.ClientConfig{
		User:            h.User,
		Auth:            authMethods,
		HostKeyCallback: hostKeyCallback,
		Timeout:         connectTimeout,
	}

	addr := net.JoinHostPort(h.Host, strconv.Itoa(h.Port))
	dialCtx, cancel := context.WithTimeout(ctx, connectTimeout)
	defer cancel()

	rawConn, err := (&net.Dialer{}).DialContext(dialCtx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("dial %s (%s): %w", h.Name, addr, err)
	}

	// Ensure cancellation aborts an in-flight SSH handshake.
	stopCancel := context.AfterFunc(dialCtx, func() {
		_ = rawConn.Close()
	})
	defer stopCancel()

	c, chans, reqs, err := ssh.NewClientConn(rawConn, addr, sshCfg)
	if err != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("ssh handshake %s (%s): %w", h.Name, addr, err)
	}
	return ssh.NewClient(c, chans, reqs), nil
}

func buildAuthMethods(h *config.HostConfig) ([]ssh.AuthMethod, func(), error) {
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
			return nil, cleanup, fmt.Errorf("read private key: %w", err)
		}
		var signer ssh.Signer
		if h.KeyPassphraseEnv != "" {
			pass := os.Getenv(h.KeyPassphraseEnv)
			if pass == "" {
				return nil, cleanup, fmt.Errorf("passphrase env %q is empty", h.KeyPassphraseEnv)
			}
			signer, err = ssh.ParsePrivateKeyWithPassphrase(keyBytes, []byte(pass))
		} else {
			signer, err = ssh.ParsePrivateKey(keyBytes)
		}
		if err != nil {
			return nil, cleanup, fmt.Errorf("parse private key: %w", err)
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
			conn, err := net.Dial("unix", sock)
			if err != nil {
				if len(methods) == 0 {
					return nil, cleanup, fmt.Errorf("connect ssh-agent: %w", err)
				}
			} else {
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

func buildHostKeyCallback(h *config.HostConfig) (ssh.HostKeyCallback, error) {
	if h.InsecureIgnoreHostKey {
		return ssh.InsecureIgnoreHostKey(), nil
	}
	cb, err := knownhosts.New(h.KnownHostsPath)
	if err != nil {
		return nil, fmt.Errorf("load known_hosts %q (configure known_hosts or set insecure_ignore_host_key: true): %w", h.KnownHostsPath, err)
	}
	return cb, nil
}
