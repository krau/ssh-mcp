package sshpool

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/krau/ssh-mcp/internal/config"
)

func TestLimitedBuffer(t *testing.T) {
	b := newLimitedBuffer(10)
	n, err := b.Write([]byte("12345"))
	if err != nil || n != 5 {
		t.Fatalf("first write: n=%d err=%v", n, err)
	}
	if b.Truncated() {
		t.Fatal("should not be truncated yet")
	}

	n, err = b.Write([]byte("67890abcdef"))
	if err != nil || n != 11 {
		t.Fatalf("second write must report full len to avoid EPIPE: n=%d err=%v", n, err)
	}
	if !b.Truncated() {
		t.Fatal("expected truncated=true")
	}
	if got := b.String(); got != "1234567890" {
		t.Fatalf("expected %q, got %q", "1234567890", got)
	}
}

func TestParseHostStatusLinuxAndEdgeCases(t *testing.T) {
	sample := `__HOSTNAME__
web-01
__UPTIME__
 13:20:00 up 14 days,  2:15,  1 user,  load average: 0.42, 0.35, 0.28
__LOADAVG__
0.42 0.35 0.28 1/234 5678
__MEMINFO__
MemTotal:        8000000 kB
MemFree:         1000000 kB
MemAvailable:    2000000 kB
__DISK__
Filesystem     1024-blocks      Used Available Capacity Mounted on
tmpfs              4000000         0   4000000       0% /dev/shm
devfs                    1         1         0     100% /dev
/dev/vda1         40000000  10000000  30000000      25% /
/dev/mapper/very-long-vg-name-lv_data
                 100000000 100500000   -500000     101% /data
`
	st := ParseHostStatus("prod-web", sample)
	if st.Hostname != "web-01" {
		t.Fatalf("unexpected hostname: %q", st.Hostname)
	}
	if st.Load == nil || st.Load.Load1 != 0.42 || st.Load.Load5 != 0.35 || st.Load.Load15 != 0.28 {
		t.Fatalf("unexpected load: %+v", st.Load)
	}
	if st.Memory == nil || st.Memory.TotalBytes != 8000000*1024 || st.Memory.UsedPercent != 75 {
		t.Fatalf("unexpected memory: %+v", st.Memory)
	}
	if len(st.Disks) != 2 {
		t.Fatalf("expected 2 non-virtual disks (including wrapped 101%% disk), got %d: %+v", len(st.Disks), st.Disks)
	}
	if st.Disks[0].MountPoint != "/" || st.Disks[0].UsedPercent != 25 {
		t.Fatalf("unexpected root disk: %+v", st.Disks[0])
	}
	if st.Disks[1].MountPoint != "/data" || st.Disks[1].AvailableBytes != 0 || st.Disks[1].UsedPercent != 101 {
		t.Fatalf("unexpected /data disk: %+v", st.Disks[1])
	}
}

func TestParseProcMemInfoOverflowClamp(t *testing.T) {
	// Containerized kernels can report MemAvailable > MemTotal; must clamp without uint64 underflow.
	mem := parseProcMemInfo("MemTotal: 1000 kB\nMemAvailable: 2000 kB\n")
	if mem == nil || mem.UsedBytes != 0 || mem.AvailableBytes != 1000*1024 || mem.UsedPercent != 0 {
		t.Fatalf("expected clamped memory usage, got %+v", mem)
	}
}

func TestParseLoadFromUptimeUnicode(t *testing.T) {
	// Uppercase dotted İ expands in UTF-8 when lowercased; must not panic or mis-slice.
	load := parseLoadFromUptime("İİİİ 12:00 up 1 day, load average: 1.25, 0.75, 0.50")
	if load == nil || load.Load1 != 1.25 || load.Load5 != 0.75 || load.Load15 != 0.50 {
		t.Fatalf("unexpected load: %+v", load)
	}
}

func TestParseFreeBytesHeaderAware(t *testing.T) {
	// Older procps `free -b` has no `available` column (col 6 is cached).
	oldFree := `              total        used        free      shared     buffers      cached
Mem:           1000         400         600           0          50         150
`
	mem := parseFreeBytes(oldFree)
	if mem == nil || mem.AvailableBytes != 600 || mem.UsedBytes != 400 {
		t.Fatalf("unexpected old free parse: %+v", mem)
	}

	modernFree := `              total        used        free      shared  buff/cache   available
Mem:           1000         300         200          10         500         650
`
	mem2 := parseFreeBytes(modernFree)
	if mem2 == nil || mem2.AvailableBytes != 650 || mem2.UsedBytes != 300 {
		t.Fatalf("unexpected modern free parse: %+v", mem2)
	}
}

// TestPoolExecReuseAndKnownHosts exercises Pool against an in-process fake SSH server.
func TestPoolExecReuseAndKnownHosts(t *testing.T) {
	tmpDir := t.TempDir()

	// Generate client and host ed25519 keys.
	clientPub, clientPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate client key: %v", err)
	}
	clientSSHPub, err := ssh.NewPublicKey(clientPub)
	if err != nil {
		t.Fatalf("client ssh pub: %v", err)
	}
	clientPEM, err := ssh.MarshalPrivateKey(clientPriv, "")
	if err != nil {
		t.Fatalf("marshal client key: %v", err)
	}
	keyPath := filepath.Join(tmpDir, "id_ed25519")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(clientPEM), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}

	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate host key: %v", err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatalf("host signer: %v", err)
	}

	var connCount atomic.Int32
	srvCfg := &ssh.ServerConfig{
		PublicKeyCallback: func(c ssh.ConnMetadata, pubKey ssh.PublicKey) (*ssh.Permissions, error) {
			if string(pubKey.Marshal()) == string(clientSSHPub.Marshal()) {
				return &ssh.Permissions{}, nil
			}
			return nil, fmt.Errorf("unknown key")
		},
	}
	srvCfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			rawConn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				sshConn, chans, reqs, err := ssh.NewServerConn(c, srvCfg)
				if err != nil {
					return
				}
				connCount.Add(1)
				defer sshConn.Close()

				go func() {
					for req := range reqs {
						if req.WantReply {
							_ = req.Reply(true, nil)
						}
					}
				}()

				for newChan := range chans {
					if newChan.ChannelType() != "session" {
						_ = newChan.Reject(ssh.UnknownChannelType, "unsupported")
						continue
					}
					ch, chReqs, err := newChan.Accept()
					if err != nil {
						continue
					}
					go func(ch ssh.Channel, in <-chan *ssh.Request) {
						defer ch.Close()
						for req := range in {
							if req.Type != "exec" {
								if req.WantReply {
									_ = req.Reply(false, nil)
								}
								continue
							}
							var payload struct{ Command string }
							_ = ssh.Unmarshal(req.Payload, &payload)
							_ = req.Reply(true, nil)

							switch payload.Command {
							case "echo hello":
								_, _ = io.WriteString(ch, "hello\n")
								_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
							case "fail":
								_, _ = io.WriteString(ch.Stderr(), "boom\n")
								_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{42}))
							case "big":
								_, _ = io.WriteString(ch, strings.Repeat("x", 100))
								_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
							}
							return
						}
					}(ch, chReqs)
				}
			}(rawConn)
		}
	}()

	hostAddr, portStr, _ := net.SplitHostPort(ln.Addr().String())
	knownHostsPath := filepath.Join(tmpDir, "known_hosts")
	line := knownhosts.Line([]string{ln.Addr().String()}, hostSigner.PublicKey())
	if err := os.WriteFile(knownHostsPath, []byte(line+"\n"), 0o600); err != nil {
		t.Fatalf("write known_hosts: %v", err)
	}

	cfgYAML := fmt.Sprintf(`
defaults:
  known_hosts_path: %s
  idle_timeout: 5m
  max_output_bytes: 32
hosts:
  local:
    host: %s
    port: %s
    user: testuser
    key_path: %s
    mode: full
`, knownHostsPath, hostAddr, portStr, keyPath)

	cfg, err := config.Parse([]byte(cfgYAML))
	if err != nil {
		t.Fatalf("parse cfg: %v", err)
	}

	pool := New(cfg)
	defer pool.Close()

	res1, err := pool.Exec(context.Background(), "local", "echo hello", 5*time.Second, 32)
	if err != nil {
		t.Fatalf("exec 1 failed: %v", err)
	}
	if res1.ExitCode != 0 || res1.Stdout != "hello\n" || res1.StdoutTruncated {
		t.Fatalf("unexpected res1: %+v", res1)
	}

	// Canceled caller context must fail immediately without evicting the healthy pooled connection.
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := pool.Exec(canceledCtx, "local", "echo hello", 5*time.Second, 32); err == nil {
		t.Fatal("expected canceled context to return error")
	}

	res2, err := pool.Exec(context.Background(), "local", "fail", 5*time.Second, 32)
	if err != nil {
		t.Fatalf("exec 2 failed: %v", err)
	}
	if res2.ExitCode != 42 || res2.Stderr != "boom\n" {
		t.Fatalf("unexpected res2: %+v", res2)
	}

	res3, err := pool.Exec(context.Background(), "local", "big", 5*time.Second, 20)
	if err != nil {
		t.Fatalf("exec 3 failed: %v", err)
	}
	if len(res3.Stdout) != 20 || !res3.StdoutTruncated {
		t.Fatalf("expected truncated 20-byte stdout, got len=%d truncated=%v", len(res3.Stdout), res3.StdoutTruncated)
	}

	// Verify connection reuse: 3 exec calls + 1 canceled call should have dialed only 1 SSH connection.
	if got := connCount.Load(); got != 1 {
		t.Fatalf("expected 1 pooled SSH connection reused, got %d", got)
	}

	// Closing twice must be idempotent.
	if err := pool.Close(); err != nil {
		t.Fatalf("first Close failed: %v", err)
	}
	if err := pool.Close(); err != nil {
		t.Fatalf("second Close failed: %v", err)
	}
}
