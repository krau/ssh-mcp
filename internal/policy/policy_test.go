package policy

import (
	"testing"

	"github.com/krau/ssh-mcp/internal/config"
)

func newTestEngine(t *testing.T) *Engine {
	t.Helper()
	cfg, err := config.Parse([]byte(`
defaults:
  max_file_bytes: 100
  denylist:
    - '(?i)\bsecret-dump\b'
hosts:
  ro:
    host: 10.0.0.1
    user: ops
    use_agent: true
    mode: readonly
    allowed_paths:
      - /var/log
      - /etc/nginx/nginx.conf
  al:
    host: 10.0.0.2
    user: deploy
    use_agent: true
    mode: allowlist
    allowlist:
      - '^systemctl (status|restart) myapp$'
      - '^echo '
    denylist:
      - 'forbidden-word'
    allowed_paths:
      - /srv/app
  full:
    host: 10.0.0.3
    user: admin
    use_agent: true
    mode: full
    allowed_paths:
      - /tmp/work
  nofile:
    host: 10.0.0.4
    user: ops
    use_agent: true
    mode: full
`))
	if err != nil {
		t.Fatalf("parse test config: %v", err)
	}
	eng, err := NewEngine(cfg)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	return eng
}

func TestBuiltinHighRiskCommandsBlockedInAllModes(t *testing.T) {
	eng := newTestEngine(t)

	dangerous := []string{
		"rm -rf /",
		"rm -fr /*",
		"rm -r -f /",
		"rm --no-preserve-root -rf /",
		"mkfs.ext4 /dev/sda1",
		"wipefs -a /dev/nvme0n1",
		"dd if=/dev/zero of=/dev/sda bs=1M",
		"shutdown -h now",
		"reboot",
		"poweroff",
		"halt",
		"init 0",
		"systemctl reboot",
		":(){ :|:& };:",
		"echo boom > /dev/sda",
		"chmod -R 777 /",
		"chown -R nobody:nobody /",
	}

	for _, host := range []string{"ro", "al", "full"} {
		for _, cmd := range dangerous {
			if err := eng.CheckCommand(host, cmd); err == nil {
				t.Errorf("host=%s expected command %q to be blocked, got nil", host, cmd)
			}
		}
	}
}

func TestFullModeAllowsSafeAndRespectsGlobalDenylist(t *testing.T) {
	eng := newTestEngine(t)

	allowed := []string{
		"rm -rf /tmp/build-cache",
		"systemctl restart nginx",
		"ls -la /var/log && df -h",
	}
	for _, cmd := range allowed {
		if err := eng.CheckCommand("full", cmd); err != nil {
			t.Errorf("expected full mode to allow %q, got %v", cmd, err)
		}
	}

	if err := eng.CheckCommand("full", "secret-dump --all"); err == nil {
		t.Error("expected global denylist to block secret-dump on full host")
	}
}

func TestAllowlistMode(t *testing.T) {
	eng := newTestEngine(t)

	if err := eng.CheckCommand("al", "systemctl restart myapp"); err != nil {
		t.Fatalf("expected allowlisted command to pass: %v", err)
	}
	if err := eng.CheckCommand("al", "systemctl restart sshd"); err == nil {
		t.Fatal("expected non-allowlisted command to fail")
	}
	if err := eng.CheckCommand("al", "echo forbidden-word"); err == nil {
		t.Fatal("expected host denylist to override allowlist")
	}
}

func TestReadOnlyMode(t *testing.T) {
	eng := newTestEngine(t)

	allowed := []string{
		"ls -la /var/log",
		"ps aux | grep nginx | head -n 20",
		"systemctl status nginx",
		"docker logs --tail 50 api",
		"find /var/log -maxdepth 2 -name '*.log'",
		"ip addr show",
		"sysctl kernel.hostname",
		"nginx -t",
		"cat '/var/log/a;b.log'",
	}
	for _, cmd := range allowed {
		if err := eng.CheckCommand("ro", cmd); err != nil {
			t.Errorf("expected readonly mode to allow %q, got %v", cmd, err)
		}
	}

	blocked := []string{
		"touch /tmp/x",
		"rm /tmp/x",
		"systemctl restart nginx",
		"docker rm -f api",
		"find /tmp -delete",
		"find /tmp -exec sh -c id {} \\;",
		"ip addr add 1.2.3.4/24 dev eth0",
		"sysctl -w net.ipv4.ip_forward=1",
		"ls -la; whoami",
		"ls -la && id",
		"ls -la || id",
		"cat /etc/hosts > /tmp/out",
		"echo $(whoami)",
		"ls `id`",
		"ls\nid",
		"ls |",
	}
	for _, cmd := range blocked {
		if err := eng.CheckCommand("ro", cmd); err == nil {
			t.Errorf("expected readonly mode to block %q, got nil", cmd)
		}
	}
}

func TestFilePolicy(t *testing.T) {
	eng := newTestEngine(t)

	// Allowed read under directory and exact file match.
	if p, err := eng.CheckReadFile("ro", "/var/log/syslog"); err != nil || p != "/var/log/syslog" {
		t.Fatalf("expected /var/log/syslog allowed, got p=%q err=%v", p, err)
	}
	if p, err := eng.CheckReadFile("ro", "/etc/nginx/nginx.conf"); err != nil || p != "/etc/nginx/nginx.conf" {
		t.Fatalf("expected exact file allowed, got p=%q err=%v", p, err)
	}

	// Prefix collision, traversal, relative, unconfigured paths must fail.
	badReads := []struct {
		host string
		path string
	}{
		{"ro", "/var/log2/syslog"},
		{"ro", "/var/log/../etc/shadow"},
		{"ro", "var/log/syslog"},
		{"ro", "/etc/shadow"},
		{"nofile", "/tmp/anything"},
		{"ro", "/var/log/a\x00b"},
	}
	for _, tc := range badReads {
		if _, err := eng.CheckReadFile(tc.host, tc.path); err == nil {
			t.Errorf("expected CheckReadFile(%q, %q) to fail", tc.host, tc.path)
		}
	}

	// Write checks: forbidden on readonly, enforced max_file_bytes, allowed on full/allowlist.
	if _, err := eng.CheckWriteFile("ro", "/var/log/test.log", 10); err == nil {
		t.Error("expected write_file on readonly host to fail")
	}
	if _, err := eng.CheckWriteFile("full", "/tmp/work/out.txt", 101); err == nil {
		t.Error("expected write_file exceeding max_file_bytes to fail")
	}
	if p, err := eng.CheckWriteFile("full", "/tmp/work/out.txt", 50); err != nil || p != "/tmp/work/out.txt" {
		t.Fatalf("expected write_file on full host to pass, got p=%q err=%v", p, err)
	}
	if p, err := eng.CheckWriteFile("al", "/srv/app/config.yaml", 20); err != nil || p != "/srv/app/config.yaml" {
		t.Fatalf("expected write_file on allowlist host to pass, got p=%q err=%v", p, err)
	}
}
