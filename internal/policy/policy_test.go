package policy

import (
	"strings"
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
      - '^echo [a-zA-Z0-9_-]+$'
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
		"rm -r -v -f /",
		"rm -rf /.",
		"rm --no-preserve-root -rf /",
		"/bin/rm -rf /",
		`\rm -rf /`,
		`'rm' -rf /`,
		`r""m -rf /`,
		"sudo rm -rf /",
		"sh -c 'rm -rf /'",
		"bash -lc \"reboot\"",
		"mkfs.ext4 /dev/sda1",
		"/usr/sbin/mkfs.xfs /dev/nvme0n1",
		"wipefs -a /dev/nvme0n1",
		"dd if=/dev/zero of=/dev/sda bs=1M",
		`dd if=/dev/zero of="/dev/sda"`,
		"shutdown -h now",
		"reboot",
		"/sbin/reboot",
		"(reboot)",
		"reboot;",
		"poweroff",
		"halt",
		"init 0",
		"systemctl reboot",
		"systemctl --force reboot",
		":(){ :|:& };:",
		"boom() { boom | boom & }; boom",
		"echo boom > /dev/sda",
		"echo boom | tee /dev/sda",
		"chmod -R 777 /",
		"chmod -R 777 /*",
		"chown -R nobody:nobody /",
	}

	for _, host := range []string{"ro", "al", "full"} {
		for _, cmd := range dangerous {
			if _, err := eng.CheckCommand(host, cmd); err == nil {
				t.Errorf("host=%s expected command %q to be blocked, got nil", host, cmd)
			}
		}
	}
}

func TestFullModeAllowsSafeAndRespectsGlobalDenylistWithoutLeakingPattern(t *testing.T) {
	eng := newTestEngine(t)

	allowed := []string{
		"rm -rf /tmp/build-cache",
		"systemctl restart nginx",
		"ls -la /var/log && df -h",
		"grep reboot /var/log/syslog",
		"grep halt /var/log/messages",
		"dd if=/dev/zero of=/dev/null bs=1M count=1",
	}
	for _, cmd := range allowed {
		if _, err := eng.CheckCommand("full", cmd); err != nil {
			t.Errorf("expected full mode to allow %q, got %v", cmd, err)
		}
	}

	if _, err := eng.CheckCommand("full", "secret-dump --all"); err == nil {
		t.Error("expected global denylist to block secret-dump on full host")
	} else if strings.Contains(err.Error(), "secret-dump") {
		t.Errorf("denylist error should not leak regex pattern: %v", err)
	}
}

func TestAllowlistModeAnchoringAndMultiline(t *testing.T) {
	eng := newTestEngine(t)

	if normalized, err := eng.CheckCommand("al", "  systemctl restart myapp  "); err != nil || normalized != "systemctl restart myapp" {
		t.Fatalf("expected allowlisted command to pass and trim: normalized=%q err=%v", normalized, err)
	}
	blocked := []string{
		"systemctl restart sshd",
		"systemctl restart myapp; id",
		"systemctl restart myapp\nid",
		"echo forbidden-word",
		"echo ok && whoami",
	}
	for _, cmd := range blocked {
		if _, err := eng.CheckCommand("al", cmd); err == nil {
			t.Errorf("expected allowlist mode to block %q", cmd)
		}
	}
}

func TestReadOnlyModeAndSecurityBypasses(t *testing.T) {
	eng := newTestEngine(t)

	allowed := []string{
		"ls -la /var/log",
		"/usr/bin/ls -la /var/log",
		"ps aux | grep nginx | head -n 20",
		"systemctl status nginx",
		"docker logs --tail 50 api",
		"find /var/log -maxdepth 2 -name '*.log'",
		"ip addr show",
		"ip -br link",
		"sysctl kernel.hostname",
		"sysctl -a",
		"nginx -t",
		"cat '/var/log/a;b.log'",
		"sort -u /var/log/a.log | uniq -c",
		"hostname -f",
		"date -u",
		"git status",
		"git log -n 5",
	}
	for _, cmd := range allowed {
		if _, err := eng.CheckCommand("ro", cmd); err != nil {
			t.Errorf("expected readonly mode to allow %q, got %v", cmd, err)
		}
	}

	blocked := []string{
		// ANSI-C quoting desync RCE
		`ls $'a\''; id #'`,
		`ls $"foo"`,
		// Bare variable / IFS / brace expansion bypasses
		"find /tmp -delete$X",
		"find /tmp {-delete,}",
		"echo $HOME",
		`ls "$HOME"`,
		// Dangerous binaries previously in simpleReadOnlyCommands
		"env id",
		"env -S sh",
		"printenv",
		"rg --pre sh pattern /etc",
		"sort -o /tmp/out /etc/hosts",
		"sort -uo /tmp/out /etc/hosts",
		"sort --compress-program=sh /etc/hosts",
		"uniq /etc/hosts /tmp/out",
		"sar -o /tmp/out 1 1",
		"file -C",
		"ss -K dst 1.2.3.4",
		"ifconfig eth0 down",
		"journalctl --vacuum-time=1s",
		"dmesg -C",
		"date -s '2020-01-01'",
		"hostname hacked",
		// Option-value spoofing on subcommand CLIs
		"docker -l info rm -f api",
		"podman --log-level info run alpine",
		"systemctl -o cat restart nginx",
		"kubectl -n logs exec pod -- sh",
		"git -c status push",
		"git -C status reset --hard",
		// Dangerous flags on allowed git/kubectl subcommands
		"git status -c core.pager=sh",
		"git diff --ext-diff",
		"git log --output=/tmp/out",
		"kubectl get pods --kubeconfig=/tmp/evil",
		// Arbitrary binary paths
		"/tmp/ls",
		"./cat /etc/hosts",
		"/dev/shm/id",
		// ip / sysctl / nginx edge cases
		"ip addr a 1.2.3.4/24 dev eth0",
		"ip netns exec ns sh",
		"ip -b /tmp/batch",
		"sysctl --system",
		"sysctl -f /tmp/evil.conf",
		"sysctl -qp /tmp/evil.conf",
		"sysctl -w net.ipv4.ip_forward=1",
		"nginx",
		// General shell mutation & operators
		"touch /tmp/x",
		"rm /tmp/x",
		"systemctl restart nginx",
		"docker rm -f api",
		"find /tmp -delete",
		"find /tmp -exec sh -c id {} \\;",
		"ls -la; whoami",
		"ls -la && id",
		"ls -la || id",
		"cat /etc/hosts > /tmp/out",
		"cat <(id)",
		"echo $(whoami)",
		"ls `id`",
		"ls\nid",
		"ls |",
		"FOO=bar ls",
		"ls # comment",
	}
	for _, cmd := range blocked {
		if _, err := eng.CheckCommand("ro", cmd); err == nil {
			t.Errorf("expected readonly mode to block %q, got nil", cmd)
		}
	}
}

func TestFilePolicy(t *testing.T) {
	eng := newTestEngine(t)

	if p, err := eng.CheckReadFile("ro", "/var/log/syslog"); err != nil || p != "/var/log/syslog" {
		t.Fatalf("expected /var/log/syslog allowed, got p=%q err=%v", p, err)
	}
	if p, err := eng.CheckReadFile("ro", "/etc/nginx/nginx.conf"); err != nil || p != "/etc/nginx/nginx.conf" {
		t.Fatalf("expected exact file allowed, got p=%q err=%v", p, err)
	}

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
		{"ro", "/var/log/a\nb"},
	}
	for _, tc := range badReads {
		if _, err := eng.CheckReadFile(tc.host, tc.path); err == nil {
			t.Errorf("expected CheckReadFile(%q, %q) to fail", tc.host, tc.path)
		}
	}

	if _, err := eng.CheckWriteFile("ro", "/var/log/test.log", 10); err == nil {
		t.Error("expected write_file on readonly host to fail")
	}
	if _, err := eng.CheckWriteFile("full", "/tmp/work/out.txt", -1); err == nil {
		t.Error("expected negative size in CheckWriteFile to fail")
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
