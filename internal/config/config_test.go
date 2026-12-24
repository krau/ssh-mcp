package config

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestParseValidDefaultsAndPublicHosts(t *testing.T) {
	raw := `
defaults:
  exec_timeout: 45s
  max_output_bytes: 32768
  denylist:
    - '(?i)\bcurl\b.*\|\s*sh\b'
hosts:
  zeta:
    host: 10.0.0.2
    user: deploy
    use_agent: true
    mode: allowlist
    allowlist:
      - '^systemctl restart myapp$'
    allowed_paths:
      - /etc/myapp/
      - /var/log/myapp
  alpha:
    host: 2001:db8::1
    port: 2222
    user: ops
    key_path: ~/.ssh/id_ed25519
    key_passphrase_env: SUPER_SECRET_ENV
    description: Production web node
    tags: [prod, web]
`
	cfg, err := Parse([]byte(raw))
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}

	if cfg.Defaults.ConnectTimeout.Std() != DefaultConnectTimeout {
		t.Fatalf("expected default connect timeout %v, got %v", DefaultConnectTimeout, cfg.Defaults.ConnectTimeout.Std())
	}
	if cfg.Defaults.ExecTimeout.Std() != 45*time.Second {
		t.Fatalf("expected exec timeout 45s, got %v", cfg.Defaults.ExecTimeout.Std())
	}
	if cfg.Defaults.MaxExecTimeout.Std() != DefaultMaxExecTimeout {
		t.Fatalf("expected default max_exec_timeout %v, got %v", DefaultMaxExecTimeout, cfg.Defaults.MaxExecTimeout.Std())
	}
	if cfg.Defaults.MaxOutputBytes != 32768 {
		t.Fatalf("expected max_output_bytes 32768, got %d", cfg.Defaults.MaxOutputBytes)
	}

	alpha, ok := cfg.Host("alpha")
	if !ok {
		t.Fatal("missing host alpha")
	}
	if alpha.Mode != ModeReadOnly {
		t.Fatalf("expected default mode readonly, got %q", alpha.Mode)
	}
	if alpha.Port != 2222 {
		t.Fatalf("expected port 2222, got %d", alpha.Port)
	}
	if strings.HasPrefix(alpha.KeyPath, "~/") {
		t.Fatalf("expected key_path home expansion, got %q", alpha.KeyPath)
	}

	zeta, ok := cfg.Host("zeta")
	if !ok {
		t.Fatal("missing host zeta")
	}
	if zeta.Port != DefaultPort {
		t.Fatalf("expected default port 22, got %d", zeta.Port)
	}
	if len(zeta.AllowedPaths) != 2 || zeta.AllowedPaths[0] != "/etc/myapp" {
		t.Fatalf("expected normalized allowed_paths, got %v", zeta.AllowedPaths)
	}

	// PublicHosts must be sorted and never leak sensitive fields.
	pub := cfg.PublicHosts()
	if len(pub) != 2 || pub[0].Name != "alpha" || pub[1].Name != "zeta" {
		t.Fatalf("unexpected public hosts ordering: %+v", pub)
	}
	data, err := json.Marshal(pub)
	if err != nil {
		t.Fatalf("marshal public hosts: %v", err)
	}
	jsonStr := string(data)
	for _, secret := range []string{"id_ed25519", "SUPER_SECRET_ENV", "key_path", "key_passphrase_env"} {
		if strings.Contains(jsonStr, secret) {
			t.Fatalf("public host JSON leaked sensitive string %q: %s", secret, jsonStr)
		}
	}
}

func TestParseWithoutHomeWhenAllHostsExplicit(t *testing.T) {
	t.Setenv("HOME", "")
	raw := `
hosts:
  a:
    host: 10.0.0.1
    user: ops
    use_agent: true
    known_hosts_path: /etc/ssh/known_hosts
  b:
    host: 10.0.0.2
    user: ops
    use_agent: true
    insecure_ignore_host_key: true
`
	if _, err := Parse([]byte(raw)); err != nil {
		t.Fatalf("expected Parse to succeed without HOME when hosts override known_hosts: %v", err)
	}
}

func TestParseValidationErrors(t *testing.T) {
	cases := []struct {
		name string
		yaml string
	}{
		{
			name: "no hosts",
			yaml: "defaults:\n  exec_timeout: 10s\n",
		},
		{
			name: "missing host addr",
			yaml: "hosts:\n  a:\n    user: ops\n    use_agent: true\n",
		},
		{
			name: "embedded port in host",
			yaml: "hosts:\n  a:\n    host: 1.2.3.4:22\n    user: ops\n    use_agent: true\n",
		},
		{
			name: "missing user",
			yaml: "hosts:\n  a:\n    host: 1.2.3.4\n    use_agent: true\n",
		},
		{
			name: "missing auth",
			yaml: "hosts:\n  a:\n    host: 1.2.3.4\n    user: ops\n",
		},
		{
			name: "invalid port",
			yaml: "hosts:\n  a:\n    host: 1.2.3.4\n    port: 70000\n    user: ops\n    use_agent: true\n",
		},
		{
			name: "invalid mode",
			yaml: "hosts:\n  a:\n    host: 1.2.3.4\n    user: ops\n    use_agent: true\n    mode: admin\n",
		},
		{
			name: "allowlist mode with empty allowlist",
			yaml: "hosts:\n  a:\n    host: 1.2.3.4\n    user: ops\n    use_agent: true\n    mode: allowlist\n",
		},
		{
			name: "empty regex in allowlist",
			yaml: "hosts:\n  a:\n    host: 1.2.3.4\n    user: ops\n    use_agent: true\n    mode: allowlist\n    allowlist: ['']\n",
		},
		{
			name: "empty regex in global denylist",
			yaml: "defaults:\n  denylist: ['  ']\nhosts:\n  a:\n    host: 1.2.3.4\n    user: ops\n    use_agent: true\n",
		},
		{
			name: "invalid regex in denylist",
			yaml: "hosts:\n  a:\n    host: 1.2.3.4\n    user: ops\n    use_agent: true\n    denylist: ['[unclosed']\n",
		},
		{
			name: "invalid key_passphrase_env looks like plaintext",
			yaml: "hosts:\n  a:\n    host: 1.2.3.4\n    user: ops\n    key_path: /tmp/id\n    key_passphrase_env: my-secret-pass!\n",
		},
		{
			name: "key_passphrase_env without key_path",
			yaml: "hosts:\n  a:\n    host: 1.2.3.4\n    user: ops\n    use_agent: true\n    key_passphrase_env: SSH_PASS\n",
		},
		{
			name: "max_exec_timeout less than exec_timeout",
			yaml: "defaults:\n  exec_timeout: 60s\n  max_exec_timeout: 30s\nhosts:\n  a:\n    host: 1.2.3.4\n    user: ops\n    use_agent: true\n",
		},
		{
			name: "relative allowed path",
			yaml: "hosts:\n  a:\n    host: 1.2.3.4\n    user: ops\n    use_agent: true\n    allowed_paths: ['var/log']\n",
		},
		{
			name: "dotdot in allowed path",
			yaml: "hosts:\n  a:\n    host: 1.2.3.4\n    user: ops\n    use_agent: true\n    allowed_paths: ['/var/log/../etc']\n",
		},
		{
			name: "control char in allowed path",
			yaml: "hosts:\n  a:\n    host: 1.2.3.4\n    user: ops\n    use_agent: true\n    allowed_paths: [\"/var/log\\n/etc\"]\n",
		},
		{
			name: "unknown field",
			yaml: "hosts:\n  a:\n    host: 1.2.3.4\n    user: ops\n    use_agent: true\n    typo_field: true\n",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Parse([]byte(tc.yaml)); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestLoadExampleConfig(t *testing.T) {
	cfg, err := Load("../../hosts.example.yaml")
	if err != nil {
		t.Fatalf("hosts.example.yaml failed validation: %v", err)
	}
	if len(cfg.Hosts) < 3 {
		t.Fatalf("expected at least 3 example hosts, got %d", len(cfg.Hosts))
	}
}
