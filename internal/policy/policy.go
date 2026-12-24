package policy

import (
	"errors"
	"fmt"
	"path"
	"regexp"
	"strings"

	"github.com/krau/ssh-mcp/internal/config"
)

type denyRule struct {
	name string
	re   *regexp.Regexp
}

// builtinDenyRules blocks catastrophic operations across all host modes.
var builtinDenyRules = []denyRule{
	{
		name: "rm-root",
		re:   regexp.MustCompile(`(?i)(^|[;&|(\s])rm\s+[^\n]*(--no-preserve-root|(-[a-zA-Z]*r[a-zA-Z]*f|-[a-zA-Z]*f[a-zA-Z]*r|-r\s+-f|-f\s+-r|--recursive[^\n]*--force|--force[^\n]*--recursive)[^\n]*\s+/+(\*|\s|$))`),
	},
	{
		name: "mkfs",
		re:   regexp.MustCompile(`(?i)(^|[;&|(\s])mkfs(\.[a-z0-9]+)?(\s|$)`),
	},
	{
		name: "wipefs",
		re:   regexp.MustCompile(`(?i)(^|[;&|(\s])wipefs(\s|$)`),
	},
	{
		name: "dd-block-device",
		re:   regexp.MustCompile(`(?i)(^|[;&|(\s])dd\s+[^\n]*\bof=/dev/`),
	},
	{
		name: "redirect-block-device",
		re:   regexp.MustCompile(`(?i)>\s*/dev/(sd|vd|xvd|nvme|hd|mmcblk|loop|dm-)`),
	},
	{
		name: "power-control",
		re:   regexp.MustCompile(`(?i)(^|[;&|(\s])(shutdown|reboot|poweroff|halt)(\s|$)`),
	},
	{
		name: "init-runlevel",
		re:   regexp.MustCompile(`(?i)(^|[;&|(\s])(init|telinit)\s+[06](\s|$)`),
	},
	{
		name: "systemctl-power",
		re:   regexp.MustCompile(`(?i)(^|[;&|(\s])systemctl\s+(poweroff|reboot|halt|kexec)(\s|$)`),
	},
	{
		name: "fork-bomb",
		re:   regexp.MustCompile(`:\s*\(\s*\)\s*\{[^}]*:\s*\|\s*:[^}]*&\s*\}\s*;\s*:`),
	},
	{
		name: "chmod-chown-root",
		re:   regexp.MustCompile(`(?i)(^|[;&|(\s])(chmod|chown)\s+[^\n]*(-R|--recursive)[^\n]*\s+/+(\s|$)`),
	},
}

// Engine enforces command and file-access rules for all configured hosts.
type Engine struct {
	maxFileBytes int
	globalDeny   []*regexp.Regexp
	hosts        map[string]*hostPolicy
}

type hostPolicy struct {
	cfg       *config.HostConfig
	allowlist []*regexp.Regexp
	denylist  []*regexp.Regexp
}

// NewEngine compiles regex policies from a validated Config.
func NewEngine(cfg *config.Config) (*Engine, error) {
	globalDeny, err := compileAll(cfg.Defaults.Denylist)
	if err != nil {
		return nil, fmt.Errorf("compile global denylist: %w", err)
	}
	hosts := make(map[string]*hostPolicy, len(cfg.Hosts))
	for name, h := range cfg.Hosts {
		al, err := compileAll(h.Allowlist)
		if err != nil {
			return nil, fmt.Errorf("host %q allowlist: %w", name, err)
		}
		dl, err := compileAll(h.Denylist)
		if err != nil {
			return nil, fmt.Errorf("host %q denylist: %w", name, err)
		}
		hosts[name] = &hostPolicy{
			cfg:       h,
			allowlist: al,
			denylist:  dl,
		}
	}
	return &Engine{
		maxFileBytes: cfg.Defaults.MaxFileBytes,
		globalDeny:   globalDeny,
		hosts:        hosts,
	}, nil
}

func compileAll(patterns []string) ([]*regexp.Regexp, error) {
	out := make([]*regexp.Regexp, 0, len(patterns))
	for _, p := range patterns {
		re, err := regexp.Compile(p)
		if err != nil {
			return nil, err
		}
		out = append(out, re)
	}
	return out, nil
}

// CheckCommand validates whether command may execute on host.
func (e *Engine) CheckCommand(host, command string) error {
	hp, ok := e.hosts[host]
	if !ok {
		return fmt.Errorf("unknown host %q", host)
	}
	cmd := strings.TrimSpace(command)
	if cmd == "" {
		return errors.New("command cannot be empty")
	}
	if strings.ContainsRune(cmd, '\x00') {
		return errors.New("command contains NUL byte")
	}

	// 1. Built-in high-risk denylist always applies regardless of mode.
	for _, rule := range builtinDenyRules {
		if rule.re.MatchString(cmd) {
			return fmt.Errorf("command blocked by built-in safety rule %q", rule.name)
		}
	}

	// 2. Global and host-specific denylists.
	for _, re := range e.globalDeny {
		if re.MatchString(cmd) {
			return fmt.Errorf("command blocked by global denylist pattern %q", re.String())
		}
	}
	for _, re := range hp.denylist {
		if re.MatchString(cmd) {
			return fmt.Errorf("command blocked by host denylist pattern %q", re.String())
		}
	}

	// 3. Mode-specific policy.
	switch hp.cfg.Mode {
	case config.ModeFull:
		return nil
	case config.ModeAllowlist:
		for _, re := range hp.allowlist {
			if re.MatchString(cmd) {
				return nil
			}
		}
		return fmt.Errorf("command not permitted by allowlist on host %q", host)
	case config.ModeReadOnly:
		if err := checkReadOnlyCommand(cmd); err != nil {
			return fmt.Errorf("readonly policy rejected command on host %q: %w", host, err)
		}
		return nil
	default:
		return fmt.Errorf("unsupported host mode %q", hp.cfg.Mode)
	}
}

// CheckReadFile validates a remote file read path and returns its cleaned path.
func (e *Engine) CheckReadFile(host, remotePath string) (string, error) {
	hp, ok := e.hosts[host]
	if !ok {
		return "", fmt.Errorf("unknown host %q", host)
	}
	return checkAllowedPath(host, remotePath, hp.cfg.AllowedPaths)
}

// CheckWriteFile validates a remote file write (host mode, path allowlist, size limit)
// and returns the cleaned path.
func (e *Engine) CheckWriteFile(host, remotePath string, size int) (string, error) {
	hp, ok := e.hosts[host]
	if !ok {
		return "", fmt.Errorf("unknown host %q", host)
	}
	if hp.cfg.Mode == config.ModeReadOnly {
		return "", fmt.Errorf("write_file is forbidden on readonly host %q", host)
	}
	if size > e.maxFileBytes {
		return "", fmt.Errorf("content size %d exceeds max_file_bytes limit (%d)", size, e.maxFileBytes)
	}
	return checkAllowedPath(host, remotePath, hp.cfg.AllowedPaths)
}

func checkAllowedPath(host, remotePath string, allowedPaths []string) (string, error) {
	if len(allowedPaths) == 0 {
		return "", fmt.Errorf("file access denied: no allowed_paths configured for host %q", host)
	}
	if strings.ContainsRune(remotePath, '\x00') {
		return "", errors.New("path contains NUL byte")
	}
	p := strings.TrimSpace(remotePath)
	if p == "" || !strings.HasPrefix(p, "/") {
		return "", fmt.Errorf("path %q must be an absolute path starting with /", remotePath)
	}
	for seg := range strings.SplitSeq(p, "/") {
		if seg == ".." {
			return "", fmt.Errorf("path %q must not contain '..' traversal segments", remotePath)
		}
	}
	cleaned := path.Clean(p)
	for _, base := range allowedPaths {
		if base == "/" || cleaned == base || strings.HasPrefix(cleaned, base+"/") {
			return cleaned, nil
		}
	}
	return "", fmt.Errorf("path %q is outside allowed_paths for host %q", cleaned, host)
}

// simpleReadOnlyCommands are commands that perform inspection without mutating state.
var simpleReadOnlyCommands = map[string]struct{}{
	"ls": {}, "ll": {}, "cat": {}, "head": {}, "tail": {},
	"wc": {}, "grep": {}, "egrep": {}, "fgrep": {}, "rg": {},
	"cut": {}, "sort": {}, "uniq": {}, "tr": {}, "diff": {},
	"stat": {}, "file": {}, "readlink": {}, "realpath": {},
	"pwd": {}, "id": {}, "whoami": {}, "who": {}, "w": {}, "last": {},
	"uptime": {}, "uname": {}, "hostname": {}, "date": {}, "cal": {},
	"df": {}, "du": {}, "free": {}, "vmstat": {}, "iostat": {}, "mpstat": {}, "sar": {},
	"ps": {}, "pgrep": {}, "lscpu": {}, "lsblk": {}, "lsusb": {}, "lspci": {}, "lsmod": {},
	"lsof": {}, "ss": {}, "netstat": {}, "ifconfig": {},
	"ping": {}, "dig": {}, "nslookup": {}, "host": {}, "getent": {},
	"env": {}, "printenv": {}, "which": {}, "type": {},
	"md5sum": {}, "sha1sum": {}, "sha256sum": {},
	"dmesg": {}, "journalctl": {}, "zcat": {}, "zgrep": {}, "lsattr": {},
}

var readOnlySubcommands = map[string]map[string]struct{}{
	"systemctl": {
		"status": {}, "is-active": {}, "is-enabled": {}, "is-failed": {},
		"list-units": {}, "list-unit-files": {}, "list-timers": {}, "list-sockets": {},
		"show": {}, "cat": {},
	},
	"docker": {
		"ps": {}, "images": {}, "logs": {}, "inspect": {}, "stats": {},
		"info": {}, "version": {}, "top": {}, "port": {},
	},
	"podman": {
		"ps": {}, "images": {}, "logs": {}, "inspect": {}, "stats": {},
		"info": {}, "version": {}, "top": {}, "port": {},
	},
	"kubectl": {
		"get": {}, "describe": {}, "logs": {}, "top": {},
		"version": {}, "cluster-info": {}, "api-resources": {},
	},
	"git": {
		"status": {}, "log": {}, "diff": {}, "show": {},
		"rev-parse": {},
	},
}

func checkReadOnlyCommand(cmd string) error {
	if strings.ContainsAny(cmd, "\r\n") {
		return errors.New("multiline commands are not allowed in readonly mode")
	}
	segments, err := splitReadOnlyPipeline(cmd)
	if err != nil {
		return err
	}
	for _, seg := range segments {
		tokens, err := splitShellWords(seg)
		if err != nil {
			return err
		}
		if len(tokens) == 0 {
			return errors.New("empty command segment")
		}
		if err := validateReadOnlySegment(tokens); err != nil {
			return err
		}
	}
	return nil
}

// splitReadOnlyPipeline splits by unquoted '|' while rejecting shell chaining,
// redirection, backgrounding, and command substitution operators.
func splitReadOnlyPipeline(cmd string) ([]string, error) {
	var segments []string
	var cur strings.Builder
	inSingle := false
	inDouble := false
	escaped := false

	for i := 0; i < len(cmd); i++ {
		ch := cmd[i]
		if escaped {
			cur.WriteByte(ch)
			escaped = false
			continue
		}
		if ch == '\\' && !inSingle {
			escaped = true
			cur.WriteByte(ch)
			continue
		}
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
			cur.WriteByte(ch)
			continue
		}
		if ch == '"' && !inSingle {
			inDouble = !inDouble
			cur.WriteByte(ch)
			continue
		}

		// Command substitution is active inside double quotes as well as unquoted.
		if !inSingle {
			if ch == '`' {
				return nil, errors.New("backtick command substitution is not allowed in readonly mode")
			}
			if ch == '$' && i+1 < len(cmd) && (cmd[i+1] == '(' || cmd[i+1] == '{') {
				return nil, errors.New("shell expansion/substitution is not allowed in readonly mode")
			}
		}

		if !inSingle && !inDouble {
			switch ch {
			case ';', '&', '>', '<', '(', ')':
				return nil, fmt.Errorf("shell operator %q is not allowed in readonly mode", string(ch))
			case '|':
				if i+1 < len(cmd) && cmd[i+1] == '|' {
					return nil, errors.New("shell operator \"||\" is not allowed in readonly mode")
				}
				seg := strings.TrimSpace(cur.String())
				if seg == "" {
					return nil, errors.New("empty pipeline segment")
				}
				segments = append(segments, seg)
				cur.Reset()
				continue
			}
		}

		cur.WriteByte(ch)
	}

	if escaped || inSingle || inDouble {
		return nil, errors.New("unterminated quote or escape sequence")
	}
	if last := strings.TrimSpace(cur.String()); last != "" {
		segments = append(segments, last)
	} else {
		return nil, errors.New("trailing pipe operator")
	}
	return segments, nil
}

func splitShellWords(s string) ([]string, error) {
	var words []string
	var cur strings.Builder
	inSingle := false
	inDouble := false
	escaped := false
	hasToken := false

	for i := 0; i < len(s); i++ {
		ch := s[i]
		if escaped {
			cur.WriteByte(ch)
			escaped = false
			hasToken = true
			continue
		}
		if ch == '\\' && !inSingle {
			escaped = true
			hasToken = true
			continue
		}
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
			hasToken = true
			continue
		}
		if ch == '"' && !inSingle {
			inDouble = !inDouble
			hasToken = true
			continue
		}
		if !inSingle && !inDouble && (ch == ' ' || ch == '\t') {
			if hasToken {
				words = append(words, cur.String())
				cur.Reset()
				hasToken = false
			}
			continue
		}
		cur.WriteByte(ch)
		hasToken = true
	}
	if escaped || inSingle || inDouble {
		return nil, errors.New("unterminated quote or escape sequence")
	}
	if hasToken {
		words = append(words, cur.String())
	}
	return words, nil
}

func validateReadOnlySegment(tokens []string) error {
	bin := path.Base(tokens[0])
	if _, ok := simpleReadOnlyCommands[bin]; ok {
		return nil
	}

	if allowedSubs, ok := readOnlySubcommands[bin]; ok {
		sub := firstNonFlagArg(tokens[1:])
		if sub == "" {
			return fmt.Errorf("%s requires an allowed read-only subcommand", bin)
		}
		if _, allowed := allowedSubs[sub]; allowed {
			return nil
		}
		return fmt.Errorf("%s subcommand %q is not permitted in readonly mode", bin, sub)
	}

	switch bin {
	case "find":
		for _, tok := range tokens[1:] {
			switch tok {
			case "-exec", "-execdir", "-ok", "-okdir", "-delete", "-fprint", "-fprint0", "-fprintf", "-fls":
				return fmt.Errorf("find action %q is not permitted in readonly mode", tok)
			}
		}
		return nil
	case "ip":
		for _, tok := range tokens[1:] {
			switch tok {
			case "add", "del", "delete", "set", "replace", "change", "flush", "append", "prepend":
				return fmt.Errorf("ip mutation action %q is not permitted in readonly mode", tok)
			}
		}
		return nil
	case "sysctl":
		for _, tok := range tokens[1:] {
			if tok == "-w" || tok == "--write" || tok == "-p" || tok == "--load" || strings.Contains(tok, "=") {
				return fmt.Errorf("sysctl write option %q is not permitted in readonly mode", tok)
			}
		}
		return nil
	case "nginx":
		for _, tok := range tokens[1:] {
			if tok != "-t" && tok != "-T" && tok != "-v" && tok != "-V" {
				return fmt.Errorf("nginx argument %q is not permitted in readonly mode", tok)
			}
		}
		return nil
	}

	return fmt.Errorf("command %q is not in the readonly allowlist", bin)
}

func firstNonFlagArg(args []string) string {
	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			return a
		}
	}
	return ""
}
