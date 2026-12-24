package policy

import (
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"

	"github.com/krau/ssh-mcp/internal/config"
)

type denyRule struct {
	name string
	re   *regexp.Regexp
}

// fallbackDenyRules is only applied if a command cannot be parsed by the Bash AST parser.
var fallbackDenyRules = []denyRule{
	{
		name: "rm-root",
		re:   regexp.MustCompile(`(?i)(^|[;&|(\s'"])(\S*/)?rm\s+[^\n]*(--no-preserve-root|(-[a-zA-Z]*r[a-zA-Z]*f|-[a-zA-Z]*f[a-zA-Z]*r|-r\s+[^\n]*-f|-f\s+[^\n]*-r|--recursive[^\n]*--force|--force[^\n]*--recursive)[^\n]*\s+/+(\*|\.|/|\s|$))`),
	},
	{
		name: "mkfs",
		re:   regexp.MustCompile(`(?i)(^|[;&|(\s'"])(\S*/)?(mkfs(\.[a-z0-9]+)?|wipefs)(\s|[;&|)]|$)`),
	},
	{
		name: "dd-block-device",
		re:   regexp.MustCompile(`(?i)(^|[;&|(\s'"])(\S*/)?dd\s+[^\n]*\bof=["']?/dev/(sd|vd|xvd|nvme|hd|mmcblk|loop|dm-|md|mapper/)`),
	},
	{
		name: "redirect-block-device",
		re:   regexp.MustCompile(`(?i)>\s*["']?/dev/(sd|vd|xvd|nvme|hd|mmcblk|loop|dm-|md|mapper/)`),
	},
	{
		name: "power-control",
		re:   regexp.MustCompile(`(?i)(^|[;&|(\s'"])(\S*/)?(shutdown|reboot|poweroff|halt)(\s|[;&|)]|$)`),
	},
	{
		name: "fork-bomb",
		re:   regexp.MustCompile(`:\s*\(\s*\)\s*\{[^}]*:\s*\|\s*:[^}]*&\s*\}\s*;\s*:`),
	},
}

var blockDeviceRe = regexp.MustCompile(`^/dev/(sd|vd|xvd|nvme|hd|mmcblk|loop|dm-|md|mapper/)`)

// Engine enforces command and file-access rules for all configured hosts.
type Engine struct {
	maxFileBytes int
	globalDeny   []*regexp.Regexp
	hosts        map[string]*hostPolicy
}

type hostPolicy struct {
	cfg          *config.HostConfig
	allowlist    []*regexp.Regexp
	denylist     []*regexp.Regexp
	allowedPaths []string
}

// NewEngine compiles regex policies from a validated Config.
func NewEngine(cfg *config.Config) (*Engine, error) {
	globalDeny, err := compileAll(cfg.Defaults.Denylist, false)
	if err != nil {
		return nil, fmt.Errorf("compile global denylist: %w", err)
	}
	hosts := make(map[string]*hostPolicy, len(cfg.Hosts))
	for name, h := range cfg.Hosts {
		al, err := compileAll(h.Allowlist, true)
		if err != nil {
			return nil, fmt.Errorf("host %q allowlist: %w", name, err)
		}
		dl, err := compileAll(h.Denylist, false)
		if err != nil {
			return nil, fmt.Errorf("host %q denylist: %w", name, err)
		}
		cleanedPaths := make([]string, 0, len(h.AllowedPaths))
		for _, p := range h.AllowedPaths {
			cleanedPaths = append(cleanedPaths, path.Clean(p))
		}
		hosts[name] = &hostPolicy{
			cfg:          h,
			allowlist:    al,
			denylist:     dl,
			allowedPaths: cleanedPaths,
		}
	}
	return &Engine{
		maxFileBytes: cfg.Defaults.MaxFileBytes,
		globalDeny:   globalDeny,
		hosts:        hosts,
	}, nil
}

func compileAll(patterns []string, fullMatch bool) ([]*regexp.Regexp, error) {
	out := make([]*regexp.Regexp, 0, len(patterns))
	for _, p := range patterns {
		if strings.TrimSpace(p) == "" {
			return nil, errors.New("empty regex pattern")
		}
		src := p
		if fullMatch {
			src = `\A(?:` + p + `)\z`
		}
		re, err := regexp.Compile(src)
		if err != nil {
			return nil, err
		}
		out = append(out, re)
	}
	return out, nil
}

// CheckCommand validates whether command may execute on host and returns the normalized command string.
func (e *Engine) CheckCommand(host, command string) (string, error) {
	hp, ok := e.hosts[host]
	if !ok {
		return "", fmt.Errorf("unknown host %q", host)
	}
	cmd := strings.TrimSpace(command)
	if cmd == "" {
		return "", errors.New("command cannot be empty")
	}
	if strings.ContainsRune(cmd, '\x00') {
		return "", errors.New("command contains NUL byte")
	}

	// 1. Built-in high-risk safety rules always apply regardless of mode.
	if err := checkBuiltinSafety(cmd, 0); err != nil {
		return "", err
	}

	// 2. Global and host-specific denylists (do not leak regex patterns in error messages).
	for _, re := range e.globalDeny {
		if re.MatchString(cmd) {
			return "", errors.New("command blocked by global denylist")
		}
	}
	for _, re := range hp.denylist {
		if re.MatchString(cmd) {
			return "", fmt.Errorf("command blocked by host denylist on %q", host)
		}
	}

	// 3. Mode-specific policy.
	switch hp.cfg.Mode {
	case config.ModeFull:
		return cmd, nil
	case config.ModeAllowlist:
		if strings.ContainsAny(cmd, "\r\n") {
			return "", fmt.Errorf("multiline commands are not permitted in allowlist mode on host %q", host)
		}
		for _, re := range hp.allowlist {
			if re.MatchString(cmd) {
				return cmd, nil
			}
		}
		return "", fmt.Errorf("command not permitted by allowlist on host %q", host)
	case config.ModeReadOnly:
		if err := checkReadOnlyCommand(cmd); err != nil {
			return "", fmt.Errorf("readonly policy rejected command on host %q: %w", host, err)
		}
		return cmd, nil
	default:
		return "", fmt.Errorf("unsupported host mode %q", hp.cfg.Mode)
	}
}

// CheckReadFile validates a remote file read path and returns its cleaned path.
func (e *Engine) CheckReadFile(host, remotePath string) (string, error) {
	hp, ok := e.hosts[host]
	if !ok {
		return "", fmt.Errorf("unknown host %q", host)
	}
	return checkAllowedPath(host, remotePath, hp.allowedPaths)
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
	if size < 0 {
		return "", errors.New("content size cannot be negative")
	}
	if size > e.maxFileBytes {
		return "", fmt.Errorf("content size %d exceeds max_file_bytes limit (%d)", size, e.maxFileBytes)
	}
	return checkAllowedPath(host, remotePath, hp.allowedPaths)
}

// CheckCanonicalPath verifies a server-resolved canonical path (from SFTP RealPath)
// stays within the host's configured allowed_paths.
func (e *Engine) CheckCanonicalPath(host, canonicalPath string) error {
	hp, ok := e.hosts[host]
	if !ok {
		return fmt.Errorf("unknown host %q", host)
	}
	_, err := checkAllowedPath(host, canonicalPath, hp.allowedPaths)
	return err
}

func checkAllowedPath(host, remotePath string, allowedPaths []string) (string, error) {
	if len(allowedPaths) == 0 {
		return "", fmt.Errorf("file access denied: no allowed_paths configured for host %q", host)
	}
	if hasControlChars(remotePath) {
		return "", errors.New("path must not contain control characters")
	}
	if remotePath == "" || !strings.HasPrefix(remotePath, "/") {
		return "", fmt.Errorf("path %q must be an absolute path starting with /", remotePath)
	}
	for seg := range strings.SplitSeq(remotePath, "/") {
		if seg == ".." {
			return "", fmt.Errorf("path %q must not contain '..' traversal segments", remotePath)
		}
	}
	cleaned := path.Clean(remotePath)
	for _, base := range allowedPaths {
		if base == "/" || cleaned == base || strings.HasPrefix(cleaned, base+"/") {
			return cleaned, nil
		}
	}
	return "", fmt.Errorf("path %q is outside allowed_paths for host %q", cleaned, host)
}

func hasControlChars(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

// --- Built-in AST-based safety checks (applied across all modes) ---

func checkBuiltinSafety(cmd string, depth int) error {
	if depth > 4 {
		return errors.New("command blocked: nested shell evaluation depth exceeded")
	}

	parser := syntax.NewParser(syntax.Variant(syntax.LangBash))
	file, err := parser.Parse(strings.NewReader(cmd), "")
	if err != nil {
		// Unparseable snippet: fall back to regex checks on collapsed line continuations.
		collapsed := strings.ReplaceAll(cmd, "\\\n", " ")
		collapsed = strings.ReplaceAll(collapsed, "\\\r\n", " ")
		for _, rule := range fallbackDenyRules {
			if rule.re.MatchString(collapsed) {
				return fmt.Errorf("command blocked by built-in safety rule %q", rule.name)
			}
		}
		return nil
	}

	var blockErr error
	syntax.Walk(file, func(node syntax.Node) bool {
		if blockErr != nil || node == nil {
			return false
		}
		switch n := node.(type) {
		case *syntax.Redirect:
			if isWriteRedirect(n.Op) && n.Word != nil {
				target := extractBestEffortWord(n.Word)
				if blockDeviceRe.MatchString(target) {
					blockErr = errors.New(`command blocked by built-in safety rule "redirect-block-device"`)
					return false
				}
			}
		case *syntax.FuncDecl:
			if isForkBomb(n) {
				blockErr = errors.New(`command blocked by built-in safety rule "fork-bomb"`)
				return false
			}
		case *syntax.CallExpr:
			if len(n.Args) == 0 {
				return true
			}
			args := make([]string, len(n.Args))
			for i, w := range n.Args {
				args[i] = extractBestEffortWord(w)
			}
			if err := checkDangerousCall(args, depth); err != nil {
				blockErr = err
				return false
			}
		}
		return true
	})
	return blockErr
}

func isWriteRedirect(op syntax.RedirOperator) bool {
	switch op {
	case syntax.RdrOut, syntax.AppOut, syntax.RdrClob, syntax.RdrAll, syntax.AppAll, syntax.RdrInOut:
		return true
	default:
		return false
	}
}

func isForkBomb(fn *syntax.FuncDecl) bool {
	if fn.Name == nil || fn.Body == nil {
		return false
	}
	name := fn.Name.Value
	selfCalls := 0
	hasPipe := false
	hasBg := false
	syntax.Walk(fn.Body, func(node syntax.Node) bool {
		switch n := node.(type) {
		case *syntax.CallExpr:
			if len(n.Args) > 0 && extractBestEffortWord(n.Args[0]) == name {
				selfCalls++
			}
		case *syntax.BinaryCmd:
			if n.Op == syntax.Pipe || n.Op == syntax.PipeAll {
				hasPipe = true
			}
		case *syntax.Stmt:
			if n.Background {
				hasBg = true
			}
		}
		return true
	})
	return selfCalls >= 2 && (hasPipe || hasBg)
}

func checkDangerousCall(args []string, depth int) error {
	args = unwrapCommandWrappers(args)
	if len(args) == 0 {
		return nil
	}
	bin := strings.ToLower(path.Base(args[0]))
	rest := args[1:]

	// Recursively inspect subshell invocations like `sh -c '...'` or `bash -lc "..."`.
	switch bin {
	case "sh", "bash", "dash", "zsh", "ksh", "ash", "busybox":
		subArgs := rest
		if bin == "busybox" && len(subArgs) > 0 {
			return checkDangerousCall(subArgs, depth+1)
		}
		for i := range subArgs {
			tok := subArgs[i]
			if tok == "-c" || (strings.HasPrefix(tok, "-") && !strings.HasPrefix(tok, "--") && strings.ContainsRune(tok[1:], 'c')) {
				if i+1 < len(subArgs) {
					if err := checkBuiltinSafety(subArgs[i+1], depth+1); err != nil {
						return err
					}
				}
				break
			}
		}
	}

	switch {
	case bin == "rm":
		return checkDangerousRm(rest)
	case bin == "mkfs" || strings.HasPrefix(bin, "mkfs."):
		return errors.New(`command blocked by built-in safety rule "mkfs"`)
	case bin == "wipefs":
		return errors.New(`command blocked by built-in safety rule "wipefs"`)
	case bin == "dd":
		for _, a := range rest {
			if strings.HasPrefix(strings.ToLower(a), "of=") {
				target := a[3:]
				if strings.HasPrefix(target, "/dev/") && !isSafeDevTarget(target) {
					return errors.New(`command blocked by built-in safety rule "dd-block-device"`)
				}
			}
		}
	case bin == "tee":
		for _, a := range rest {
			if !strings.HasPrefix(a, "-") && blockDeviceRe.MatchString(a) {
				return errors.New(`command blocked by built-in safety rule "redirect-block-device"`)
			}
		}
	case bin == "shutdown" || bin == "reboot" || bin == "poweroff" || bin == "halt":
		return errors.New(`command blocked by built-in safety rule "power-control"`)
	case bin == "init" || bin == "telinit":
		for _, a := range rest {
			if a == "0" || a == "6" {
				return errors.New(`command blocked by built-in safety rule "init-runlevel"`)
			}
		}
	case bin == "systemctl":
		for _, a := range rest {
			switch strings.ToLower(a) {
			case "poweroff", "reboot", "halt", "kexec":
				return errors.New(`command blocked by built-in safety rule "systemctl-power"`)
			}
		}
	case bin == "chmod" || bin == "chown":
		return checkDangerousChmodChown(rest)
	}
	return nil
}

func unwrapCommandWrappers(args []string) []string {
	for len(args) > 0 {
		bin := strings.ToLower(path.Base(args[0]))
		switch bin {
		case "sudo", "doas":
			i := 1
			for i < len(args) && strings.HasPrefix(args[i], "-") {
				// Skip flags that take a separate argument (e.g. -u user, -g group).
				if args[i] == "-u" || args[i] == "-g" || args[i] == "-C" || args[i] == "-p" || args[i] == "-h" {
					i += 2
				} else {
					i++
				}
			}
			args = args[min(i, len(args)):]
		case "env":
			i := 1
			for i < len(args) {
				if strings.HasPrefix(args[i], "-") {
					if args[i] == "-u" || args[i] == "-C" {
						i += 2
					} else {
						i++
					}
					continue
				}
				if strings.Contains(args[i], "=") {
					i++
					continue
				}
				break
			}
			args = args[min(i, len(args)):]
		case "command", "builtin", "nohup", "exec", "time":
			i := 1
			for i < len(args) && strings.HasPrefix(args[i], "-") {
				i++
			}
			args = args[min(i, len(args)):]
		default:
			return args
		}
	}
	return args
}

func checkDangerousRm(args []string) error {
	recursive := false
	force := false
	noPreserveRoot := false
	endOfFlags := false
	var targets []string

	for _, a := range args {
		if !endOfFlags && a == "--" {
			endOfFlags = true
			continue
		}
		if !endOfFlags && strings.HasPrefix(a, "--") {
			switch a {
			case "--recursive":
				recursive = true
			case "--force":
				force = true
			case "--no-preserve-root":
				noPreserveRoot = true
			}
			continue
		}
		if !endOfFlags && strings.HasPrefix(a, "-") && len(a) > 1 {
			for _, ch := range a[1:] {
				switch ch {
				case 'r', 'R':
					recursive = true
				case 'f':
					force = true
				}
			}
			continue
		}
		targets = append(targets, a)
	}

	if noPreserveRoot {
		return errors.New(`command blocked by built-in safety rule "rm-root"`)
	}
	if recursive && force {
		if slices.ContainsFunc(targets, isRootTarget) {
			return errors.New(`command blocked by built-in safety rule "rm-root"`)
		}
	}
	return nil
}

func checkDangerousChmodChown(args []string) error {
	recursive := false
	endOfFlags := false
	var positional []string

	for _, a := range args {
		if !endOfFlags && a == "--" {
			endOfFlags = true
			continue
		}
		if !endOfFlags && strings.HasPrefix(a, "--") {
			if a == "--recursive" {
				recursive = true
			}
			continue
		}
		if !endOfFlags && strings.HasPrefix(a, "-") && len(a) > 1 {
			if strings.ContainsRune(a[1:], 'R') {
				recursive = true
			}
			continue
		}
		positional = append(positional, a)
	}
	if !recursive || len(positional) < 2 {
		return nil
	}
	if slices.ContainsFunc(positional[1:], isRootTarget) {
		return errors.New(`command blocked by built-in safety rule "chmod-chown-root"`)
	}
	return nil
}

func isRootTarget(t string) bool {
	if t == "" {
		return false
	}
	cleaned := path.Clean(t)
	return cleaned == "/" || cleaned == "/*"
}

func isSafeDevTarget(t string) bool {
	switch path.Clean(t) {
	case "/dev/null", "/dev/zero", "/dev/stdout", "/dev/stderr":
		return true
	default:
		return false
	}
}

// extractBestEffortWord unquotes literal/quoted shell word parts for safety inspection.
func extractBestEffortWord(w *syntax.Word) string {
	var b strings.Builder
	for _, part := range w.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			b.WriteString(unescapeLit(p.Value))
		case *syntax.SglQuoted:
			b.WriteString(p.Value)
		case *syntax.DblQuoted:
			for _, sub := range p.Parts {
				if lit, ok := sub.(*syntax.Lit); ok {
					b.WriteString(unescapeLit(lit.Value))
				}
			}
		}
	}
	return b.String()
}

func unescapeLit(s string) string {
	if !strings.ContainsRune(s, '\\') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// --- Strict AST-based readonly mode ---

// pureReadOnlyCommands have no file-write, state-mutation, or command-execution flags.
var pureReadOnlyCommands = map[string]struct{}{
	"ls": {}, "cat": {}, "head": {}, "tail": {},
	"wc": {}, "grep": {}, "egrep": {}, "fgrep": {},
	"cut": {}, "tr": {}, "diff": {},
	"stat": {}, "readlink": {}, "realpath": {},
	"pwd": {}, "id": {}, "whoami": {}, "who": {}, "w": {}, "last": {},
	"uptime": {}, "uname": {}, "cal": {},
	"df": {}, "du": {}, "free": {}, "vmstat": {}, "iostat": {}, "mpstat": {},
	"ps": {}, "pgrep": {}, "lscpu": {}, "lsblk": {}, "lsusb": {}, "lspci": {}, "lsmod": {},
	"lsof": {}, "netstat": {},
	"ping": {}, "dig": {}, "nslookup": {}, "host": {}, "getent": {},
	"which": {}, "type": {},
	"md5sum": {}, "sha1sum": {}, "sha256sum": {},
	"zcat": {}, "zgrep": {}, "lsattr": {},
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

var allowedSystemBinDirs = map[string]struct{}{
	"/bin": {}, "/usr/bin": {}, "/sbin": {}, "/usr/sbin": {},
}

func checkReadOnlyCommand(cmd string) error {
	if strings.ContainsAny(cmd, "\r\n") {
		return errors.New("multiline commands are not allowed in readonly mode")
	}

	parser := syntax.NewParser(syntax.Variant(syntax.LangBash), syntax.KeepComments(true))
	file, err := parser.Parse(strings.NewReader(cmd), "")
	if err != nil {
		return fmt.Errorf("invalid shell syntax: %w", err)
	}
	if len(file.Last) > 0 {
		return errors.New("comments are not allowed in readonly mode")
	}
	if len(file.Stmts) != 1 {
		return errors.New("only a single command or pipeline is allowed in readonly mode")
	}

	var calls []*syntax.CallExpr
	if err := collectReadOnlyPipeline(file.Stmts[0], &calls); err != nil {
		return err
	}
	if len(calls) == 0 {
		return errors.New("empty command")
	}

	for _, call := range calls {
		tokens, err := extractStrictLiteralArgs(call)
		if err != nil {
			return err
		}
		if err := validateReadOnlySegment(tokens); err != nil {
			return err
		}
	}
	return nil
}

func collectReadOnlyPipeline(stmt *syntax.Stmt, out *[]*syntax.CallExpr) error {
	if stmt == nil || stmt.Cmd == nil {
		return errors.New("empty command statement")
	}
	if len(stmt.Comments) > 0 {
		return errors.New("comments are not allowed in readonly mode")
	}
	if stmt.Negated || stmt.Background || stmt.Coprocess || stmt.Disown {
		return errors.New("shell control modifiers are not allowed in readonly mode")
	}
	if len(stmt.Redirs) > 0 {
		return errors.New("redirections are not allowed in readonly mode")
	}

	switch c := stmt.Cmd.(type) {
	case *syntax.CallExpr:
		*out = append(*out, c)
		return nil
	case *syntax.BinaryCmd:
		if c.Op != syntax.Pipe {
			return errors.New("only simple '|' pipelines are allowed in readonly mode")
		}
		if err := collectReadOnlyPipeline(c.X, out); err != nil {
			return err
		}
		return collectReadOnlyPipeline(c.Y, out)
	default:
		return errors.New("compound shell constructs are not allowed in readonly mode")
	}
}

// extractStrictLiteralArgs rejects assignments, parameter expansion, command/process
// substitution, ANSI-C quoting ($'...'), and unquoted brace/tilde expansions.
func extractStrictLiteralArgs(call *syntax.CallExpr) ([]string, error) {
	if len(call.Assigns) > 0 {
		return nil, errors.New("variable assignments are not allowed in readonly mode")
	}
	if len(call.Args) == 0 {
		return nil, errors.New("empty command segment")
	}

	tokens := make([]string, 0, len(call.Args))
	for _, w := range call.Args {
		tok, err := extractStrictWord(w)
		if err != nil {
			return nil, err
		}
		tokens = append(tokens, tok)
	}
	return tokens, nil
}

func extractStrictWord(w *syntax.Word) (string, error) {
	var b strings.Builder
	for _, part := range w.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			if strings.ContainsAny(p.Value, "${}`") {
				return "", errors.New("shell expansion characters are not allowed in readonly mode")
			}
			b.WriteString(unescapeLit(p.Value))
		case *syntax.SglQuoted:
			if p.Dollar {
				return "", errors.New("ANSI-C quoting ($'...') is not allowed in readonly mode")
			}
			b.WriteString(p.Value)
		case *syntax.DblQuoted:
			if p.Dollar {
				return "", errors.New("localized quoting ($\"...\") is not allowed in readonly mode")
			}
			for _, sub := range p.Parts {
				lit, ok := sub.(*syntax.Lit)
				if !ok {
					return "", errors.New("shell expansions inside double quotes are not allowed in readonly mode")
				}
				if strings.ContainsAny(lit.Value, "$`") {
					return "", errors.New("shell expansion characters are not allowed in readonly mode")
				}
				b.WriteString(unescapeLit(lit.Value))
			}
		default:
			return "", errors.New("shell expansions and substitutions are not allowed in readonly mode")
		}
	}
	return b.String(), nil
}

func resolveReadOnlyBinary(raw string) (string, error) {
	if raw == "" {
		return "", errors.New("empty binary name")
	}
	if !strings.ContainsRune(raw, '/') {
		return raw, nil
	}
	if !strings.HasPrefix(raw, "/") {
		return "", fmt.Errorf("relative binary path %q is not allowed in readonly mode", raw)
	}
	for seg := range strings.SplitSeq(raw, "/") {
		if seg == ".." {
			return "", fmt.Errorf("binary path %q must not contain '..'", raw)
		}
	}
	cleaned := path.Clean(raw)
	dir, base := path.Split(cleaned)
	dir = strings.TrimSuffix(dir, "/")
	if _, ok := allowedSystemBinDirs[dir]; !ok {
		return "", fmt.Errorf("binary path %q is outside standard system directories", raw)
	}
	return base, nil
}

func validateReadOnlySegment(tokens []string) error {
	bin, err := resolveReadOnlyBinary(tokens[0])
	if err != nil {
		return err
	}
	args := tokens[1:]

	if _, ok := pureReadOnlyCommands[bin]; ok {
		return nil
	}

	if allowedSubs, ok := readOnlySubcommands[bin]; ok {
		if len(args) == 0 || strings.HasPrefix(args[0], "-") {
			return fmt.Errorf("%s requires an allowed read-only subcommand as its first argument", bin)
		}
		sub := args[0]
		if _, allowed := allowedSubs[sub]; !allowed {
			return fmt.Errorf("%s subcommand %q is not permitted in readonly mode", bin, sub)
		}
		return validateSubcommandArgs(bin, args[1:])
	}

	switch bin {
	case "sort":
		return validateSortArgs(args)
	case "uniq":
		return validateUniqArgs(args)
	case "file":
		return validateFileArgs(args)
	case "ss":
		return validateSSArgs(args)
	case "dmesg":
		return validateDmesgArgs(args)
	case "journalctl":
		return validateJournalctlArgs(args)
	case "date":
		return validateDateArgs(args)
	case "hostname":
		return validateHostnameArgs(args)
	case "find":
		return validateFindArgs(args)
	case "ip":
		return validateIPArgs(args)
	case "sysctl":
		return validateSysctlArgs(args)
	case "nginx":
		return validateNginxArgs(args)
	}

	return fmt.Errorf("command %q is not in the readonly allowlist", bin)
}

func validateSubcommandArgs(bin string, args []string) error {
	switch bin {
	case "git":
		for _, tok := range args {
			if tok == "-c" || tok == "-p" || tok == "--paginate" ||
				tok == "--ext-diff" || tok == "--config-env" ||
				tok == "--exec-path" || tok == "--upload-pack" ||
				strings.HasPrefix(tok, "--output") ||
				strings.HasPrefix(tok, "--exec-path=") ||
				strings.HasPrefix(tok, "--config-env=") ||
				strings.HasPrefix(tok, "--upload-pack=") {
				return fmt.Errorf("git flag %q is not permitted in readonly mode", tok)
			}
		}
	case "kubectl":
		for _, tok := range args {
			if tok == "--kubeconfig" || strings.HasPrefix(tok, "--kubeconfig=") {
				return fmt.Errorf("kubectl flag %q is not permitted in readonly mode", tok)
			}
		}
	}
	return nil
}

func validateSortArgs(args []string) error {
	for _, tok := range args {
		if tok == "--" {
			break
		}
		if tok == "-o" || tok == "--output" || strings.HasPrefix(tok, "--output=") ||
			tok == "--compress-program" || strings.HasPrefix(tok, "--compress-program=") {
			return fmt.Errorf("sort flag %q is not permitted in readonly mode", tok)
		}
		if strings.HasPrefix(tok, "-") && !strings.HasPrefix(tok, "--") && strings.ContainsRune(tok[1:], 'o') {
			return fmt.Errorf("sort flag %q is not permitted in readonly mode", tok)
		}
	}
	return nil
}

func validateUniqArgs(args []string) error {
	positional := 0
	endOfFlags := false
	for i := 0; i < len(args); i++ {
		tok := args[i]
		if !endOfFlags && tok == "--" {
			endOfFlags = true
			continue
		}
		if !endOfFlags && strings.HasPrefix(tok, "-") && tok != "-" {
			if tok == "-f" || tok == "-s" || tok == "-w" {
				i++ // skip option value
			}
			continue
		}
		positional++
		if positional > 1 {
			return errors.New("uniq output file argument is not permitted in readonly mode")
		}
	}
	return nil
}

func validateFileArgs(args []string) error {
	for _, tok := range args {
		if tok == "--" {
			break
		}
		if tok == "--compile" || tok == "--magic-file" || strings.HasPrefix(tok, "--magic-file=") {
			return fmt.Errorf("file flag %q is not permitted in readonly mode", tok)
		}
		if strings.HasPrefix(tok, "-") && !strings.HasPrefix(tok, "--") && strings.ContainsAny(tok[1:], "Cm") {
			return fmt.Errorf("file flag %q is not permitted in readonly mode", tok)
		}
	}
	return nil
}

func validateSSArgs(args []string) error {
	for _, tok := range args {
		if tok == "--" {
			break
		}
		if tok == "--kill" || (strings.HasPrefix(tok, "-") && !strings.HasPrefix(tok, "--") && strings.ContainsRune(tok[1:], 'K')) {
			return fmt.Errorf("ss flag %q is not permitted in readonly mode", tok)
		}
	}
	return nil
}

func validateDmesgArgs(args []string) error {
	for _, tok := range args {
		if tok == "--" {
			break
		}
		switch tok {
		case "--clear", "--read-clear", "--console-off", "--console-on", "--console-level":
			return fmt.Errorf("dmesg flag %q is not permitted in readonly mode", tok)
		}
		if strings.HasPrefix(tok, "--console-level=") {
			return fmt.Errorf("dmesg flag %q is not permitted in readonly mode", tok)
		}
		if strings.HasPrefix(tok, "-") && !strings.HasPrefix(tok, "--") && strings.ContainsAny(tok[1:], "CcDEn") {
			return fmt.Errorf("dmesg flag %q is not permitted in readonly mode", tok)
		}
	}
	return nil
}

func validateJournalctlArgs(args []string) error {
	for _, tok := range args {
		if strings.HasPrefix(tok, "--vacuum-") ||
			tok == "--rotate" || tok == "--flush" ||
			tok == "--relinquish-var" || tok == "--sync" ||
			tok == "--update-catalog" || tok == "--setup-keys" {
			return fmt.Errorf("journalctl flag %q is not permitted in readonly mode", tok)
		}
	}
	return nil
}

func validateDateArgs(args []string) error {
	for _, tok := range args {
		if tok == "--" {
			break
		}
		if tok == "--set" || strings.HasPrefix(tok, "--set=") ||
			tok == "--file" || strings.HasPrefix(tok, "--file=") {
			return fmt.Errorf("date flag %q is not permitted in readonly mode", tok)
		}
		if strings.HasPrefix(tok, "-") && !strings.HasPrefix(tok, "--") && strings.ContainsAny(tok[1:], "sf") {
			return fmt.Errorf("date flag %q is not permitted in readonly mode", tok)
		}
	}
	return nil
}

func validateHostnameArgs(args []string) error {
	allowed := map[string]struct{}{
		"-s": {}, "--short": {},
		"-f": {}, "--fqdn": {}, "--long": {},
		"-i": {}, "--ip-address": {},
		"-I": {}, "--all-ip-addresses": {},
		"-d": {}, "--domain": {},
		"-a": {}, "--alias": {},
		"-A": {}, "--all-fqdns": {},
	}
	for _, tok := range args {
		if _, ok := allowed[tok]; !ok {
			return fmt.Errorf("hostname argument %q is not permitted in readonly mode", tok)
		}
	}
	return nil
}

func validateFindArgs(args []string) error {
	for _, tok := range args {
		switch tok {
		case "-exec", "-execdir", "-ok", "-okdir", "-delete", "-fprint", "-fprint0", "-fprintf", "-fls":
			return fmt.Errorf("find action %q is not permitted in readonly mode", tok)
		}
	}
	return nil
}

func validateIPArgs(args []string) error {
	allowedFlags := map[string]struct{}{
		"-4": {}, "-6": {}, "-br": {}, "-brief": {}, "--brief": {},
		"-c": {}, "-color": {}, "--color": {},
		"-d": {}, "-details": {}, "--details": {},
		"-h": {}, "-human": {}, "-human-readable": {},
		"-j": {}, "-json": {}, "--json": {},
		"-o": {}, "-oneline": {}, "--oneline": {},
		"-p": {}, "-pretty": {}, "--pretty": {},
		"-r": {}, "-resolve": {}, "--resolve": {},
		"-s": {}, "-stats": {}, "-statistics": {}, "--statistics": {},
	}
	allowedObjects := map[string]struct{}{
		"a": {}, "addr": {}, "address": {},
		"l": {}, "link": {},
		"r": {}, "route": {},
		"n": {}, "neigh": {}, "neighbour": {},
		"rule": {}, "maddr": {}, "mroute": {},
	}
	allowedVerbs := map[string]struct{}{
		"show": {}, "list": {}, "ls": {}, "get": {},
	}

	i := 0
	for i < len(args) && strings.HasPrefix(args[i], "-") {
		if _, ok := allowedFlags[args[i]]; !ok {
			return fmt.Errorf("ip flag %q is not permitted in readonly mode", args[i])
		}
		i++
	}
	if i >= len(args) {
		return errors.New("ip requires an allowed read-only object (e.g. addr, link, route)")
	}
	if _, ok := allowedObjects[args[i]]; !ok {
		return fmt.Errorf("ip object %q is not permitted in readonly mode", args[i])
	}
	i++
	if i < len(args) {
		if _, ok := allowedVerbs[args[i]]; !ok {
			return fmt.Errorf("ip action %q is not permitted in readonly mode", args[i])
		}
	}
	return nil
}

func validateSysctlArgs(args []string) error {
	if len(args) == 0 {
		return errors.New("sysctl requires at least one read-only flag or parameter name")
	}
	allowedFlags := map[string]struct{}{
		"-a": {}, "--all": {},
		"-n": {}, "--values": {},
		"-N": {}, "--names": {},
		"-e": {}, "--ignore": {},
		"-b": {}, "--binary": {},
		"-q": {}, "--quiet": {},
	}
	for _, tok := range args {
		if strings.HasPrefix(tok, "-") {
			if _, ok := allowedFlags[tok]; !ok {
				return fmt.Errorf("sysctl flag %q is not permitted in readonly mode", tok)
			}
			continue
		}
		if strings.ContainsAny(tok, "=/") {
			return fmt.Errorf("sysctl parameter %q is not permitted in readonly mode", tok)
		}
	}
	return nil
}

func validateNginxArgs(args []string) error {
	if len(args) == 0 {
		return errors.New("nginx requires a read-only flag (-t, -T, -v, or -V)")
	}
	for _, tok := range args {
		if tok != "-t" && tok != "-T" && tok != "-v" && tok != "-V" {
			return fmt.Errorf("nginx argument %q is not permitted in readonly mode", tok)
		}
	}
	return nil
}
