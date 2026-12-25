package mcpserver

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/krau/ssh-mcp/internal/audit"
	"github.com/krau/ssh-mcp/internal/config"
	"github.com/krau/ssh-mcp/internal/policy"
	"github.com/krau/ssh-mcp/internal/sshpool"
)

// ServerName and DefaultVersion identify this MCP server to clients.
const (
	ServerName     = "ssh-mcp"
	DefaultVersion = "0.1.0"
)

// Dependencies groups components wired into the MCP server.
type Dependencies struct {
	Config  *config.Config
	Policy  *policy.Engine
	State   *RuntimeState
	Runner  sshpool.Runner
	Audit   *audit.Logger
	Version string
}

type listHostsInput struct{}

// ListHostsOutput is the response schema for list_hosts.
type ListHostsOutput struct {
	Hosts []config.PublicHostInfo `json:"hosts"`
}

// ExecCommandInput is the request schema for exec_command.
type ExecCommandInput struct {
	Host           string `json:"host" jsonschema:"Configured host alias from list_hosts"`
	Command        string `json:"command" jsonschema:"Non-interactive shell command to execute on the host"`
	TimeoutSeconds int    `json:"timeout_seconds,omitempty" jsonschema:"Execution timeout in seconds (defaults to server config, clamped to max_exec_timeout)"`
	MaxOutputBytes int    `json:"max_output_bytes,omitempty" jsonschema:"Maximum bytes captured per stdout/stderr stream (clamped to server limit)"`
}

// HostStatusInput is the request schema for host_status.
type HostStatusInput struct {
	Host           string `json:"host" jsonschema:"Configured host alias from list_hosts"`
	TimeoutSeconds int    `json:"timeout_seconds,omitempty" jsonschema:"Probe timeout in seconds (defaults to server config, clamped to max_exec_timeout)"`
}

// ReadFileInput is the request schema for read_file.
type ReadFileInput struct {
	Host     string `json:"host" jsonschema:"Configured host alias from list_hosts"`
	Path     string `json:"path" jsonschema:"Absolute path of the remote file within host allowed_paths"`
	MaxBytes int    `json:"max_bytes,omitempty" jsonschema:"Maximum bytes to read (clamped to server max_file_bytes)"`
}

// WriteFileInput is the request schema for write_file.
type WriteFileInput struct {
	Host    string `json:"host" jsonschema:"Configured host alias from list_hosts"`
	Path    string `json:"path" jsonschema:"Absolute path of the remote file within host allowed_paths"`
	Content string `json:"content" jsonschema:"UTF-8 text content to write to the remote file"`
	Mode    string `json:"mode,omitempty" jsonschema:"Optional octal file permissions such as 0644"`
}

// New creates an MCP Server with all SSH tools registered.
func New(deps Dependencies) *mcp.Server {
	version := deps.Version
	if version == "" {
		version = DefaultVersion
	}

	s := mcp.NewServer(&mcp.Implementation{
		Name:    ServerName,
		Version: version,
	}, nil)

	registerTools(s, deps)
	return s
}

func registerTools(s *mcp.Server, deps Dependencies) {
	state := deps.State
	if state == nil {
		state = NewRuntimeState(deps.Config, deps.Policy)
	}

	mcp.AddTool(s, &mcp.Tool{
		Name:        "list_hosts",
		Description: "List configured SSH hosts and their non-sensitive metadata (alias, address, port, user, tags, mode, allowed_paths).",
		Annotations: &mcp.ToolAnnotations{
			Title:        "List SSH Hosts",
			ReadOnlyHint: true,
		},
	}, func(ctx context.Context, _ *mcp.CallToolRequest, _ listHostsInput) (*mcp.CallToolResult, ListHostsOutput, error) {
		start := time.Now()
		cfg, _ := state.Current()
		hosts := cfg.PublicHosts()
		deps.Audit.Log(ctx, audit.Event{
			Tool:       "list_hosts",
			DurationMS: time.Since(start).Milliseconds(),
			Allowed:    true,
		})
		return nil, ListHostsOutput{Hosts: hosts}, nil
	})

	mcp.AddTool(s, &mcp.Tool{
		Name:        "exec_command",
		Description: "Execute a non-interactive command on a configured SSH host subject to host mode and safety rules, returning exit code, duration, and bounded stdout/stderr.",
		Annotations: &mcp.ToolAnnotations{
			Title:           "Execute SSH Command",
			DestructiveHint: new(true),
		},
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in ExecCommandInput) (*mcp.CallToolResult, *sshpool.ExecResult, error) {
		start := time.Now()
		cfg, pol := state.Current()

		normalizedCmd, err := pol.CheckCommand(in.Host, in.Command)
		if err != nil {
			deps.Audit.Log(ctx, audit.Event{
				Tool:       "exec_command",
				Host:       in.Host,
				Command:    in.Command,
				DurationMS: time.Since(start).Milliseconds(),
				Allowed:    false,
				Error:      err.Error(),
			})
			return nil, nil, err
		}

		timeout, err := resolveTimeout(in.TimeoutSeconds, cfg.Defaults.ExecTimeout.Std(), cfg.Defaults.MaxExecTimeout.Std())
		if err != nil {
			deps.Audit.Log(ctx, audit.Event{
				Tool:       "exec_command",
				Host:       in.Host,
				Command:    normalizedCmd,
				DurationMS: time.Since(start).Milliseconds(),
				Allowed:    false,
				Error:      err.Error(),
			})
			return nil, nil, err
		}

		maxOut, err := resolveLimit(in.MaxOutputBytes, cfg.Defaults.MaxOutputBytes, "max_output_bytes")
		if err != nil {
			deps.Audit.Log(ctx, audit.Event{
				Tool:       "exec_command",
				Host:       in.Host,
				Command:    normalizedCmd,
				DurationMS: time.Since(start).Milliseconds(),
				Allowed:    false,
				Error:      err.Error(),
			})
			return nil, nil, err
		}

		res, execErr := deps.Runner.Exec(ctx, in.Host, normalizedCmd, timeout, maxOut)
		ev := audit.Event{
			Tool:       "exec_command",
			Host:       in.Host,
			Command:    normalizedCmd,
			DurationMS: time.Since(start).Milliseconds(),
			Allowed:    true,
		}
		if res != nil {
			exitCode := res.ExitCode
			ev.ExitCode = &exitCode
			ev.DurationMS = res.DurationMS
			ev.Truncated = res.StdoutTruncated || res.StderrTruncated
		}
		if execErr != nil {
			ev.Error = execErr.Error()
		}
		deps.Audit.Log(ctx, ev)
		if execErr != nil {
			return nil, nil, execErr
		}
		return nil, res, nil
	})

	mcp.AddTool(s, &mcp.Tool{
		Name:        "host_status",
		Description: "Collect a read-only snapshot of uptime, load averages, memory usage, and disk usage for a configured SSH host.",
		Annotations: &mcp.ToolAnnotations{
			Title:        "Host Status Snapshot",
			ReadOnlyHint: true,
		},
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in HostStatusInput) (*mcp.CallToolResult, *sshpool.HostStatus, error) {
		start := time.Now()
		cfg, _ := state.Current()
		if _, ok := cfg.Host(in.Host); !ok {
			err := fmt.Errorf("unknown host %q", in.Host)
			deps.Audit.Log(ctx, audit.Event{
				Tool:       "host_status",
				Host:       in.Host,
				DurationMS: time.Since(start).Milliseconds(),
				Allowed:    false,
				Error:      err.Error(),
			})
			return nil, nil, err
		}

		timeout, err := resolveTimeout(in.TimeoutSeconds, cfg.Defaults.ExecTimeout.Std(), cfg.Defaults.MaxExecTimeout.Std())
		if err != nil {
			deps.Audit.Log(ctx, audit.Event{
				Tool:       "host_status",
				Host:       in.Host,
				DurationMS: time.Since(start).Milliseconds(),
				Allowed:    false,
				Error:      err.Error(),
			})
			return nil, nil, err
		}

		st, err := deps.Runner.HostStatus(ctx, in.Host, timeout)
		ev := audit.Event{
			Tool:       "host_status",
			Host:       in.Host,
			DurationMS: time.Since(start).Milliseconds(),
			Allowed:    true,
		}
		if st != nil {
			exitCode := st.ExitCode
			ev.ExitCode = &exitCode
			ev.Truncated = st.Truncated
			ev.DurationMS = st.DurationMS
		}
		if err != nil {
			ev.Error = err.Error()
		}
		deps.Audit.Log(ctx, ev)
		if err != nil {
			return nil, nil, err
		}
		return nil, st, nil
	})

	mcp.AddTool(s, &mcp.Tool{
		Name:        "read_file",
		Description: "Read a remote regular file via SFTP, restricted to the host's allowed_paths (with canonical symlink verification) and server max_file_bytes limit.",
		Annotations: &mcp.ToolAnnotations{
			Title:        "Read Remote File",
			ReadOnlyHint: true,
		},
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in ReadFileInput) (*mcp.CallToolResult, *sshpool.ReadFileResult, error) {
		start := time.Now()
		cfg, pol := state.Current()

		cleanedPath, err := pol.CheckReadFile(in.Host, in.Path)
		if err != nil {
			deps.Audit.Log(ctx, audit.Event{
				Tool:       "read_file",
				Host:       in.Host,
				Path:       in.Path,
				DurationMS: time.Since(start).Milliseconds(),
				Allowed:    false,
				Error:      err.Error(),
			})
			return nil, nil, err
		}

		maxBytes, err := resolveLimit(in.MaxBytes, cfg.Defaults.MaxFileBytes, "max_bytes")
		if err != nil {
			deps.Audit.Log(ctx, audit.Event{
				Tool:       "read_file",
				Host:       in.Host,
				Path:       cleanedPath,
				DurationMS: time.Since(start).Milliseconds(),
				Allowed:    false,
				Error:      err.Error(),
			})
			return nil, nil, err
		}

		res, err := deps.Runner.ReadFile(ctx, in.Host, cleanedPath, maxBytes)
		ev := audit.Event{
			Tool:       "read_file",
			Host:       in.Host,
			Path:       cleanedPath,
			DurationMS: time.Since(start).Milliseconds(),
			Allowed:    true,
		}
		if res != nil {
			ev.Truncated = res.Truncated
		}
		if err != nil {
			ev.Error = err.Error()
		}
		deps.Audit.Log(ctx, ev)
		if err != nil {
			return nil, nil, err
		}
		return nil, res, nil
	})

	mcp.AddTool(s, &mcp.Tool{
		Name:        "write_file",
		Description: "Atomically write a remote file via SFTP, restricted by host mode (disallowed on readonly hosts), allowed_paths (refusing symlinks), and server max_file_bytes limit.",
		Annotations: &mcp.ToolAnnotations{
			Title:           "Write Remote File",
			DestructiveHint: new(true),
		},
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in WriteFileInput) (*mcp.CallToolResult, *sshpool.WriteFileResult, error) {
		start := time.Now()
		_, pol := state.Current()
		contentBytes := []byte(in.Content)

		cleanedPath, err := pol.CheckWriteFile(in.Host, in.Path, len(contentBytes))
		if err != nil {
			deps.Audit.Log(ctx, audit.Event{
				Tool:       "write_file",
				Host:       in.Host,
				Path:       in.Path,
				DurationMS: time.Since(start).Milliseconds(),
				Allowed:    false,
				Error:      err.Error(),
			})
			return nil, nil, err
		}

		perm, err := parseFileMode(in.Mode)
		if err != nil {
			deps.Audit.Log(ctx, audit.Event{
				Tool:       "write_file",
				Host:       in.Host,
				Path:       cleanedPath,
				DurationMS: time.Since(start).Milliseconds(),
				Allowed:    false,
				Error:      err.Error(),
			})
			return nil, nil, err
		}

		res, err := deps.Runner.WriteFile(ctx, in.Host, cleanedPath, contentBytes, perm)
		ev := audit.Event{
			Tool:       "write_file",
			Host:       in.Host,
			Path:       cleanedPath,
			DurationMS: time.Since(start).Milliseconds(),
			Allowed:    true,
		}
		if err != nil {
			ev.Error = err.Error()
		}
		deps.Audit.Log(ctx, ev)
		if err != nil {
			return nil, nil, err
		}
		return nil, res, nil
	})
}

func resolveTimeout(seconds int, fallback, maxCap time.Duration) (time.Duration, error) {
	if seconds < 0 {
		return 0, fmt.Errorf("timeout_seconds must be >= 0, got %d", seconds)
	}
	if maxCap <= 0 {
		maxCap = config.DefaultMaxExecTimeout
	}
	if seconds == 0 {
		if fallback > maxCap {
			return maxCap, nil
		}
		return fallback, nil
	}
	if int64(seconds) > int64(maxCap/time.Second) {
		return maxCap, nil
	}
	req := time.Duration(seconds) * time.Second
	if req > maxCap {
		return maxCap, nil
	}
	return req, nil
}

func resolveLimit(requested, capLimit int, field string) (int, error) {
	if requested < 0 {
		return 0, fmt.Errorf("%s must be >= 0, got %d", field, requested)
	}
	if requested == 0 || requested > capLimit {
		return capLimit, nil
	}
	return requested, nil
}

func parseFileMode(modeStr string) (*os.FileMode, error) {
	s := strings.TrimSpace(modeStr)
	if s == "" {
		return nil, nil
	}
	v, err := strconv.ParseUint(s, 8, 32)
	if err != nil || v > 0o777 {
		return nil, fmt.Errorf("invalid octal file mode %q (expected 0000-0777)", modeStr)
	}
	mode := os.FileMode(v)
	return &mode, nil
}
