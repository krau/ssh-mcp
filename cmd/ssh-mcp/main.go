package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/krau/ssh-mcp/internal/audit"
	"github.com/krau/ssh-mcp/internal/config"
	"github.com/krau/ssh-mcp/internal/mcpserver"
	"github.com/krau/ssh-mcp/internal/policy"
	"github.com/krau/ssh-mcp/internal/sshpool"
)

// version can be overridden at build time via -ldflags "-X main.version=v1.0.0".
var version = mcpserver.DefaultVersion

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "ssh-mcp error: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	var (
		configPath                 = flag.String("config", envOrDefault("SSH_MCP_CONFIG", "hosts.yaml"), "Path to hosts YAML config file")
		transport                  = flag.String("transport", envOrDefault("SSH_MCP_TRANSPORT", "stdio"), "Transport mode: stdio or http")
		listenAddr                 = flag.String("listen", envOrDefault("SSH_MCP_LISTEN", "127.0.0.1:8080"), "Listen address for http transport")
		authToken                  = flag.String("auth-token", os.Getenv("SSH_MCP_AUTH_TOKEN"), "Optional Bearer token for http transport")
		auditLogPath               = flag.String("audit-log", os.Getenv("SSH_MCP_AUDIT_LOG"), "Path to JSON audit log file (defaults to stderr)")
		stateless                  = flag.Bool("stateless", envBool("SSH_MCP_STATELESS"), "Run Streamable HTTP in stateless mode")
		disableLocalhostProtection = flag.Bool("disable-localhost-protection", envBool("SSH_MCP_DISABLE_LOCALHOST_PROTECTION"), "Allow non-localhost Host headers on loopback (needed behind reverse proxies like cloudflared)")
		showVersion                = flag.Bool("version", false, "Print version and exit")
	)
	flag.Parse()

	if *showVersion {
		fmt.Printf("ssh-mcp %s\n", version)
		return nil
	}

	cfg, err := config.Load(*configPath)
	if err != nil {
		return err
	}

	engine, err := policy.NewEngine(cfg)
	if err != nil {
		return err
	}

	auditLogger, closeAudit, err := audit.NewFromPath(*auditLogPath)
	if err != nil {
		return err
	}
	defer func() { _ = closeAudit() }()

	pool := sshpool.New(cfg)
	defer func() { _ = pool.Close() }()

	server := mcpserver.New(mcpserver.Dependencies{
		Config:  cfg,
		Policy:  engine,
		Runner:  pool,
		Audit:   auditLogger,
		Version: version,
	})

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	switch strings.ToLower(strings.TrimSpace(*transport)) {
	case "stdio":
		fmt.Fprintf(os.Stderr, "ssh-mcp %s listening on stdio (%d hosts loaded)\n", version, len(cfg.Hosts))
		if err := server.Run(ctx, &mcp.StdioTransport{}); err != nil && !errors.Is(err, context.Canceled) {
			return fmt.Errorf("stdio server failed: %w", err)
		}
		return nil

	case "http":
		handler := mcpserver.NewHTTPHandler(server, mcpserver.HTTPOptions{
			AuthToken:                  *authToken,
			Stateless:                  *stateless,
			DisableLocalhostProtection: *disableLocalhostProtection,
		})
		httpSrv := &http.Server{
			Addr:              *listenAddr,
			Handler:           handler,
			ReadHeaderTimeout: 15 * time.Second,
		}

		errCh := make(chan error, 1)
		go func() {
			authState := "disabled"
			if *authToken != "" {
				authState = "bearer-token"
			}
			fmt.Fprintf(os.Stderr, "ssh-mcp %s listening on http://%s/mcp (auth=%s, hosts=%d)\n", version, *listenAddr, authState, len(cfg.Hosts))
			if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- err
			}
			close(errCh)
		}()

		select {
		case <-ctx.Done():
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if err := httpSrv.Shutdown(shutdownCtx); err != nil {
				return fmt.Errorf("http shutdown failed: %w", err)
			}
			return nil
		case err := <-errCh:
			return fmt.Errorf("http server failed: %w", err)
		}

	default:
		return fmt.Errorf("unsupported transport %q (expected stdio or http)", *transport)
	}
}

func envOrDefault(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func envBool(key string) bool {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return false
	}
	b, err := strconv.ParseBool(v)
	return err == nil && b
}
