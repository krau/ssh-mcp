package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/netip"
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
	"github.com/krau/ssh-mcp/internal/oauth"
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
		authToken                  = flag.String("auth-token", os.Getenv("SSH_MCP_AUTH_TOKEN"), "Optional static Bearer token for http transport (prefer SSH_MCP_AUTH_TOKEN env var)")
		allowUnauthenticated       = flag.Bool("allow-unauthenticated", envBool("SSH_MCP_ALLOW_UNAUTHENTICATED"), "Explicitly allow HTTP mode without auth on non-loopback or reverse-proxied listeners")
		enableOAuth                = flag.Bool("oauth", envBool("SSH_MCP_OAUTH"), "Enable built-in MCP OAuth 2.1 server (RFC 9728/8414/7591 + PKCE) for Gemini/Claude/ChatGPT connectors")
		publicURL                  = flag.String("public-url", os.Getenv("SSH_MCP_PUBLIC_URL"), "External public base URL for OAuth metadata (defaults to request Host/X-Forwarded-Proto)")
		oauthPassword              = flag.String("oauth-password", os.Getenv("SSH_MCP_OAUTH_PASSWORD"), "Admin password for OAuth consent page (defaults to auth-token when unset)")
		oauthClientID              = flag.String("oauth-client-id", os.Getenv("SSH_MCP_OAUTH_CLIENT_ID"), "Optional pre-registered OAuth client_id")
		oauthClientSecret          = flag.String("oauth-client-secret", os.Getenv("SSH_MCP_OAUTH_CLIENT_SECRET"), "Optional pre-registered OAuth client_secret")
		oauthRedirectURIs          = flag.String("oauth-redirect-uris", os.Getenv("SSH_MCP_OAUTH_REDIRECT_URIS"), "Optional comma-separated allowed redirect URIs for static OAuth client")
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
		token := *authToken
		if token != "" && strings.TrimSpace(token) == "" {
			return errors.New("auth-token cannot be whitespace-only")
		}

		var oauthSrv *oauth.Server
		useOAuth := *enableOAuth || strings.TrimSpace(*oauthClientID) != "" || strings.TrimSpace(*oauthPassword) != ""
		if useOAuth {
			adminPass := *oauthPassword
			if adminPass == "" {
				adminPass = token
			}
			var redirects []string
			if strings.TrimSpace(*oauthRedirectURIs) != "" {
				redirects = strings.Split(*oauthRedirectURIs, ",")
			}
			oauthSrv, err = oauth.New(oauth.Config{
				PublicURL:          *publicURL,
				AdminPassword:      adminPass,
				StaticClientID:     *oauthClientID,
				StaticClientSecret: *oauthClientSecret,
				StaticRedirectURIs: redirects,
				Audit:              auditLogger,
			})
			if err != nil {
				return err
			}
		}

		if token == "" && oauthSrv == nil && !*allowUnauthenticated {
			if *disableLocalhostProtection || !isLoopbackListenAddr(*listenAddr) {
				return errors.New("refusing to expose unauthenticated HTTP endpoint on non-loopback or proxied listener (set SSH_MCP_AUTH_TOKEN, enable --oauth, or pass --allow-unauthenticated)")
			}
		}

		handler := mcpserver.NewHTTPHandler(server, mcpserver.HTTPOptions{
			AuthToken:                  token,
			OAuth:                      oauthSrv,
			Stateless:                  *stateless,
			DisableLocalhostProtection: *disableLocalhostProtection,
			Audit:                      auditLogger,
		})
		httpSrv := &http.Server{
			Addr:              *listenAddr,
			Handler:           handler,
			ReadHeaderTimeout: 15 * time.Second,
			ReadTimeout:       30 * time.Second,
			IdleTimeout:       60 * time.Second,
			BaseContext: func(net.Listener) context.Context {
				return ctx
			},
		}

		errCh := make(chan error, 1)
		go func() {
			authState := "disabled"
			switch {
			case oauthSrv != nil && token != "":
				authState = "oauth+bearer-token"
			case oauthSrv != nil:
				authState = "oauth"
			case token != "":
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
			if err != nil {
				return fmt.Errorf("http server failed: %w", err)
			}
			return nil
		}

	default:
		return fmt.Errorf("unsupported transport %q (expected stdio or http)", *transport)
	}
}

func isLoopbackListenAddr(listenAddr string) bool {
	host, _, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.IsLoopback()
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
