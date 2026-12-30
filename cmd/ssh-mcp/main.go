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
	"github.com/krau/ssh-mcp/internal/webui"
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
	allowUnauthDefault, err := parseEnvBool("SSH_MCP_ALLOW_UNAUTHENTICATED")
	if err != nil {
		return err
	}
	enableOAuthDefault, err := parseEnvBool("SSH_MCP_OAUTH")
	if err != nil {
		return err
	}
	trustProxyDefault, err := parseEnvBool("SSH_MCP_TRUST_PROXY_HEADERS")
	if err != nil {
		return err
	}
	disableDCRDefault, err := parseEnvBool("SSH_MCP_OAUTH_DISABLE_DCR")
	if err != nil {
		return err
	}
	statelessDefault, err := parseEnvBool("SSH_MCP_STATELESS")
	if err != nil {
		return err
	}
	disableLocalhostDefault, err := parseEnvBool("SSH_MCP_DISABLE_LOCALHOST_PROTECTION")
	if err != nil {
		return err
	}
	enableWebDefault, err := parseEnvBool("SSH_MCP_WEB")
	if err != nil {
		return err
	}
	oauthRefreshLeewayDefault, err := parseEnvDuration("SSH_MCP_OAUTH_REFRESH_LEEWAY", oauth.DefaultRefreshRotationLeeway)
	if err != nil {
		return err
	}

	var (
		configPath                 = flag.String("config", envOrDefault("SSH_MCP_CONFIG", "hosts.yaml"), "Path to hosts YAML config file")
		transport                  = flag.String("transport", envOrDefault("SSH_MCP_TRANSPORT", "stdio"), "Transport mode: stdio or http")
		listenAddr                 = flag.String("listen", envOrDefault("SSH_MCP_LISTEN", "127.0.0.1:8080"), "Listen address for http transport")
		authToken                  = flag.String("auth-token", os.Getenv("SSH_MCP_AUTH_TOKEN"), "Optional static Bearer token for http transport (prefer SSH_MCP_AUTH_TOKEN env var)")
		allowUnauthenticated       = flag.Bool("allow-unauthenticated", allowUnauthDefault, "Explicitly allow HTTP mode without auth on non-loopback or reverse-proxied listeners")
		enableOAuth                = flag.Bool("oauth", enableOAuthDefault, "Enable built-in MCP OAuth 2.1 server (RFC 9728/8414/7591 + PKCE) for Gemini/Claude/ChatGPT connectors")
		publicURL                  = flag.String("public-url", os.Getenv("SSH_MCP_PUBLIC_URL"), "External public base URL for OAuth metadata (strongly recommended behind reverse proxies)")
		trustProxyHeaders          = flag.Bool("trust-proxy-headers", trustProxyDefault, "Trust X-Forwarded-*/CF-* headers for OAuth issuer/IP derivation behind a trusted reverse proxy")
		oauthPassword              = flag.String("oauth-password", os.Getenv("SSH_MCP_OAUTH_PASSWORD"), "Admin password for OAuth consent page (defaults to auth-token when unset)")
		oauthSigningSecret         = flag.String("oauth-signing-secret", os.Getenv("SSH_MCP_OAUTH_SIGNING_SECRET"), "Optional independent secret for OAuth token signing (derived via scrypt from oauth-password when unset)")
		oauthStateFile             = flag.String("oauth-state-file", os.Getenv("SSH_MCP_OAUTH_STATE_FILE"), "Optional 0600 JSON file to persist OAuth clients and refresh token families across restarts")
		oauthRefreshLeeway         = flag.Duration("oauth-refresh-leeway", oauthRefreshLeewayDefault, "Grace window allowing idempotent replay of the immediately previous refresh token after rotation (0 disables)")
		oauthDisableDCR            = flag.Bool("oauth-disable-dcr", disableDCRDefault, "Disable public RFC 7591 Dynamic Client Registration (/oauth/register)")
		oauthClientID              = flag.String("oauth-client-id", os.Getenv("SSH_MCP_OAUTH_CLIENT_ID"), "Optional pre-registered OAuth client_id")
		oauthClientSecret          = flag.String("oauth-client-secret", os.Getenv("SSH_MCP_OAUTH_CLIENT_SECRET"), "Optional pre-registered OAuth client_secret")
		oauthRedirectURIs          = flag.String("oauth-redirect-uris", os.Getenv("SSH_MCP_OAUTH_REDIRECT_URIS"), "Comma-separated allowed redirect URIs for static OAuth client (required with --oauth-client-id)")
		auditLogPath               = flag.String("audit-log", os.Getenv("SSH_MCP_AUDIT_LOG"), "Path to JSON audit log file (defaults to stderr)")
		enableWeb                  = flag.Bool("web", enableWebDefault, "Enable embedded Web management console on / (API on /api/*)")
		webPassword                = flag.String("web-password", os.Getenv("SSH_MCP_WEB_PASSWORD"), "Admin password for Web console (defaults to oauth-password or auth-token)")
		stateless                  = flag.Bool("stateless", statelessDefault, "Run Streamable HTTP in stateless mode")
		disableLocalhostProtection = flag.Bool("disable-localhost-protection", disableLocalhostDefault, "Allow non-localhost Host headers on loopback (needed behind reverse proxies like cloudflared)")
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

	state := mcpserver.NewRuntimeState(cfg, engine)
	server := mcpserver.New(mcpserver.Dependencies{
		State:   state,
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
				PublicURL:             *publicURL,
				TrustProxyHeaders:     *trustProxyHeaders,
				AdminPassword:         adminPass,
				SigningSecret:         *oauthSigningSecret,
				StateFile:             *oauthStateFile,
				DisableDCR:            *oauthDisableDCR,
				RefreshRotationLeeway: *oauthRefreshLeeway,
				StaticClientID:        *oauthClientID,
				StaticClientSecret:    *oauthClientSecret,
				StaticRedirectURIs:    redirects,
				Audit:                 auditLogger,
			})
			if err != nil {
				return err
			}
			if strings.TrimSpace(*publicURL) == "" {
				fmt.Fprintf(os.Stderr, "ssh-mcp warning: --oauth enabled without --public-url; set --public-url in production (or pass --trust-proxy-headers behind a trusted reverse proxy)\n")
			}
		}

		if token == "" && oauthSrv == nil && !*allowUnauthenticated {
			if *disableLocalhostProtection || !isLoopbackListenAddr(*listenAddr) {
				return errors.New("refusing to expose unauthenticated HTTP endpoint on non-loopback or proxied listener (set SSH_MCP_AUTH_TOKEN, enable --oauth, or pass --allow-unauthenticated)")
			}
		}

		var webHandler http.Handler
		if *enableWeb {
			adminPass := *webPassword
			if adminPass == "" {
				adminPass = *oauthPassword
			}
			if adminPass == "" {
				adminPass = token
			}
			webHandler, err = webui.New(webui.Config{
				ConfigPath:        *configPath,
				AuditLogPath:      *auditLogPath,
				AdminPassword:     adminPass,
				SigningSecret:     *oauthSigningSecret,
				TrustProxyHeaders: *trustProxyHeaders,
				Version:           version,
				StartedAt:         time.Now(),
				GetConfig:         state.Config,
				SaveAndReload: func(nextCfg *config.Config) error {
					_, validated, err := config.MarshalAndValidate(nextCfg)
					if err != nil {
						return err
					}
					nextEngine, err := policy.NewEngine(validated)
					if err != nil {
						return err
					}
					savedCfg, err := config.Save(*configPath, nextCfg)
					if err != nil {
						return err
					}
					pool.Reload(savedCfg)
					state.Swap(savedCfg, nextEngine)
					return nil
				},
				HostStatus:  pool.HostStatus,
				ScanHostKey: sshpool.ScanHostKey,
				OAuth:       oauthSrv,
				Audit:       auditLogger,
			})
			if err != nil {
				return err
			}
		}

		handler := mcpserver.NewHTTPHandler(server, mcpserver.HTTPOptions{
			AuthToken:                  token,
			OAuth:                      oauthSrv,
			WebUI:                      webHandler,
			TrustProxyHeaders:          *trustProxyHeaders,
			Stateless:                  *stateless,
			DisableLocalhostProtection: *disableLocalhostProtection,
			Audit:                      auditLogger,
		})

		// Keep request contexts alive during httpSrv.Shutdown so in-flight SSH commands can drain gracefully.
		baseCtx, cancelBase := context.WithCancel(context.Background())
		defer cancelBase()

		httpSrv := &http.Server{
			Addr:              *listenAddr,
			Handler:           handler,
			ReadHeaderTimeout: 15 * time.Second,
			ReadTimeout:       30 * time.Second,
			IdleTimeout:       60 * time.Second,
			BaseContext: func(net.Listener) context.Context {
				return baseCtx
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
			fmt.Fprintf(os.Stderr, "ssh-mcp %s listening on http://%s/mcp (auth=%s, web=%t, hosts=%d)\n", version, *listenAddr, authState, webHandler != nil, len(cfg.Hosts))
			if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- err
			}
			close(errCh)
		}()

		select {
		case <-ctx.Done():
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			shutdownErr := httpSrv.Shutdown(shutdownCtx)
			cancelBase()
			if shutdownErr != nil {
				return fmt.Errorf("http shutdown failed: %w", shutdownErr)
			}
			return nil
		case err := <-errCh:
			cancelBase()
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

func parseEnvBool(key string) (bool, error) {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return false, nil
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return false, fmt.Errorf("invalid boolean value %q for %s (expected true/false/1/0)", v, key)
	}
	return b, nil
}

func parseEnvDuration(key string, fallback time.Duration) (time.Duration, error) {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return 0, fmt.Errorf("invalid duration value %q for %s (expected Go duration like 3m or 0s)", v, key)
	}
	return d, nil
}
