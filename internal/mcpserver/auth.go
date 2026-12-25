package mcpserver

import (
	"crypto/sha256"
	"crypto/subtle"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/krau/ssh-mcp/internal/audit"
	"github.com/krau/ssh-mcp/internal/oauth"
)

const DefaultSessionTimeout = 30 * time.Minute

// HTTPOptions configures the Streamable HTTP transport and middleware.
type HTTPOptions struct {
	AuthToken                  string
	OAuth                      *oauth.Server
	WebUI                      http.Handler
	TrustProxyHeaders          bool
	Stateless                  bool
	DisableLocalhostProtection bool
	SessionTimeout             time.Duration
	Audit                      *audit.Logger
}

// NewHTTPHandler mounts the MCP Streamable HTTP endpoint at /mcp (with Bearer/OAuth auth),
// optional OAuth 2.1 discovery & authorization routes, and a liveness probe at /healthz.
func NewHTTPHandler(server *mcp.Server, opts HTTPOptions) http.Handler {
	sessionTimeout := opts.SessionTimeout
	if !opts.Stateless && sessionTimeout == 0 {
		sessionTimeout = DefaultSessionTimeout
	}

	mcpHandler := mcp.NewStreamableHTTPHandler(
		func(*http.Request) *mcp.Server { return server },
		&mcp.StreamableHTTPOptions{
			Stateless:                  opts.Stateless,
			SessionTimeout:             sessionTimeout,
			DisableLocalhostProtection: opts.DisableLocalhostProtection,
		},
	)

	trustProxy := opts.TrustProxyHeaders || (opts.OAuth != nil && opts.OAuth.TrustProxyHeaders())

	var protected http.Handler
	if opts.AuthToken == "" && opts.OAuth == nil {
		// Unauthenticated mode: guard against cross-origin browser requests.
		cop := http.NewCrossOriginProtection()
		protected = cop.Handler(withRemoteAddrMeta(trustProxy, mcpHandler))
	} else {
		protected = authMiddlewareWithProxy(opts.AuthToken, opts.OAuth, trustProxy, opts.Audit, mcpHandler)
	}

	mux := http.NewServeMux()
	mux.Handle("/mcp", protected)
	if opts.OAuth != nil {
		opts.OAuth.RegisterRoutes(mux)
	}
	if opts.WebUI != nil {
		mux.Handle("/", opts.WebUI)
	}
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	mux.HandleFunc("HEAD /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	return mux
}

// BearerAuthMiddleware enforces a static Authorization: Bearer <token> header when token is non-empty.
func BearerAuthMiddleware(token string, auditLogger *audit.Logger, next http.Handler) http.Handler {
	return AuthMiddleware(token, nil, auditLogger, next)
}

// AuthMiddleware verifies either an OAuth access token (when oauthSrv != nil) or a static
// Bearer token (when staticToken != ""). On failure it returns 401 with an RFC 9728
// WWW-Authenticate challenge when OAuth is enabled, and rate-limits repeated auth failures.
func AuthMiddleware(staticToken string, oauthSrv *oauth.Server, auditLogger *audit.Logger, next http.Handler) http.Handler {
	trustProxy := oauthSrv != nil && oauthSrv.TrustProxyHeaders()
	return authMiddlewareWithProxy(staticToken, oauthSrv, trustProxy, auditLogger, next)
}

func authMiddlewareWithProxy(staticToken string, oauthSrv *oauth.Server, trustProxy bool, auditLogger *audit.Logger, next http.Handler) http.Handler {
	if staticToken == "" && oauthSrv == nil {
		return next
	}
	var expectedHash [32]byte
	hasStatic := staticToken != ""
	if hasStatic {
		expectedHash = sha256.Sum256([]byte(staticToken))
	}
	failLimiter := oauth.NewIPRateLimiter(20, 20.0/60.0)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if oauthSrv != nil {
			setMCPCORSHeaders(w)
			if r.Method == http.MethodOptions {
				w.WriteHeader(http.StatusNoContent)
				return
			}
		}

		clientIP := oauth.ClientIP(r, trustProxy)

		provided, ok := extractBearerToken(r.Header.Get("Authorization"))
		if !ok {
			if allowed, retryAfter := failLimiter.Allow(clientIP); !allowed {
				logAuthEvent(r, auditLogger, clientIP, "auth failure rate limit exceeded")
				writeTooManyRequests(w, retryAfter)
				return
			}
			logAuthEvent(r, auditLogger, clientIP, "unauthorized bearer token")
			writeUnauthorized(w, r, oauthSrv)
			return
		}

		var clientID string
		authorized := false
		if oauthSrv != nil {
			if cid, valid := oauthSrv.VerifyAccessTokenForRequest(r, provided); valid {
				authorized = true
				clientID = cid
			}
		}
		if !authorized && hasStatic {
			providedHash := sha256.Sum256([]byte(provided))
			if subtle.ConstantTimeCompare(providedHash[:], expectedHash[:]) == 1 {
				authorized = true
				clientID = "static-bearer"
			}
		}

		if !authorized {
			if allowed, retryAfter := failLimiter.Allow(clientIP); !allowed {
				logAuthEvent(r, auditLogger, clientIP, "auth failure rate limit exceeded")
				writeTooManyRequests(w, retryAfter)
				return
			}
			logAuthEvent(r, auditLogger, clientIP, "unauthorized bearer token")
			writeUnauthorized(w, r, oauthSrv)
			return
		}

		ctx := audit.WithRequestMeta(r.Context(), audit.RequestMeta{
			ClientID:   clientID,
			RemoteAddr: clientIP,
		})
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func withRemoteAddrMeta(trustProxy bool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := audit.WithRequestMeta(r.Context(), audit.RequestMeta{
			RemoteAddr: oauth.ClientIP(r, trustProxy),
		})
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func setMCPCORSHeaders(w http.ResponseWriter) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, Accept, Mcp-Session-Id, Mcp-Protocol-Version")
	w.Header().Set("Access-Control-Expose-Headers", "WWW-Authenticate, Mcp-Session-Id")
}

func extractBearerToken(header string) (string, bool) {
	trimmed := strings.TrimSpace(header)
	scheme, rest, found := strings.Cut(trimmed, " ")
	if !found || !strings.EqualFold(scheme, "Bearer") {
		return "", false
	}
	tok := strings.TrimSpace(rest)
	if tok == "" {
		return "", false
	}
	return tok, true
}

func logAuthEvent(r *http.Request, logger *audit.Logger, clientIP, errMsg string) {
	if logger == nil {
		return
	}
	logger.Log(r.Context(), audit.Event{
		Tool:       "http_auth",
		RemoteAddr: clientIP,
		Path:       r.URL.Path,
		Allowed:    false,
		Error:      errMsg,
	})
}

func writeUnauthorized(w http.ResponseWriter, r *http.Request, oauthSrv *oauth.Server) {
	if oauthSrv != nil {
		w.Header().Set("WWW-Authenticate", oauthSrv.WWWAuthenticateHeader(r))
	} else {
		w.Header().Set("WWW-Authenticate", `Bearer realm="ssh-mcp"`)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnauthorized)
	_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
}

func writeTooManyRequests(w http.ResponseWriter, retryAfter time.Duration) {
	w.Header().Set("Retry-After", strconv.Itoa(max(1, int(retryAfter.Seconds()))))
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusTooManyRequests)
	_, _ = w.Write([]byte(`{"error":"too_many_requests"}`))
}
