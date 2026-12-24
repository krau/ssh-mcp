package mcpserver

import (
	"crypto/sha256"
	"crypto/subtle"
	"net/http"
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

	var protected http.Handler
	if opts.AuthToken == "" && opts.OAuth == nil {
		// Unauthenticated mode: guard against cross-origin browser requests.
		cop := http.NewCrossOriginProtection()
		protected = cop.Handler(mcpHandler)
	} else {
		protected = AuthMiddleware(opts.AuthToken, opts.OAuth, opts.Audit, mcpHandler)
	}

	mux := http.NewServeMux()
	mux.Handle("/mcp", protected)
	if opts.OAuth != nil {
		opts.OAuth.RegisterRoutes(mux)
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
// WWW-Authenticate challenge when OAuth is enabled.
func AuthMiddleware(staticToken string, oauthSrv *oauth.Server, auditLogger *audit.Logger, next http.Handler) http.Handler {
	if staticToken == "" && oauthSrv == nil {
		return next
	}
	var expectedHash [32]byte
	hasStatic := staticToken != ""
	if hasStatic {
		expectedHash = sha256.Sum256([]byte(staticToken))
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodOptions && oauthSrv != nil {
			w.Header().Set("Access-Control-Allow-Origin", "*")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, Accept, Mcp-Session-Id, Mcp-Protocol-Version")
			w.WriteHeader(http.StatusNoContent)
			return
		}

		provided, ok := extractBearerToken(r.Header.Get("Authorization"))
		if !ok {
			logUnauthorized(r, auditLogger)
			writeUnauthorized(w, r, oauthSrv)
			return
		}

		authorized := false
		if oauthSrv != nil {
			if _, valid := oauthSrv.VerifyAccessToken(provided); valid {
				authorized = true
			}
		}
		if !authorized && hasStatic {
			providedHash := sha256.Sum256([]byte(provided))
			if subtle.ConstantTimeCompare(providedHash[:], expectedHash[:]) == 1 {
				authorized = true
			}
		}

		if !authorized {
			logUnauthorized(r, auditLogger)
			writeUnauthorized(w, r, oauthSrv)
			return
		}
		next.ServeHTTP(w, r)
	})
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

func logUnauthorized(r *http.Request, logger *audit.Logger) {
	if logger == nil {
		return
	}
	logger.Log(r.Context(), audit.Event{
		Tool:    "http_auth",
		Path:    r.URL.Path,
		Allowed: false,
		Error:   "unauthorized bearer token",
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
