package mcpserver

import (
	"crypto/subtle"
	"net/http"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// HTTPOptions configures the Streamable HTTP transport and middleware.
type HTTPOptions struct {
	AuthToken                  string
	Stateless                  bool
	DisableLocalhostProtection bool
}

// NewHTTPHandler mounts the MCP Streamable HTTP endpoint at /mcp (with optional
// Bearer token auth) and a lightweight liveness probe at /healthz.
func NewHTTPHandler(server *mcp.Server, opts HTTPOptions) http.Handler {
	mcpHandler := mcp.NewStreamableHTTPHandler(
		func(*http.Request) *mcp.Server { return server },
		&mcp.StreamableHTTPOptions{
			Stateless:                  opts.Stateless,
			DisableLocalhostProtection: opts.DisableLocalhostProtection,
		},
	)

	mux := http.NewServeMux()
	mux.Handle("/mcp", BearerAuthMiddleware(opts.AuthToken, mcpHandler))
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	return mux
}

// BearerAuthMiddleware enforces an Authorization: Bearer <token> header when token is non-empty.
func BearerAuthMiddleware(token string, next http.Handler) http.Handler {
	if token == "" {
		return next
	}
	expected := []byte(token)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authHeader := r.Header.Get("Authorization")
		const prefix = "Bearer "
		if !strings.HasPrefix(authHeader, prefix) {
			writeUnauthorized(w)
			return
		}
		provided := []byte(strings.TrimPrefix(authHeader, prefix))
		if subtle.ConstantTimeCompare(provided, expected) != 1 {
			writeUnauthorized(w)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func writeUnauthorized(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Bearer realm="ssh-mcp"`)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnauthorized)
	_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
}
