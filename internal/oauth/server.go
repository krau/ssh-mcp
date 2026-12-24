package oauth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/krau/ssh-mcp/internal/audit"
)

const (
	DefaultScope           = "mcp:tools"
	defaultAccessTokenTTL  = time.Hour
	defaultRefreshTokenTTL = 30 * 24 * time.Hour
	authCodeTTL            = 2 * time.Minute
	maxDynamicClients      = 512
	maxPendingCodes        = 1024
	csrfCookieName         = "ssh_mcp_oauth_csrf"
	accessTokenPrefix      = "sshmcp_at."
	refreshTokenPrefix     = "sshmcp_rt."
)

// Config configures the built-in MCP OAuth 2.1 authorization server.
type Config struct {
	// PublicURL is the external base URL (e.g. https://ssh-mcp.example.com).
	// When empty, it is derived from incoming request Host / X-Forwarded-Proto headers.
	PublicURL string

	// AdminPassword protects the browser consent page and derives HMAC token signing keys
	// when SigningSecret is empty. Required.
	AdminPassword string

	// SigningSecret is optional; when empty, a key is derived deterministically from AdminPassword
	// so issued tokens remain valid across server restarts.
	SigningSecret string

	// StaticClientID / StaticClientSecret optionally pre-register a client (e.g. for UIs
	// that accept a manually configured OAuth client_id and client_secret).
	StaticClientID     string
	StaticClientSecret string
	StaticRedirectURIs []string

	AccessTokenTTL  time.Duration
	RefreshTokenTTL time.Duration
	Audit           *audit.Logger
}

type registeredClient struct {
	ClientID                string
	ClientSecretHash        [32]byte
	HasSecret               bool
	ClientName              string
	RedirectURIs            []string
	TokenEndpointAuthMethod string
	Static                  bool
	CreatedAt               time.Time
}

type authCodeRecord struct {
	ClientID            string
	RedirectURI         string
	CodeChallenge       string
	CodeChallengeMethod string
	Scope               string
	Resource            string
	ExpiresAt           time.Time
}

type tokenPayload struct {
	Type     string `json:"typ"`
	Subject  string `json:"sub"`
	ClientID string `json:"cid"`
	Public   bool   `json:"pub,omitempty"`
	Scope    string `json:"scp,omitempty"`
	Resource string `json:"aud,omitempty"`
	IssuedAt int64  `json:"iat"`
	Expires  int64  `json:"exp"`
}

// Server implements OAuth 2.1 + PKCE + RFC 9728 + RFC 8414 + RFC 7591 for MCP servers.
type Server struct {
	publicURL       string
	passwordHash    [32]byte
	signingKey      [32]byte
	accessTokenTTL  time.Duration
	refreshTokenTTL time.Duration
	audit           *audit.Logger

	mu             sync.Mutex
	clients        map[string]*registeredClient
	dynamicOrder   []string
	codes          map[string]*authCodeRecord
	staticClientID string
}

// New creates an OAuth Server after validating Config.
func New(cfg Config) (*Server, error) {
	if strings.TrimSpace(cfg.AdminPassword) == "" {
		return nil, errors.New("oauth requires a non-empty admin password (set SSH_MCP_OAUTH_PASSWORD or SSH_MCP_AUTH_TOKEN)")
	}
	pubURL := strings.TrimRight(strings.TrimSpace(cfg.PublicURL), "/")
	if pubURL != "" {
		u, err := url.Parse(pubURL)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return nil, fmt.Errorf("invalid oauth public_url %q", cfg.PublicURL)
		}
	}

	accessTTL := cfg.AccessTokenTTL
	if accessTTL <= 0 {
		accessTTL = defaultAccessTokenTTL
	}
	refreshTTL := cfg.RefreshTokenTTL
	if refreshTTL <= 0 {
		refreshTTL = defaultRefreshTokenTTL
	}

	signingSeed := cfg.SigningSecret
	if signingSeed == "" {
		signingSeed = "ssh-mcp-oauth-signing-v1:" + cfg.AdminPassword
	}

	s := &Server{
		publicURL:       pubURL,
		passwordHash:    sha256.Sum256([]byte(cfg.AdminPassword)),
		signingKey:      sha256.Sum256([]byte(signingSeed)),
		accessTokenTTL:  accessTTL,
		refreshTokenTTL: refreshTTL,
		audit:           cfg.Audit,
		clients:         make(map[string]*registeredClient),
		codes:           make(map[string]*authCodeRecord),
	}

	if cid := strings.TrimSpace(cfg.StaticClientID); cid != "" {
		rc := &registeredClient{
			ClientID:     cid,
			ClientName:   cid,
			RedirectURIs: cleanNonEmpty(cfg.StaticRedirectURIs),
			Static:       true,
			CreatedAt:    time.Now(),
		}
		if secret := strings.TrimSpace(cfg.StaticClientSecret); secret != "" {
			rc.ClientSecretHash = sha256.Sum256([]byte(secret))
			rc.HasSecret = true
			rc.TokenEndpointAuthMethod = "client_secret_post"
		} else {
			rc.TokenEndpointAuthMethod = "none"
		}
		for _, ru := range rc.RedirectURIs {
			if err := validateRedirectURI(ru); err != nil {
				return nil, fmt.Errorf("invalid static redirect URI %q: %w", ru, err)
			}
		}
		s.clients[cid] = rc
		s.staticClientID = cid
	}

	return s, nil
}

// RegisterRoutes mounts all OAuth discovery and protocol endpoints onto mux.
func (s *Server) RegisterRoutes(mux *http.ServeMux) {
	// RFC 9728 Protected Resource Metadata (both root and resource-path forms).
	mux.HandleFunc("/.well-known/oauth-protected-resource", s.handleProtectedResourceMetadata)
	mux.HandleFunc("/.well-known/oauth-protected-resource/mcp", s.handleProtectedResourceMetadata)

	// RFC 8414 Authorization Server Metadata (+ OIDC discovery fallback).
	mux.HandleFunc("/.well-known/oauth-authorization-server", s.handleAuthServerMetadata)
	mux.HandleFunc("/.well-known/openid-configuration", s.handleAuthServerMetadata)

	// OAuth 2.1 + RFC 7591 Dynamic Client Registration endpoints.
	mux.HandleFunc("/oauth/register", s.handleRegister)
	mux.HandleFunc("/oauth/authorize", s.handleAuthorize)
	mux.HandleFunc("/oauth/token", s.handleToken)
}

// ResourceMetadataURL returns the RFC 9728 metadata URL for r.
func (s *Server) ResourceMetadataURL(r *http.Request) string {
	return s.issuerForRequest(r) + "/.well-known/oauth-protected-resource/mcp"
}

// WWWAuthenticateHeader returns an RFC 9728 Bearer challenge header for /mcp.
func (s *Server) WWWAuthenticateHeader(r *http.Request) string {
	return fmt.Sprintf(`Bearer realm="ssh-mcp", resource_metadata=%q`, s.ResourceMetadataURL(r))
}

// VerifyAccessToken validates a signed OAuth access token and returns its client ID.
func (s *Server) VerifyAccessToken(token string) (string, bool) {
	if !strings.HasPrefix(token, accessTokenPrefix) {
		return "", false
	}
	payload, err := s.parseSignedToken(strings.TrimPrefix(token, accessTokenPrefix), "at")
	if err != nil {
		return "", false
	}
	return payload.ClientID, true
}

func (s *Server) issuerForRequest(r *http.Request) string {
	if s.publicURL != "" {
		return s.publicURL
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	if proto := strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")); proto != "" {
		first, _, _ := strings.Cut(proto, ",")
		first = strings.ToLower(strings.TrimSpace(first))
		if first == "https" || first == "http" {
			scheme = first
		}
	} else if strings.Contains(r.Header.Get("CF-Visitor"), `"https"`) {
		scheme = "https"
	}

	host := strings.TrimSpace(r.Header.Get("X-Forwarded-Host"))
	if host != "" {
		host, _, _ = strings.Cut(host, ",")
		host = strings.TrimSpace(host)
	} else {
		host = r.Host
	}
	return scheme + "://" + host
}

type protectedResourceMetadata struct {
	Resource               string   `json:"resource"`
	AuthorizationServers   []string `json:"authorization_servers"`
	ScopesSupported        []string `json:"scopes_supported,omitempty"`
	BearerMethodsSupported []string `json:"bearer_methods_supported,omitempty"`
}

type authServerMetadata struct {
	Issuer                                     string   `json:"issuer"`
	AuthorizationEndpoint                      string   `json:"authorization_endpoint"`
	TokenEndpoint                              string   `json:"token_endpoint"`
	RegistrationEndpoint                       string   `json:"registration_endpoint,omitempty"`
	ScopesSupported                            []string `json:"scopes_supported,omitempty"`
	ResponseTypesSupported                     []string `json:"response_types_supported"`
	ResponseModesSupported                     []string `json:"response_modes_supported,omitempty"`
	GrantTypesSupported                        []string `json:"grant_types_supported,omitempty"`
	TokenEndpointAuthMethodsSupported          []string `json:"token_endpoint_auth_methods_supported,omitempty"`
	CodeChallengeMethodsSupported              []string `json:"code_challenge_methods_supported,omitempty"`
	AuthorizationResponseIssParameterSupported bool     `json:"authorization_response_iss_parameter_supported,omitempty"`
}

func (s *Server) handleProtectedResourceMetadata(w http.ResponseWriter, r *http.Request) {
	setCORSHeaders(w, "GET, OPTIONS")
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	issuer := s.issuerForRequest(r)
	meta := protectedResourceMetadata{
		Resource:               issuer + "/mcp",
		AuthorizationServers:   []string{issuer},
		BearerMethodsSupported: []string{"header"},
		ScopesSupported:        []string{DefaultScope},
	}
	writeJSON(w, http.StatusOK, meta)
}

func (s *Server) handleAuthServerMetadata(w http.ResponseWriter, r *http.Request) {
	setCORSHeaders(w, "GET, OPTIONS")
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	issuer := s.issuerForRequest(r)
	meta := authServerMetadata{
		Issuer:                                     issuer,
		AuthorizationEndpoint:                      issuer + "/oauth/authorize",
		TokenEndpoint:                              issuer + "/oauth/token",
		RegistrationEndpoint:                       issuer + "/oauth/register",
		ResponseTypesSupported:                     []string{"code"},
		ResponseModesSupported:                     []string{"query"},
		GrantTypesSupported:                        []string{"authorization_code", "refresh_token"},
		TokenEndpointAuthMethodsSupported:          []string{"none", "client_secret_post", "client_secret_basic"},
		CodeChallengeMethodsSupported:              []string{"S256"},
		ScopesSupported:                            []string{DefaultScope},
		AuthorizationResponseIssParameterSupported: true,
	}
	writeJSON(w, http.StatusOK, meta)
}

type registerRequest struct {
	ClientName              string   `json:"client_name"`
	RedirectURIs            []string `json:"redirect_uris"`
	GrantTypes              []string `json:"grant_types"`
	ResponseTypes           []string `json:"response_types"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
	Scope                   string   `json:"scope"`
}

type registerResponse struct {
	ClientID                string   `json:"client_id"`
	ClientSecret            string   `json:"client_secret,omitempty"`
	ClientIDIssuedAt        int64    `json:"client_id_issued_at"`
	ClientSecretExpiresAt   int64    `json:"client_secret_expires_at,omitempty"`
	ClientName              string   `json:"client_name,omitempty"`
	RedirectURIs            []string `json:"redirect_uris"`
	GrantTypes              []string `json:"grant_types"`
	ResponseTypes           []string `json:"response_types"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
}

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	setCORSHeaders(w, "POST, OPTIONS")
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Method != http.MethodPost {
		writeOAuthError(w, http.StatusMethodNotAllowed, "invalid_request", "POST required")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 32*1024)
	var req registerRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_client_metadata", "invalid JSON payload")
		return
	}
	if len(req.RedirectURIs) == 0 || len(req.RedirectURIs) > 10 {
		writeOAuthError(w, http.StatusBadRequest, "invalid_redirect_uri", "between 1 and 10 redirect_uris are required")
		return
	}
	for _, ru := range req.RedirectURIs {
		if err := validateRedirectURI(ru); err != nil {
			writeOAuthError(w, http.StatusBadRequest, "invalid_redirect_uri", err.Error())
			return
		}
	}

	authMethod := strings.TrimSpace(req.TokenEndpointAuthMethod)
	if authMethod == "" {
		authMethod = "none"
	}
	switch authMethod {
	case "none", "client_secret_post", "client_secret_basic":
	default:
		writeOAuthError(w, http.StatusBadRequest, "invalid_client_metadata", "unsupported token_endpoint_auth_method")
		return
	}

	clientID, err := randomHex(16)
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "failed to generate client_id")
		return
	}
	clientID = "sshmcp_c_" + clientID

	var clientSecret string
	rc := &registeredClient{
		ClientID:                clientID,
		ClientName:              clampString(strings.TrimSpace(req.ClientName), 128),
		RedirectURIs:            append([]string(nil), req.RedirectURIs...),
		TokenEndpointAuthMethod: authMethod,
		CreatedAt:               time.Now(),
	}
	if authMethod != "none" {
		clientSecret, err = randomHex(32)
		if err != nil {
			writeOAuthError(w, http.StatusInternalServerError, "server_error", "failed to generate client_secret")
			return
		}
		rc.ClientSecretHash = sha256.Sum256([]byte(clientSecret))
		rc.HasSecret = true
	}

	s.mu.Lock()
	if len(s.dynamicOrder) >= maxDynamicClients {
		oldest := s.dynamicOrder[0]
		s.dynamicOrder = s.dynamicOrder[1:]
		if c, ok := s.clients[oldest]; ok && !c.Static {
			delete(s.clients, oldest)
		}
	}
	s.clients[clientID] = rc
	s.dynamicOrder = append(s.dynamicOrder, clientID)
	s.mu.Unlock()

	s.logAudit(r, "oauth_register", true, "")

	now := time.Now().Unix()
	resp := registerResponse{
		ClientID:                clientID,
		ClientSecret:            clientSecret,
		ClientIDIssuedAt:        now,
		ClientName:              rc.ClientName,
		RedirectURIs:            rc.RedirectURIs,
		GrantTypes:              []string{"authorization_code", "refresh_token"},
		ResponseTypes:           []string{"code"},
		TokenEndpointAuthMethod: authMethod,
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	writeJSON(w, http.StatusCreated, resp)
}

func (s *Server) handleAuthorize(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("X-Frame-Options", "DENY")
	// Do not set form-action 'self': Chromium enforces form-action on 302 redirect targets
	// of form submissions, which blocks OAuth callbacks to external redirect_uri origins.
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'")

	switch r.Method {
	case http.MethodGet:
		s.handleAuthorizeGET(w, r)
	case http.MethodPost:
		s.handleAuthorizePOST(w, r)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

type authorizeParams struct {
	ClientID            string
	ClientName          string
	RedirectURI         string
	RedirectHost        string
	State               string
	Scope               string
	Resource            string
	CodeChallenge       string
	CodeChallengeMethod string
	CSRFToken           string
	ErrorMsg            string
}

func (s *Server) validateAuthorizeRequest(q url.Values) (*authorizeParams, *registeredClient, error) {
	responseType := strings.TrimSpace(q.Get("response_type"))
	if responseType != "code" {
		return nil, nil, errors.New("unsupported response_type (expected code)")
	}
	clientID := strings.TrimSpace(q.Get("client_id"))
	if clientID == "" {
		return nil, nil, errors.New("missing client_id")
	}
	redirectURI := strings.TrimSpace(q.Get("redirect_uri"))
	if err := validateRedirectURI(redirectURI); err != nil {
		return nil, nil, fmt.Errorf("invalid redirect_uri: %w", err)
	}

	s.mu.Lock()
	client, ok := s.clients[clientID]
	s.mu.Unlock()
	if !ok {
		return nil, nil, errors.New("unknown client_id")
	}

	if len(client.RedirectURIs) > 0 {
		matched := slices.Contains(client.RedirectURIs, redirectURI)
		if !matched {
			return nil, nil, errors.New("redirect_uri is not registered for this client")
		}
	}

	challenge := strings.TrimSpace(q.Get("code_challenge"))
	method := strings.TrimSpace(q.Get("code_challenge_method"))
	if !client.HasSecret && challenge == "" {
		return nil, nil, errors.New("PKCE code_challenge is required for public clients")
	}
	if challenge != "" {
		if method != "S256" {
			return nil, nil, errors.New("unsupported code_challenge_method (only S256 is supported)")
		}
	}

	scope := strings.TrimSpace(q.Get("scope"))
	if scope == "" {
		scope = DefaultScope
	}

	parsedRedirect, _ := url.Parse(redirectURI)
	clientName := client.ClientName
	if clientName == "" {
		clientName = client.ClientID
	}
	return &authorizeParams{
		ClientID:            clientID,
		ClientName:          clientName,
		RedirectURI:         redirectURI,
		RedirectHost:        parsedRedirect.Host,
		State:               q.Get("state"),
		Scope:               scope,
		Resource:            strings.TrimSpace(q.Get("resource")),
		CodeChallenge:       challenge,
		CodeChallengeMethod: method,
	}, client, nil
}

func (s *Server) handleAuthorizeGET(w http.ResponseWriter, r *http.Request) {
	params, _, err := s.validateAuthorizeRequest(r.URL.Query())
	if err != nil {
		http.Error(w, "OAuth authorization error: "+err.Error(), http.StatusBadRequest)
		return
	}

	csrfToken, err := randomHex(24)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	params.CSRFToken = csrfToken

	http.SetCookie(w, &http.Cookie{
		Name:     csrfCookieName,
		Value:    csrfToken,
		Path:     "/oauth/authorize",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   strings.HasPrefix(s.issuerForRequest(r), "https://"),
		MaxAge:   600,
	})

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_ = consentTmpl.Execute(w, params)
}

func (s *Server) handleAuthorizePOST(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form submission", http.StatusBadRequest)
		return
	}

	params, _, err := s.validateAuthorizeRequest(r.PostForm)
	if err != nil {
		http.Error(w, "OAuth authorization error: "+err.Error(), http.StatusBadRequest)
		return
	}

	csrfCookie, err := r.Cookie(csrfCookieName)
	formCSRF := r.PostForm.Get("csrf_token")
	if err != nil || formCSRF == "" || subtle.ConstantTimeCompare([]byte(csrfCookie.Value), []byte(formCSRF)) != 1 {
		http.Error(w, "invalid or expired CSRF token; please retry authorization", http.StatusForbidden)
		return
	}

	issuer := s.issuerForRequest(r)
	if r.PostForm.Get("decision") != "approve" {
		s.logAudit(r, "oauth_authorize", false, "user denied authorization")
		redirectWithQuery(w, r, params.RedirectURI, url.Values{
			"error":             {"access_denied"},
			"error_description": {"user denied authorization"},
			"state":             optionalSlice(params.State),
			"iss":               {issuer},
		})
		return
	}

	password := r.PostForm.Get("password")
	providedHash := sha256.Sum256([]byte(password))
	if subtle.ConstantTimeCompare(providedHash[:], s.passwordHash[:]) != 1 {
		s.logAudit(r, "oauth_authorize", false, "invalid admin password")
		params.CSRFToken = csrfCookie.Value
		params.ErrorMsg = "Invalid admin token / password."
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusUnauthorized)
		_ = consentTmpl.Execute(w, params)
		return
	}

	code, err := randomHex(32)
	if err != nil {
		http.Error(w, "failed to issue authorization code", http.StatusInternalServerError)
		return
	}

	now := time.Now()
	s.mu.Lock()
	s.pruneExpiredCodesLocked(now)
	if len(s.codes) >= maxPendingCodes {
		s.mu.Unlock()
		http.Error(w, "too many pending authorizations", http.StatusTooManyRequests)
		return
	}
	s.codes[code] = &authCodeRecord{
		ClientID:            params.ClientID,
		RedirectURI:         params.RedirectURI,
		CodeChallenge:       params.CodeChallenge,
		CodeChallengeMethod: params.CodeChallengeMethod,
		Scope:               params.Scope,
		Resource:            params.Resource,
		ExpiresAt:           now.Add(authCodeTTL),
	}
	s.mu.Unlock()

	// Clear CSRF cookie once consumed.
	http.SetCookie(w, &http.Cookie{
		Name:     csrfCookieName,
		Value:    "",
		Path:     "/oauth/authorize",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   strings.HasPrefix(issuer, "https://"),
		MaxAge:   -1,
	})

	s.logAudit(r, "oauth_authorize", true, "")
	redirectWithQuery(w, r, params.RedirectURI, url.Values{
		"code":  {code},
		"state": optionalSlice(params.State),
		"iss":   {issuer},
	})
}

type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	RefreshToken string `json:"refresh_token,omitempty"`
	Scope        string `json:"scope,omitempty"`
}

func (s *Server) handleToken(w http.ResponseWriter, r *http.Request) {
	setCORSHeaders(w, "POST, OPTIONS")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")

	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Method != http.MethodPost {
		writeOAuthError(w, http.StatusMethodNotAllowed, "invalid_request", "POST required")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 32*1024)
	if err := r.ParseForm(); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "invalid form body")
		return
	}

	clientID, clientSecret := extractClientCredentials(r)
	if clientID == "" {
		writeOAuthError(w, http.StatusUnauthorized, "invalid_client", "missing client_id")
		return
	}

	grantType := strings.TrimSpace(r.PostForm.Get("grant_type"))
	if grantType == "refresh_token" {
		s.handleRefreshTokenGrant(w, r, clientID, clientSecret)
		return
	}

	s.mu.Lock()
	client, ok := s.clients[clientID]
	s.mu.Unlock()
	if !ok {
		s.logAudit(r, "oauth_token", false, "unknown client_id")
		writeOAuthError(w, http.StatusUnauthorized, "invalid_client", "unknown client")
		return
	}
	if client.HasSecret {
		providedHash := sha256.Sum256([]byte(clientSecret))
		if clientSecret == "" || subtle.ConstantTimeCompare(providedHash[:], client.ClientSecretHash[:]) != 1 {
			s.logAudit(r, "oauth_token", false, "invalid client_secret")
			writeOAuthError(w, http.StatusUnauthorized, "invalid_client", "invalid client credentials")
			return
		}
	}

	switch grantType {
	case "authorization_code":
		s.handleAuthCodeGrant(w, r, client)
	default:
		writeOAuthError(w, http.StatusBadRequest, "unsupported_grant_type", "supported grant types: authorization_code, refresh_token")
	}
}

func (s *Server) handleAuthCodeGrant(w http.ResponseWriter, r *http.Request, client *registeredClient) {
	code := strings.TrimSpace(r.PostForm.Get("code"))
	redirectURI := strings.TrimSpace(r.PostForm.Get("redirect_uri"))
	verifier := strings.TrimSpace(r.PostForm.Get("code_verifier"))
	resource := strings.TrimSpace(r.PostForm.Get("resource"))

	if code == "" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "missing code")
		return
	}

	// Atomically consume the single-use code.
	s.mu.Lock()
	rec, exists := s.codes[code]
	delete(s.codes, code)
	s.mu.Unlock()

	if !exists || time.Now().After(rec.ExpiresAt) {
		s.logAudit(r, "oauth_token", false, "invalid or expired authorization code")
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "invalid or expired authorization code")
		return
	}
	if rec.ClientID != client.ClientID {
		s.logAudit(r, "oauth_token", false, "client_id mismatch")
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "authorization code was issued to another client")
		return
	}
	if rec.RedirectURI != redirectURI {
		s.logAudit(r, "oauth_token", false, "redirect_uri mismatch")
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "redirect_uri mismatch")
		return
	}
	if rec.CodeChallenge != "" {
		if !verifyPKCES256(verifier, rec.CodeChallenge) {
			s.logAudit(r, "oauth_token", false, "PKCE verification failed")
			writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "invalid code_verifier")
			return
		}
	}
	if rec.Resource != "" && resource != "" && rec.Resource != resource {
		writeOAuthError(w, http.StatusBadRequest, "invalid_target", "resource mismatch")
		return
	}
	if resource == "" {
		resource = rec.Resource
	}

	resp, err := s.issueTokenPair(client.ClientID, !client.HasSecret, rec.Scope, resource)
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "failed to issue tokens")
		return
	}
	s.logAudit(r, "oauth_token", true, "")
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleRefreshTokenGrant(w http.ResponseWriter, r *http.Request, clientID, clientSecret string) {
	rt := strings.TrimSpace(r.PostForm.Get("refresh_token"))
	if !strings.HasPrefix(rt, refreshTokenPrefix) {
		s.logAudit(r, "oauth_refresh", false, "invalid refresh_token")
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "invalid refresh_token")
		return
	}
	payload, err := s.parseSignedToken(strings.TrimPrefix(rt, refreshTokenPrefix), "rt")
	if err != nil {
		s.logAudit(r, "oauth_refresh", false, "expired or invalid refresh_token")
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "invalid or expired refresh_token")
		return
	}
	if payload.ClientID != clientID {
		s.logAudit(r, "oauth_refresh", false, "refresh_token client_id mismatch")
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "refresh_token was issued to another client")
		return
	}

	s.mu.Lock()
	client, ok := s.clients[clientID]
	s.mu.Unlock()
	if ok {
		if client.HasSecret {
			providedHash := sha256.Sum256([]byte(clientSecret))
			if clientSecret == "" || subtle.ConstantTimeCompare(providedHash[:], client.ClientSecretHash[:]) != 1 {
				s.logAudit(r, "oauth_refresh", false, "invalid client_secret")
				writeOAuthError(w, http.StatusUnauthorized, "invalid_client", "invalid client credentials")
				return
			}
		}
	} else if !payload.Public {
		// Confidential clients must be registered to validate their secret.
		s.logAudit(r, "oauth_refresh", false, "unknown confidential client")
		writeOAuthError(w, http.StatusUnauthorized, "invalid_client", "unknown client")
		return
	}

	resp, err := s.issueTokenPair(payload.ClientID, payload.Public, payload.Scope, payload.Resource)
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "failed to issue tokens")
		return
	}
	s.logAudit(r, "oauth_refresh", true, "")
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) issueTokenPair(clientID string, isPublic bool, scope, resource string) (*tokenResponse, error) {
	now := time.Now()
	at, err := s.signToken(tokenPayload{
		Type:     "at",
		Subject:  "owner",
		ClientID: clientID,
		Public:   isPublic,
		Scope:    scope,
		Resource: resource,
		IssuedAt: now.Unix(),
		Expires:  now.Add(s.accessTokenTTL).Unix(),
	})
	if err != nil {
		return nil, err
	}
	rt, err := s.signToken(tokenPayload{
		Type:     "rt",
		Subject:  "owner",
		ClientID: clientID,
		Public:   isPublic,
		Scope:    scope,
		Resource: resource,
		IssuedAt: now.Unix(),
		Expires:  now.Add(s.refreshTokenTTL).Unix(),
	})
	if err != nil {
		return nil, err
	}
	return &tokenResponse{
		AccessToken:  accessTokenPrefix + at,
		TokenType:    "Bearer",
		ExpiresIn:    int64(s.accessTokenTTL.Seconds()),
		RefreshToken: refreshTokenPrefix + rt,
		Scope:        scope,
	}, nil
}

func (s *Server) signToken(payload tokenPayload) (string, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	enc := base64.RawURLEncoding.EncodeToString(raw)
	mac := hmac.New(sha256.New, s.signingKey[:])
	_, _ = mac.Write([]byte(enc))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return enc + "." + sig, nil
}

func (s *Server) parseSignedToken(body, expectedType string) (*tokenPayload, error) {
	enc, sigStr, ok := strings.Cut(body, ".")
	if !ok || enc == "" || sigStr == "" {
		return nil, errors.New("malformed token")
	}
	sig, err := base64.RawURLEncoding.DecodeString(sigStr)
	if err != nil {
		return nil, errors.New("malformed signature")
	}
	mac := hmac.New(sha256.New, s.signingKey[:])
	_, _ = mac.Write([]byte(enc))
	expectedSig := mac.Sum(nil)
	if !hmac.Equal(sig, expectedSig) {
		return nil, errors.New("invalid signature")
	}

	raw, err := base64.RawURLEncoding.DecodeString(enc)
	if err != nil {
		return nil, errors.New("malformed payload")
	}
	var payload tokenPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		return nil, errors.New("invalid payload")
	}
	if payload.Type != expectedType {
		return nil, errors.New("unexpected token type")
	}
	if time.Now().Unix() >= payload.Expires {
		return nil, errors.New("token expired")
	}
	return &payload, nil
}

func (s *Server) pruneExpiredCodesLocked(now time.Time) {
	for k, v := range s.codes {
		if now.After(v.ExpiresAt) {
			delete(s.codes, k)
		}
	}
}

func (s *Server) logAudit(r *http.Request, tool string, allowed bool, errMsg string) {
	if s.audit == nil {
		return
	}
	s.audit.Log(r.Context(), audit.Event{
		Tool:    tool,
		Path:    r.URL.Path,
		Allowed: allowed,
		Error:   errMsg,
	})
}

func verifyPKCES256(verifier, challenge string) bool {
	if len(verifier) < 43 || len(verifier) > 128 {
		return false
	}
	sum := sha256.Sum256([]byte(verifier))
	computed := base64.RawURLEncoding.EncodeToString(sum[:])
	return subtle.ConstantTimeCompare([]byte(computed), []byte(challenge)) == 1
}

func extractClientCredentials(r *http.Request) (string, string) {
	if id, secret, ok := r.BasicAuth(); ok {
		return strings.TrimSpace(id), secret
	}
	return strings.TrimSpace(r.PostForm.Get("client_id")), r.PostForm.Get("client_secret")
}

func validateRedirectURI(raw string) error {
	if raw == "" {
		return errors.New("redirect_uri is required")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Fragment != "" {
		return errors.New("redirect_uri must be a valid absolute URI without fragment")
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return nil
	case "http":
		host := u.Hostname()
		if strings.EqualFold(host, "localhost") {
			return nil
		}
		if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
			return nil
		}
		return errors.New("http redirect_uri is only allowed for loopback hosts")
	default:
		return errors.New("redirect_uri scheme must be https (or http for loopback)")
	}
}

func redirectWithQuery(w http.ResponseWriter, r *http.Request, target string, params url.Values) {
	u, err := url.Parse(target)
	if err != nil {
		http.Error(w, "invalid redirect_uri", http.StatusBadRequest)
		return
	}
	q := u.Query()
	for k, vals := range params {
		for _, v := range vals {
			if v != "" {
				q.Set(k, v)
			}
		}
	}
	u.RawQuery = q.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

func setCORSHeaders(w http.ResponseWriter, methods string) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", methods)
	w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, Accept")
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeOAuthError(w http.ResponseWriter, status int, code, desc string) {
	writeJSON(w, status, map[string]string{
		"error":             code,
		"error_description": desc,
	})
}

func randomHex(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func optionalSlice(s string) []string {
	if s == "" {
		return nil
	}
	return []string{s}
}

func cleanNonEmpty(items []string) []string {
	var out []string
	for _, s := range items {
		if t := strings.TrimSpace(s); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func clampString(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen]
}

var consentTmpl = template.Must(template.New("consent").Parse(`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>Authorize ssh-mcp</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #e2e8f0; display: flex; align-items: center; justify-content: center; min-height: 100vh; margin: 0; padding: 16px; }
    .card { background: #1e293b; border: 1px solid #334155; border-radius: 12px; max-width: 420px; width: 100%; padding: 24px; box-shadow: 0 20px 40px rgba(0,0,0,.4); }
    h1 { font-size: 20px; margin: 0 0 8px; }
    p { color: #94a3b8; font-size: 14px; line-height: 1.5; margin: 0 0 16px; }
    .meta { background: #0f172a; border: 1px solid #334155; border-radius: 8px; padding: 12px; font-size: 13px; margin-bottom: 16px; }
    .meta div { margin: 4px 0; word-break: break-all; }
    .meta span { color: #94a3b8; }
    label { display: block; font-size: 13px; margin-bottom: 6px; color: #cbd5e1; }
    input[type=password] { width: 100%; box-sizing: border-box; padding: 10px 12px; border-radius: 8px; border: 1px solid #475569; background: #0f172a; color: #f8fafc; font-size: 14px; margin-bottom: 16px; }
    .err { background: #450a0a; border: 1px solid #dc2626; color: #fecaca; border-radius: 8px; padding: 10px 12px; font-size: 13px; margin-bottom: 14px; }
    .actions { display: flex; gap: 10px; }
    button { flex: 1; padding: 10px 14px; border-radius: 8px; border: 0; font-weight: 600; font-size: 14px; cursor: pointer; }
    .approve { background: #2563eb; color: #fff; }
    .deny { background: #334155; color: #e2e8f0; }
  </style>
</head>
<body>
  <div class="card">
    <h1>Authorize ssh-mcp</h1>
    <p>An MCP client is requesting access to your managed SSH hosts.</p>
    <div class="meta">
      <div><span>Client:</span> {{.ClientName}}</div>
      <div><span>Redirect Host:</span> {{.RedirectHost}}</div>
      <div><span>Scope:</span> {{.Scope}}</div>
    </div>
    {{if .ErrorMsg}}<div class="err">{{.ErrorMsg}}</div>{{end}}
    <form method="POST" action="/oauth/authorize">
      <input type="hidden" name="response_type" value="code">
      <input type="hidden" name="client_id" value="{{.ClientID}}">
      <input type="hidden" name="redirect_uri" value="{{.RedirectURI}}">
      <input type="hidden" name="state" value="{{.State}}">
      <input type="hidden" name="scope" value="{{.Scope}}">
      <input type="hidden" name="resource" value="{{.Resource}}">
      <input type="hidden" name="code_challenge" value="{{.CodeChallenge}}">
      <input type="hidden" name="code_challenge_method" value="{{.CodeChallengeMethod}}">
      <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
      <label for="password">Admin Token / Password</label>
      <input id="password" name="password" type="password" autocomplete="current-password" required autofocus>
      <div class="actions">
        <button class="deny" type="submit" name="decision" value="deny" formnovalidate>Deny</button>
        <button class="approve" type="submit" name="decision" value="approve">Approve</button>
      </div>
    </form>
  </div>
</body>
</html>`))
