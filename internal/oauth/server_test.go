package oauth

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func makePKCE(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

var csrfInputRe = regexp.MustCompile(`name="csrf_token" value="([^"]+)"`)

func TestOAuthDiscoveryAndProxyHeaderTrust(t *testing.T) {
	// Default (TrustProxyHeaders=false): ignore spoofed X-Forwarded-* headers.
	strictSrv, err := New(Config{AdminPassword: "test-admin-secret"})
	if err != nil {
		t.Fatalf("New strict oauth server: %v", err)
	}
	strictMux := http.NewServeMux()
	strictSrv.RegisterRoutes(strictMux)

	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/.well-known/oauth-protected-resource/mcp", nil)
	req.Host = "127.0.0.1:8080"
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("X-Forwarded-Host", "evil.example.com")
	rec := httptest.NewRecorder()
	strictMux.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var strictPRM map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &strictPRM); err != nil {
		t.Fatalf("decode PRM: %v", err)
	}
	if strictPRM["resource"] != "http://127.0.0.1:8080/mcp" {
		t.Fatalf("expected untrusted proxy headers to be ignored, got resource=%v", strictPRM["resource"])
	}

	// Explicit TrustProxyHeaders=true: derive from X-Forwarded-Proto / Host.
	proxySrv, err := New(Config{
		AdminPassword:     "test-admin-secret",
		TrustProxyHeaders: true,
	})
	if err != nil {
		t.Fatalf("New proxy oauth server: %v", err)
	}
	proxyMux := http.NewServeMux()
	proxySrv.RegisterRoutes(proxyMux)

	req2 := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/.well-known/oauth-authorization-server", nil)
	req2.Host = "demo.trycloudflare.com"
	req2.Header.Set("X-Forwarded-Proto", "https")
	rec2 := httptest.NewRecorder()
	proxyMux.ServeHTTP(rec2, req2)

	if rec2.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec2.Code)
	}
	var asMeta map[string]any
	if err := json.Unmarshal(rec2.Body.Bytes(), &asMeta); err != nil {
		t.Fatalf("decode AS metadata: %v", err)
	}
	if asMeta["issuer"] != "https://demo.trycloudflare.com" ||
		asMeta["authorization_endpoint"] != "https://demo.trycloudflare.com/oauth/authorize" ||
		asMeta["token_endpoint"] != "https://demo.trycloudflare.com/oauth/token" ||
		asMeta["registration_endpoint"] != "https://demo.trycloudflare.com/oauth/register" {
		t.Fatalf("unexpected AS metadata: %+v", asMeta)
	}
	if _, hasEmptyJWKS := asMeta["jwks_uri"]; hasEmptyJWKS {
		t.Fatalf("jwks_uri should be omitted when unset, got: %v", asMeta["jwks_uri"])
	}

	// Explicit PublicURL always overrides any Host or X-Forwarded-* headers.
	pinnedSrv, err := New(Config{
		PublicURL:         "https://pinned.example.com",
		TrustProxyHeaders: true,
		AdminPassword:     "test-admin-secret",
	})
	if err != nil {
		t.Fatalf("New pinned oauth server: %v", err)
	}
	pinnedMux := http.NewServeMux()
	pinnedSrv.RegisterRoutes(pinnedMux)

	req3 := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/.well-known/oauth-authorization-server", nil)
	req3.Host = "evil.example.com"
	req3.Header.Set("X-Forwarded-Host", "evil.example.com")
	req3.Header.Set("X-Forwarded-Proto", "http")
	rec3 := httptest.NewRecorder()
	pinnedMux.ServeHTTP(rec3, req3)
	var pinnedMeta map[string]any
	_ = json.Unmarshal(rec3.Body.Bytes(), &pinnedMeta)
	if pinnedMeta["issuer"] != "https://pinned.example.com" {
		t.Fatalf("expected pinned PublicURL issuer, got %v", pinnedMeta["issuer"])
	}
}

func TestOAuthFullDCRPKCERotationAndReuseDetection(t *testing.T) {
	srv, err := New(Config{
		AdminPassword: "super-secret-password",
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	mux := http.NewServeMux()
	srv.RegisterRoutes(mux)
	ts := httptest.NewServer(mux)
	defer ts.Close()

	client := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	// 1. Dynamic Client Registration (RFC 7591).
	redirectURI := "https://gemini.google.com/oauth/callback"
	regBody := `{"client_name":"Gemini Connector","redirect_uris":["` + redirectURI + `"],"token_endpoint_auth_method":"none"}`
	resp, err := client.Post(ts.URL+"/oauth/register", "application/json", strings.NewReader(regBody))
	if err != nil {
		t.Fatalf("POST /oauth/register: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("expected 201, got %d: %s", resp.StatusCode, body)
	}
	var reg registerResponse
	if err := json.NewDecoder(resp.Body).Decode(&reg); err != nil {
		t.Fatalf("decode register response: %v", err)
	}
	if !strings.HasPrefix(reg.ClientID, "sshmcp_c_") {
		t.Fatalf("unexpected client_id: %q", reg.ClientID)
	}

	// 2. GET /oauth/authorize -> consent HTML + CSRF cookie.
	verifier := "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	challenge := makePKCE(verifier)
	authQuery := url.Values{
		"response_type":         {"code"},
		"client_id":             {reg.ClientID},
		"redirect_uri":          {redirectURI},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"state":                 {"xyz-state"},
		"scope":                 {"mcp:tools"},
	}
	authResp, err := client.Get(ts.URL + "/oauth/authorize?" + authQuery.Encode())
	if err != nil {
		t.Fatalf("GET /oauth/authorize: %v", err)
	}
	htmlBytes, _ := io.ReadAll(authResp.Body)
	authResp.Body.Close()
	if authResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 consent page, got %d: %s", authResp.StatusCode, htmlBytes)
	}
	if csp := authResp.Header.Get("Content-Security-Policy"); strings.Contains(csp, "form-action") {
		t.Fatalf("CSP must not restrict form-action (breaks cross-origin OAuth 302 callback in Chromium): %q", csp)
	}
	m := csrfInputRe.FindSubmatch(htmlBytes)
	if len(m) != 2 {
		t.Fatalf("missing csrf_token in consent form")
	}
	csrfToken := string(m[1])
	cookies := authResp.Cookies()

	// 3. POST /oauth/authorize with wrong password -> 401.
	badForm := url.Values{}
	maps.Copy(badForm, authQuery)
	badForm.Set("csrf_token", csrfToken)
	badForm.Set("decision", "approve")
	badForm.Set("password", "wrong-password")
	reqBad, _ := http.NewRequest(http.MethodPost, ts.URL+"/oauth/authorize", strings.NewReader(badForm.Encode()))
	reqBad.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, c := range cookies {
		reqBad.AddCookie(c)
	}
	badResp, err := client.Do(reqBad)
	if err != nil {
		t.Fatalf("POST bad password: %v", err)
	}
	badResp.Body.Close()
	if badResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on wrong password, got %d", badResp.StatusCode)
	}

	// 4. POST /oauth/authorize with correct password -> 302 redirect with code + state + iss.
	goodForm := badForm
	goodForm.Set("password", "super-secret-password")
	reqGood, _ := http.NewRequest(http.MethodPost, ts.URL+"/oauth/authorize", strings.NewReader(goodForm.Encode()))
	reqGood.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, c := range cookies {
		reqGood.AddCookie(c)
	}
	goodResp, err := client.Do(reqGood)
	if err != nil {
		t.Fatalf("POST good password: %v", err)
	}
	goodResp.Body.Close()
	if goodResp.StatusCode != http.StatusFound {
		t.Fatalf("expected 302 redirect, got %d", goodResp.StatusCode)
	}
	loc, err := url.Parse(goodResp.Header.Get("Location"))
	if err != nil {
		t.Fatalf("parse redirect Location: %v", err)
	}
	code := loc.Query().Get("code")
	if code == "" || loc.Query().Get("state") != "xyz-state" || loc.Query().Get("iss") != ts.URL {
		t.Fatalf("unexpected redirect location: %s", loc)
	}

	// 5. Exchange code with correct PKCE verifier -> access + refresh tokens.
	tokForm := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {reg.ClientID},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"code_verifier": {verifier},
	}
	tokResp, err := client.PostForm(ts.URL+"/oauth/token", tokForm)
	if err != nil {
		t.Fatalf("POST /oauth/token: %v", err)
	}
	var tokens tokenResponse
	if err := json.NewDecoder(tokResp.Body).Decode(&tokens); err != nil {
		t.Fatalf("decode token response: %v", err)
	}
	tokResp.Body.Close()
	if tokResp.StatusCode != http.StatusOK || tokens.AccessToken == "" || tokens.RefreshToken == "" {
		t.Fatalf("unexpected token response status=%d tokens=%+v", tokResp.StatusCode, tokens)
	}

	// Verify access token audience against matching vs foreign request host.
	goodReq := httptest.NewRequest(http.MethodPost, ts.URL+"/mcp", nil)
	if cid, ok := srv.VerifyAccessTokenForRequest(goodReq, tokens.AccessToken); !ok || cid != reg.ClientID {
		t.Fatalf("expected valid access token for %q, got cid=%q ok=%v", reg.ClientID, cid, ok)
	}
	foreignReq := httptest.NewRequest(http.MethodPost, "https://other.example.com/mcp", nil)
	if _, ok := srv.VerifyAccessTokenForRequest(foreignReq, tokens.AccessToken); ok {
		t.Fatal("expected access token with mismatched aud/resource to be rejected")
	}

	// Code replay must fail.
	replayResp, err := client.PostForm(ts.URL+"/oauth/token", tokForm)
	if err != nil {
		t.Fatalf("replay POST: %v", err)
	}
	replayResp.Body.Close()
	if replayResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on code replay, got %d", replayResp.StatusCode)
	}

	// 6. Refresh token rotation: rt1 -> rt2.
	refResp, err := client.PostForm(ts.URL+"/oauth/token", url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {reg.ClientID},
		"refresh_token": {tokens.RefreshToken},
	})
	if err != nil {
		t.Fatalf("refresh POST: %v", err)
	}
	var rotated tokenResponse
	_ = json.NewDecoder(refResp.Body).Decode(&rotated)
	refResp.Body.Close()
	if refResp.StatusCode != http.StatusOK || rotated.RefreshToken == "" || rotated.RefreshToken == tokens.RefreshToken {
		t.Fatalf("expected rotated refresh token, status=%d rotated=%+v", refResp.StatusCode, rotated)
	}

	// 7. Replaying old rt1 must fail AND revoke the entire family (including rt2).
	reuseResp, err := client.PostForm(ts.URL+"/oauth/token", url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {reg.ClientID},
		"refresh_token": {tokens.RefreshToken},
	})
	if err != nil {
		t.Fatalf("reuse POST: %v", err)
	}
	reuseResp.Body.Close()
	if reuseResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on refresh token reuse, got %d", reuseResp.StatusCode)
	}

	revokedResp, err := client.PostForm(ts.URL+"/oauth/token", url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {reg.ClientID},
		"refresh_token": {rotated.RefreshToken},
	})
	if err != nil {
		t.Fatalf("post-revocation POST: %v", err)
	}
	revokedResp.Body.Close()
	if revokedResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 after family revocation, got %d", revokedResp.StatusCode)
	}
}

func TestOAuthStateFilePersistenceAcrossRestart(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "oauth-state.json")
	pubURL := "https://mcp.example.com"
	srv, err := New(Config{
		PublicURL:     pubURL,
		AdminPassword: "persist-password",
		StateFile:     statePath,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	mux := http.NewServeMux()
	srv.RegisterRoutes(mux)
	ts := httptest.NewServer(mux)
	defer ts.Close()

	client := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	redirectURI := "https://gemini.google.com/oauth/callback"
	regResp, err := client.Post(ts.URL+"/oauth/register", "application/json", strings.NewReader(
		`{"client_name":"Gemini","redirect_uris":["`+redirectURI+`"],"token_endpoint_auth_method":"none"}`,
	))
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	var reg registerResponse
	_ = json.NewDecoder(regResp.Body).Decode(&reg)
	regResp.Body.Close()

	verifier := "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	q := url.Values{
		"response_type":         {"code"},
		"client_id":             {reg.ClientID},
		"redirect_uri":          {redirectURI},
		"code_challenge":        {makePKCE(verifier)},
		"code_challenge_method": {"S256"},
	}
	getResp, _ := client.Get(ts.URL + "/oauth/authorize?" + q.Encode())
	body, _ := io.ReadAll(getResp.Body)
	getResp.Body.Close()
	q.Set("csrf_token", string(csrfInputRe.FindSubmatch(body)[1]))
	q.Set("decision", "approve")
	q.Set("password", "persist-password")
	postReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/oauth/authorize", strings.NewReader(q.Encode()))
	postReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, c := range getResp.Cookies() {
		postReq.AddCookie(c)
	}
	postResp, _ := client.Do(postReq)
	loc, _ := url.Parse(postResp.Header.Get("Location"))
	postResp.Body.Close()

	tokResp, _ := client.PostForm(ts.URL+"/oauth/token", url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {reg.ClientID},
		"code":          {loc.Query().Get("code")},
		"redirect_uri":  {redirectURI},
		"code_verifier": {verifier},
	})
	var tokens tokenResponse
	_ = json.NewDecoder(tokResp.Body).Decode(&tokens)
	tokResp.Body.Close()

	// Restart with same StateFile.
	srv2, err := New(Config{
		PublicURL:     pubURL,
		AdminPassword: "persist-password",
		StateFile:     statePath,
	})
	if err != nil {
		t.Fatalf("New restarted: %v", err)
	}
	mux2 := http.NewServeMux()
	srv2.RegisterRoutes(mux2)
	ts2 := httptest.NewServer(mux2)
	defer ts2.Close()

	// Refresh succeeds after restart with persisted state.
	refResp, err := client.PostForm(ts2.URL+"/oauth/token", url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {reg.ClientID},
		"refresh_token": {tokens.RefreshToken},
	})
	if err != nil {
		t.Fatalf("refresh after restart: %v", err)
	}
	refResp.Body.Close()
	if refResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on refresh after restart with state file, got %d", refResp.StatusCode)
	}

	// Replaying pre-restart refresh token is still caught after restart.
	replayResp, _ := client.PostForm(ts2.URL+"/oauth/token", url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {reg.ClientID},
		"refresh_token": {tokens.RefreshToken},
	})
	replayResp.Body.Close()
	if replayResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on replayed refresh token after restart, got %d", replayResp.StatusCode)
	}
}

func TestOAuthStaticClientRequiresRedirectURIs(t *testing.T) {
	if _, err := New(Config{
		AdminPassword:      "admin-pass",
		StaticClientID:     "gemini-static",
		StaticClientSecret: "gemini-secret",
	}); err == nil {
		t.Fatal("expected New to reject StaticClientID without StaticRedirectURIs")
	}

	srv, err := New(Config{
		AdminPassword:      "admin-pass",
		StaticClientID:     "gemini-static",
		StaticClientSecret: "gemini-secret",
		StaticRedirectURIs: []string{"https://example.com/callback"},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	mux := http.NewServeMux()
	srv.RegisterRoutes(mux)
	ts := httptest.NewServer(mux)
	defer ts.Close()

	client := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	// Unregistered redirect_uri must be rejected.
	badGet, _ := client.Get(ts.URL + "/oauth/authorize?" + url.Values{
		"response_type": {"code"},
		"client_id":     {"gemini-static"},
		"redirect_uri":  {"https://evil.example.com/steal"},
	}.Encode())
	badGet.Body.Close()
	if badGet.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for unregistered redirect_uri, got %d", badGet.StatusCode)
	}

	redirectURI := "https://example.com/callback"
	q := url.Values{
		"response_type": {"code"},
		"client_id":     {"gemini-static"},
		"redirect_uri":  {redirectURI},
		"state":         {"st1"},
	}
	getResp, err := client.Get(ts.URL + "/oauth/authorize?" + q.Encode())
	if err != nil {
		t.Fatalf("GET authorize: %v", err)
	}
	body, _ := io.ReadAll(getResp.Body)
	getResp.Body.Close()
	csrf := string(csrfInputRe.FindSubmatch(body)[1])

	q.Set("csrf_token", csrf)
	q.Set("decision", "approve")
	q.Set("password", "admin-pass")
	postReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/oauth/authorize", strings.NewReader(q.Encode()))
	postReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, c := range getResp.Cookies() {
		postReq.AddCookie(c)
	}
	postResp, err := client.Do(postReq)
	if err != nil {
		t.Fatalf("POST authorize: %v", err)
	}
	postResp.Body.Close()
	loc, _ := url.Parse(postResp.Header.Get("Location"))
	code := loc.Query().Get("code")

	// Missing client_secret must fail with 401.
	badTok, _ := client.PostForm(ts.URL+"/oauth/token", url.Values{
		"grant_type":   {"authorization_code"},
		"client_id":    {"gemini-static"},
		"code":         {code},
		"redirect_uri": {redirectURI},
	})
	badTok.Body.Close()
	if badTok.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without client_secret, got %d", badTok.StatusCode)
	}

	// Basic auth with valid client_secret succeeds.
	tokReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/oauth/token", strings.NewReader(url.Values{
		"grant_type":   {"authorization_code"},
		"code":         {code},
		"redirect_uri": {redirectURI},
	}.Encode()))
	tokReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokReq.SetBasicAuth("gemini-static", "gemini-secret")
	okTok, err := client.Do(tokReq)
	if err != nil {
		t.Fatalf("token exchange: %v", err)
	}
	okTok.Body.Close()
	if okTok.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 with valid Basic client_secret, got %d", okTok.StatusCode)
	}
}

func TestOAuthTokenAuthMethodEnforcement(t *testing.T) {
	srv, err := New(Config{AdminPassword: "admin-pass"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	mux := http.NewServeMux()
	srv.RegisterRoutes(mux)
	ts := httptest.NewServer(mux)
	defer ts.Close()

	// Register a client_secret_basic client.
	regResp, err := http.Post(ts.URL+"/oauth/register", "application/json", strings.NewReader(
		`{"client_name":"BasicOnly","redirect_uris":["https://example.com/cb"],"token_endpoint_auth_method":"client_secret_basic"}`,
	))
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	var reg registerResponse
	_ = json.NewDecoder(regResp.Body).Decode(&reg)
	regResp.Body.Close()

	// Sending secret via POST body instead of Basic must be rejected with 401.
	badResp, err := http.PostForm(ts.URL+"/oauth/token", url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {reg.ClientID},
		"client_secret": {reg.ClientSecret},
		"code":          {"dummy"},
		"redirect_uri":  {"https://example.com/cb"},
	})
	if err != nil {
		t.Fatalf("token POST: %v", err)
	}
	badResp.Body.Close()
	if badResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 when client_secret_basic client uses POST secret, got %d", badResp.StatusCode)
	}
}

func TestOAuthDisableDCRAndAuthorizedClientProtectedFromEviction(t *testing.T) {
	// DisableDCR omits registration_endpoint and returns 403.
	disabledSrv, err := New(Config{
		AdminPassword: "pw",
		DisableDCR:    true,
	})
	if err != nil {
		t.Fatalf("New disabled DCR: %v", err)
	}
	mux := http.NewServeMux()
	disabledSrv.RegisterRoutes(mux)

	metaReq := httptest.NewRequest(http.MethodGet, "http://localhost/.well-known/oauth-authorization-server", nil)
	metaRec := httptest.NewRecorder()
	mux.ServeHTTP(metaRec, metaReq)
	var meta map[string]any
	_ = json.Unmarshal(metaRec.Body.Bytes(), &meta)
	if _, hasReg := meta["registration_endpoint"]; hasReg {
		t.Fatalf("expected registration_endpoint to be omitted when DCR is disabled, got %v", meta["registration_endpoint"])
	}

	regReq := httptest.NewRequest(http.MethodPost, "http://localhost/oauth/register", strings.NewReader(`{"redirect_uris":["https://example.com/cb"]}`))
	regRec := httptest.NewRecorder()
	mux.ServeHTTP(regRec, regReq)
	if regRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when DCR disabled, got %d", regRec.Code)
	}

	// Authorized client must NOT be evicted when DCR table is full of unauthorized clients.
	srv, err := New(Config{AdminPassword: "pw"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	srv.mu.Lock()
	srv.clients["auth-client"] = &registeredClient{ClientID: "auth-client", Authorized: true}
	srv.dynamicOrder = append(srv.dynamicOrder, "auth-client")
	for i := range maxDynamicClients - 1 {
		id := "unauth-" + makePKCE(string(rune(i+1)))[:12]
		srv.clients[id] = &registeredClient{ClientID: id, Authorized: false}
		srv.dynamicOrder = append(srv.dynamicOrder, id)
	}
	evicted := srv.evictOldestUnauthorizedClientLocked()
	_, stillPresent := srv.clients["auth-client"]
	srv.mu.Unlock()

	if !evicted || !stillPresent {
		t.Fatalf("expected unauthorized client to be evicted while keeping authorized client (evicted=%v stillPresent=%v)", evicted, stillPresent)
	}
}

func TestOAuthRateLimiting(t *testing.T) {
	srv, err := New(Config{AdminPassword: "pw"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	mux := http.NewServeMux()
	srv.RegisterRoutes(mux)

	var got429 bool
	for range 15 {
		req := httptest.NewRequest(http.MethodPost, "http://localhost/oauth/register", strings.NewReader(`{"redirect_uris":["https://example.com/cb"]}`))
		req.RemoteAddr = "203.0.113.10:12345"
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code == http.StatusTooManyRequests {
			got429 = true
			if rec.Header().Get("Retry-After") == "" {
				t.Fatal("expected Retry-After header on 429")
			}
			break
		}
	}
	if !got429 {
		t.Fatal("expected /oauth/register rate limiter to trigger 429 after burst")
	}
}

func TestOAuthRefreshRotationLeeway(t *testing.T) {
	if _, err := New(Config{AdminPassword: "pw", RefreshRotationLeeway: -time.Second}); err == nil {
		t.Fatal("expected negative RefreshRotationLeeway to be rejected")
	}

	statePath := filepath.Join(t.TempDir(), "oauth-state.json")
	pubURL := "https://mcp.example.com"
	redirectURI := "https://gemini.google.com/oauth/callback"
	now := time.Now().Truncate(time.Second)

	newServer := func() (*Server, *httptest.Server) {
		srv, err := New(Config{
			PublicURL:             pubURL,
			AdminPassword:         "leeway-pass",
			StateFile:             statePath,
			RefreshRotationLeeway: 3 * time.Minute,
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		srv.now = func() time.Time { return now }
		mux := http.NewServeMux()
		srv.RegisterRoutes(mux)
		return srv, httptest.NewServer(mux)
	}

	srv1, ts1 := newServer()
	client := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	// Register and authorize a client to obtain rt1 (gen 1).
	regResp, err := client.Post(ts1.URL+"/oauth/register", "application/json", strings.NewReader(
		`{"client_name":"Gemini","redirect_uris":["`+redirectURI+`"],"token_endpoint_auth_method":"none"}`,
	))
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	var reg registerResponse
	_ = json.NewDecoder(regResp.Body).Decode(&reg)
	regResp.Body.Close()

	verifier := "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	q := url.Values{
		"response_type":         {"code"},
		"client_id":             {reg.ClientID},
		"redirect_uri":          {redirectURI},
		"code_challenge":        {makePKCE(verifier)},
		"code_challenge_method": {"S256"},
	}
	getResp, _ := client.Get(ts1.URL + "/oauth/authorize?" + q.Encode())
	body, _ := io.ReadAll(getResp.Body)
	getResp.Body.Close()
	csrf := string(csrfInputRe.FindSubmatch(body)[1])

	form := url.Values{}
	maps.Copy(form, q)
	form.Set("csrf_token", csrf)
	form.Set("decision", "approve")
	form.Set("password", "leeway-pass")
	postReq, _ := http.NewRequest(http.MethodPost, ts1.URL+"/oauth/authorize", strings.NewReader(form.Encode()))
	postReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, c := range getResp.Cookies() {
		postReq.AddCookie(c)
	}
	postResp, _ := client.Do(postReq)
	loc, _ := url.Parse(postResp.Header.Get("Location"))
	postResp.Body.Close()

	tokResp, _ := client.PostForm(ts1.URL+"/oauth/token", url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {reg.ClientID},
		"code":          {loc.Query().Get("code")},
		"redirect_uri":  {redirectURI},
		"code_verifier": {verifier},
	})
	var tok1 tokenResponse
	_ = json.NewDecoder(tokResp.Body).Decode(&tok1)
	tokResp.Body.Close()
	if tokResp.StatusCode != http.StatusOK {
		t.Fatalf("initial token exchange failed: %d", tokResp.StatusCode)
	}

	doRefresh := func(baseURL, rt string) (int, tokenResponse) {
		resp, err := client.PostForm(baseURL+"/oauth/token", url.Values{
			"grant_type":    {"refresh_token"},
			"client_id":     {reg.ClientID},
			"refresh_token": {rt},
		})
		if err != nil {
			t.Fatalf("refresh POST: %v", err)
		}
		defer resp.Body.Close()
		var out tokenResponse
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}

	// Normal rotation: rt1 (gen 1) -> rt2 (gen 2) at t0.
	status, tok2 := doRefresh(ts1.URL, tok1.RefreshToken)
	if status != http.StatusOK || tok2.RefreshToken == "" {
		t.Fatalf("expected 200 for rt1->rt2, got %d", status)
	}

	// 70s later (within 3m leeway): another node replays rt1 (gen 1).
	// Must succeed idempotently without advancing generation or extending rotated_at.
	now = now.Add(70 * time.Second)
	status, tok2b := doRefresh(ts1.URL, tok1.RefreshToken)
	if status != http.StatusOK || tok2b.AccessToken == "" || tok2b.RefreshToken == "" {
		t.Fatalf("expected 200 for grace replay of rt1 at +70s, got %d", status)
	}
	payload2b, err := srv1.parseSignedToken(strings.TrimPrefix(tok2b.RefreshToken, refreshTokenPrefix), "rt")
	if err != nil || payload2b.Gen != 2 {
		t.Fatalf("expected grace replay to converge on gen 2, err=%v payload=%+v", err, payload2b)
	}
	ts1.Close()

	// Restart from persisted state file: rotated_at must survive restart.
	_, ts2 := newServer()
	defer ts2.Close()

	// At +2m50s (still within 3m from original rotation): replay rt1 still succeeds.
	now = now.Add(100 * time.Second)
	status, _ = doRefresh(ts2.URL, tok1.RefreshToken)
	if status != http.StatusOK {
		t.Fatalf("expected 200 for persisted grace replay at +2m50s, got %d", status)
	}

	// At +3m01s (past original 3m deadline; grace replay must NOT extend deadline):
	// replaying rt1 must fail and revoke the family.
	now = now.Add(11 * time.Second)
	status, _ = doRefresh(ts2.URL, tok1.RefreshToken)
	if status != http.StatusBadRequest {
		t.Fatalf("expected 400 after leeway expired at +3m01s, got %d", status)
	}
	status, _ = doRefresh(ts2.URL, tok2.RefreshToken)
	if status != http.StatusBadRequest {
		t.Fatalf("expected 400 for rt2 after family revocation, got %d", status)
	}
}

func TestOAuthRefreshRotationLeewayConvergenceAndOlderGenRejection(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	srv, err := New(Config{
		PublicURL:             "https://mcp.example.com",
		AdminPassword:         "pw",
		RefreshRotationLeeway: 3 * time.Minute,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	srv.now = func() time.Time { return now }
	mux := http.NewServeMux()
	srv.RegisterRoutes(mux)
	ts := httptest.NewServer(mux)
	defer ts.Close()

	// Seed a public client and gen-1 refresh family directly.
	srv.mu.Lock()
	srv.clients["cid-1"] = &registeredClient{
		ClientID:                "cid-1",
		TokenEndpointAuthMethod: "none",
		Authorized:              true,
		CreatedAt:               now,
	}
	srv.refreshFamilies["fam-1"] = &refreshFamily{
		FamilyID:   "fam-1",
		ClientID:   "cid-1",
		Public:     true,
		Scope:      DefaultScope,
		Resource:   "https://mcp.example.com/mcp",
		Generation: 1,
		ExpiresAt:  now.Add(30 * 24 * time.Hour),
	}
	srv.mu.Unlock()

	pair1, err := srv.issueTokenPair("cid-1", true, DefaultScope, "https://mcp.example.com/mcp", "fam-1", 1)
	if err != nil {
		t.Fatalf("issueTokenPair: %v", err)
	}

	doRefresh := func(rt string) (int, tokenResponse) {
		resp, err := http.PostForm(ts.URL+"/oauth/token", url.Values{
			"grant_type":    {"refresh_token"},
			"client_id":     {"cid-1"},
			"refresh_token": {rt},
		})
		if err != nil {
			t.Fatalf("refresh POST: %v", err)
		}
		defer resp.Body.Close()
		var out tokenResponse
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}

	// Gen 1 -> Gen 2.
	status, tok2 := doRefresh(pair1.RefreshToken)
	if status != http.StatusOK {
		t.Fatalf("rt1->rt2 failed: %d", status)
	}
	// Grace replay of Gen 1 -> returns convergent Gen 2b.
	now = now.Add(30 * time.Second)
	status, tok2b := doRefresh(pair1.RefreshToken)
	if status != http.StatusOK {
		t.Fatalf("grace replay of rt1 failed: %d", status)
	}
	// Convergent Gen 2b advances cleanly to Gen 3!
	now = now.Add(10 * time.Second)
	status, tok3 := doRefresh(tok2b.RefreshToken)
	if status != http.StatusOK {
		t.Fatalf("convergent rt2b->rt3 failed: %d", status)
	}
	p3, err := srv.parseSignedToken(strings.TrimPrefix(tok3.RefreshToken, refreshTokenPrefix), "rt")
	if err != nil || p3.Gen != 3 {
		t.Fatalf("expected gen 3, err=%v payload=%+v", err, p3)
	}

	// Even within 3m leeway of the latest rotation, Gen 1 (current-2) must be rejected and revoke family.
	now = now.Add(5 * time.Second)
	status, _ = doRefresh(pair1.RefreshToken)
	if status != http.StatusBadRequest {
		t.Fatalf("expected 400 when replaying gen current-2, got %d", status)
	}
	// Family is now revoked: even Gen 3 and Gen 2 fail.
	if status, _ = doRefresh(tok3.RefreshToken); status != http.StatusBadRequest {
		t.Fatalf("expected 400 for rt3 after gen-1 replay revocation, got %d", status)
	}
	if status, _ = doRefresh(tok2.RefreshToken); status != http.StatusBadRequest {
		t.Fatalf("expected 400 for rt2 after gen-1 replay revocation, got %d", status)
	}
}
