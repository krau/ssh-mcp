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
	"regexp"
	"strings"
	"testing"
)

func makePKCE(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

var csrfInputRe = regexp.MustCompile(`name="csrf_token" value="([^"]+)"`)

func TestOAuthDiscoveryAndDynamicIssuer(t *testing.T) {
	srv, err := New(Config{AdminPassword: "test-admin-secret"})
	if err != nil {
		t.Fatalf("New oauth server: %v", err)
	}
	mux := http.NewServeMux()
	srv.RegisterRoutes(mux)

	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/.well-known/oauth-protected-resource/mcp", nil)
	req.Host = "demo.trycloudflare.com"
	req.Header.Set("X-Forwarded-Proto", "https")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var prm map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &prm); err != nil {
		t.Fatalf("decode PRM: %v", err)
	}
	if prm["resource"] != "https://demo.trycloudflare.com/mcp" {
		t.Fatalf("unexpected resource: %v", prm["resource"])
	}

	req2 := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/.well-known/oauth-authorization-server", nil)
	req2.Host = "demo.trycloudflare.com"
	req2.Header.Set("X-Forwarded-Proto", "https")
	rec2 := httptest.NewRecorder()
	mux.ServeHTTP(rec2, req2)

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
}

func TestOAuthFullDCRPKCEAndRestartResilientRefresh(t *testing.T) {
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

	// Disable automatic redirect following so we can inspect 302 Location headers.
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

	// Verify access token.
	if cid, ok := srv.VerifyAccessToken(tokens.AccessToken); !ok || cid != reg.ClientID {
		t.Fatalf("expected valid access token for %q, got cid=%q ok=%v", reg.ClientID, cid, ok)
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

	// 6. Simulate server restart: new Server instance with same AdminPassword should
	// still accept BOTH the access token and public client refresh token!
	srvRestarted, err := New(Config{AdminPassword: "super-secret-password"})
	if err != nil {
		t.Fatalf("New restarted: %v", err)
	}
	if _, ok := srvRestarted.VerifyAccessToken(tokens.AccessToken); !ok {
		t.Fatal("access token should survive restart with same AdminPassword")
	}
	mux2 := http.NewServeMux()
	srvRestarted.RegisterRoutes(mux2)
	ts2 := httptest.NewServer(mux2)
	defer ts2.Close()

	refResp, err := client.PostForm(ts2.URL+"/oauth/token", url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {reg.ClientID},
		"refresh_token": {tokens.RefreshToken},
	})
	if err != nil {
		t.Fatalf("refresh POST: %v", err)
	}
	var refreshed tokenResponse
	if err := json.NewDecoder(refResp.Body).Decode(&refreshed); err != nil {
		t.Fatalf("decode refreshed: %v", err)
	}
	refResp.Body.Close()
	if refResp.StatusCode != http.StatusOK || refreshed.AccessToken == "" {
		t.Fatalf("expected 200 refreshed token after restart, got %d", refResp.StatusCode)
	}
}

func TestOAuthStaticConfidentialClient(t *testing.T) {
	srv, err := New(Config{
		AdminPassword:      "admin-pass",
		StaticClientID:     "gemini-static",
		StaticClientSecret: "gemini-secret",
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
