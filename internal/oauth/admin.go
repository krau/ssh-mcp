package oauth

import (
	"slices"
	"strings"
	"time"
)

// AdminClientInfo is a sanitized summary of a registered OAuth client for management UIs.
type AdminClientInfo struct {
	ClientID                string    `json:"client_id"`
	ClientName              string    `json:"client_name,omitempty"`
	RedirectURIs            []string  `json:"redirect_uris"`
	TokenEndpointAuthMethod string    `json:"token_endpoint_auth_method"`
	Static                  bool      `json:"static"`
	Authorized              bool      `json:"authorized"`
	CreatedAt               time.Time `json:"created_at"`
	LastUsedAt              time.Time `json:"last_used_at,omitzero"`
	ActiveFamilies          int       `json:"active_families"`
}

// AdminFamilyInfo is a sanitized summary of a refresh token rotation family.
type AdminFamilyInfo struct {
	FamilyID   string    `json:"family_id"`
	ClientID   string    `json:"client_id"`
	Public     bool      `json:"public"`
	Scope      string    `json:"scope,omitempty"`
	Resource   string    `json:"resource,omitempty"`
	Generation int       `json:"generation"`
	Revoked    bool      `json:"revoked"`
	ExpiresAt  time.Time `json:"expires_at"`
}

// AdminStatus summarizes the OAuth server state for the web console.
type AdminStatus struct {
	Enabled           bool              `json:"enabled"`
	PublicURL         string            `json:"public_url,omitempty"`
	TrustProxyHeaders bool              `json:"trust_proxy_headers"`
	DisableDCR        bool              `json:"disable_dcr"`
	StateFile         string            `json:"state_file,omitempty"`
	Clients           []AdminClientInfo `json:"clients"`
	Families          []AdminFamilyInfo `json:"families"`
}

// AdminSnapshot returns a non-sensitive snapshot of OAuth configuration, clients, and refresh families.
func (s *Server) AdminSnapshot() AdminStatus {
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()

	s.pruneExpiredFamiliesLocked(now)

	activeByClient := make(map[string]int)
	families := make([]AdminFamilyInfo, 0, len(s.refreshFamilies))
	for _, rf := range s.refreshFamilies {
		if !rf.Revoked && now.Before(rf.ExpiresAt) {
			activeByClient[rf.ClientID]++
		}
		families = append(families, AdminFamilyInfo{
			FamilyID:   rf.FamilyID,
			ClientID:   rf.ClientID,
			Public:     rf.Public,
			Scope:      rf.Scope,
			Resource:   rf.Resource,
			Generation: rf.Generation,
			Revoked:    rf.Revoked,
			ExpiresAt:  rf.ExpiresAt,
		})
	}
	slices.SortFunc(families, func(a, b AdminFamilyInfo) int {
		if a.ExpiresAt.After(b.ExpiresAt) {
			return -1
		}
		if a.ExpiresAt.Before(b.ExpiresAt) {
			return 1
		}
		return strings.Compare(a.FamilyID, b.FamilyID)
	})

	clients := make([]AdminClientInfo, 0, len(s.clients))
	for _, c := range s.clients {
		authMethod := c.TokenEndpointAuthMethod
		if authMethod == staticConfidentialAuthMethod {
			authMethod = "client_secret_basic/post"
		}
		clients = append(clients, AdminClientInfo{
			ClientID:                c.ClientID,
			ClientName:              c.ClientName,
			RedirectURIs:            append([]string(nil), c.RedirectURIs...),
			TokenEndpointAuthMethod: authMethod,
			Static:                  c.Static,
			Authorized:              c.Authorized,
			CreatedAt:               c.CreatedAt,
			LastUsedAt:              c.LastUsedAt,
			ActiveFamilies:          activeByClient[c.ClientID],
		})
	}
	slices.SortFunc(clients, func(a, b AdminClientInfo) int {
		if a.CreatedAt.After(b.CreatedAt) {
			return -1
		}
		if a.CreatedAt.Before(b.CreatedAt) {
			return 1
		}
		return strings.Compare(a.ClientID, b.ClientID)
	})

	return AdminStatus{
		Enabled:           true,
		PublicURL:         s.publicURL,
		TrustProxyHeaders: s.trustProxyHeaders,
		DisableDCR:        s.disableDCR,
		StateFile:         s.stateFile,
		Clients:           clients,
		Families:          families,
	}
}

// SetDisableDCR toggles RFC 7591 Dynamic Client Registration at runtime.
func (s *Server) SetDisableDCR(disabled bool) {
	s.mu.Lock()
	s.disableDCR = disabled
	s.mu.Unlock()
}

// IsDCRDisabled reports whether Dynamic Client Registration is currently disabled.
func (s *Server) IsDCRDisabled() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.disableDCR
}

// RevokeFamily marks a refresh token family as revoked and persists state.
func (s *Server) RevokeFamily(familyID string) bool {
	familyID = strings.TrimSpace(familyID)
	if familyID == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	rf, ok := s.refreshFamilies[familyID]
	if !ok {
		return false
	}
	rf.Revoked = true
	_ = s.saveStateLocked()
	return true
}

// RevokeClient revokes all refresh families for clientID and removes it if dynamically registered.
// Static clients are retained (configured via CLI/env) while all their active refresh families are revoked.
func (s *Server) RevokeClient(clientID string) (found bool, removed bool) {
	clientID = strings.TrimSpace(clientID)
	if clientID == "" {
		return false, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	c, ok := s.clients[clientID]
	if !ok {
		return false, false
	}
	for _, rf := range s.refreshFamilies {
		if rf.ClientID == clientID {
			rf.Revoked = true
		}
	}
	if !c.Static {
		delete(s.clients, clientID)
		for i, id := range s.dynamicOrder {
			if id == clientID {
				s.dynamicOrder = append(s.dynamicOrder[:i], s.dynamicOrder[i+1:]...)
				break
			}
		}
		removed = true
	}
	_ = s.saveStateLocked()
	return true, removed
}
