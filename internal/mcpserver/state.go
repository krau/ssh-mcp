package mcpserver

import (
	"sync"

	"github.com/krau/ssh-mcp/internal/config"
	"github.com/krau/ssh-mcp/internal/policy"
)

// RuntimeState holds the active Config and Policy Engine and allows atomic hot-reloading.
type RuntimeState struct {
	mu     sync.RWMutex
	cfg    *config.Config
	policy *policy.Engine
}

// NewRuntimeState initializes a RuntimeState with cfg and pol.
func NewRuntimeState(cfg *config.Config, pol *policy.Engine) *RuntimeState {
	return &RuntimeState{
		cfg:    cfg,
		policy: pol,
	}
}

// Current returns the active Config and Policy Engine snapshot.
func (s *RuntimeState) Current() (*config.Config, *policy.Engine) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cfg, s.policy
}

// Config returns the active Config snapshot.
func (s *RuntimeState) Config() *config.Config {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cfg
}

// Swap atomically replaces the active Config and Policy Engine.
func (s *RuntimeState) Swap(cfg *config.Config, pol *policy.Engine) {
	s.mu.Lock()
	s.cfg = cfg
	s.policy = pol
	s.mu.Unlock()
}
