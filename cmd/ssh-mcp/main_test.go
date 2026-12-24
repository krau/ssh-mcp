package main

import "testing"

func TestParseEnvBool(t *testing.T) {
	t.Setenv("SSH_MCP_TEST_BOOL", "")
	if b, err := parseEnvBool("SSH_MCP_TEST_BOOL"); err != nil || b {
		t.Fatalf("expected (false, nil) for empty env, got (%v, %v)", b, err)
	}

	t.Setenv("SSH_MCP_TEST_BOOL", "true")
	if b, err := parseEnvBool("SSH_MCP_TEST_BOOL"); err != nil || !b {
		t.Fatalf("expected (true, nil), got (%v, %v)", b, err)
	}

	t.Setenv("SSH_MCP_TEST_BOOL", "ture")
	if _, err := parseEnvBool("SSH_MCP_TEST_BOOL"); err == nil {
		t.Fatal("expected error for invalid boolean env value")
	}
}
