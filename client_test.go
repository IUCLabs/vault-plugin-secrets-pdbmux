package pdbmux

import (
	"context"
	"strings"
	"testing"
)

func TestClient_MintToken(t *testing.T) {
	m := newMockPdbmux(t)
	client, err := newClient(&pdbmuxConfig{BaseURL: m.server.URL + "/", AdminToken: m.adminToken})
	if err != nil {
		t.Fatalf("newClient: %v", err)
	}

	resp, err := client.MintToken(context.Background(), mintTokenRequest{
		Subject:          "vault:pdbmux:decomm",
		Operations:       []string{"deactivate"},
		Backends:         []string{"pdb-a"},
		CertnamePatterns: []string{"*"},
		Label:            "x",
		TTLSeconds:       60,
	})
	if err != nil {
		t.Fatalf("MintToken: %v", err)
	}
	if resp.Token == "" || resp.ID == "" || resp.ExpiresAt == nil {
		t.Fatalf("expected token, id and expiry, got %+v", resp)
	}
}

func TestClient_ErrorIncludesStatusAndBody(t *testing.T) {
	m := newMockPdbmux(t)
	client, _ := newClient(&pdbmuxConfig{BaseURL: m.server.URL, AdminToken: m.adminToken})

	_, err := client.MintToken(context.Background(), mintTokenRequest{
		Subject:          "vault:pdbmux:decomm",
		Operations:       []string{"deactivate"},
		Backends:         []string{"pdb-a"},
		CertnamePatterns: []string{"*"},
		TTLSeconds:       0,
	})
	if err == nil || !strings.Contains(err.Error(), "400") || !strings.Contains(err.Error(), "ttl_seconds must be between") {
		t.Fatalf("expected status and body in error, got %v", err)
	}
}

func TestClient_WrongAdminToken(t *testing.T) {
	m := newMockPdbmux(t)
	client, _ := newClient(&pdbmuxConfig{BaseURL: m.server.URL, AdminToken: "nope"})
	if err := client.RevokeToken(context.Background(), "abc"); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("expected 401, got %v", err)
	}
}

func TestClient_RevokeIsIdempotent(t *testing.T) {
	m := newMockPdbmux(t)
	client, _ := newClient(&pdbmuxConfig{BaseURL: m.server.URL, AdminToken: m.adminToken})
	for range 2 {
		if err := client.RevokeToken(context.Background(), "00000000-0000-4000-8000-000000000099"); err != nil {
			t.Fatalf("RevokeToken: %v", err)
		}
	}
	if err := client.RevokeToken(context.Background(), ""); err == nil {
		t.Fatal("expected an empty id to be refused")
	}
}

func TestNewClient_Validation(t *testing.T) {
	cases := []struct {
		name string
		cfg  *pdbmuxConfig
	}{
		{"nil", nil},
		{"no base_url", &pdbmuxConfig{AdminToken: "x"}},
		{"no admin_token", &pdbmuxConfig{BaseURL: "https://pdbmux.example.com"}},
		{"bad ca_cert", &pdbmuxConfig{BaseURL: "https://pdbmux.example.com", AdminToken: "x", CACert: "not pem"}},
	}
	for _, tc := range cases {
		if _, err := newClient(tc.cfg); err == nil {
			t.Fatalf("%s: expected an error", tc.name)
		}
	}
}
