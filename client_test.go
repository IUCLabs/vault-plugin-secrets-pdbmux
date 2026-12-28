package pdbmux

import (
	"context"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestClient_MintToken(t *testing.T) {
	m := newMockPdbmux(t)
	client, err := newClient(&pdbmuxConfig{BaseURL: m.server.URL + "/", AdminToken: m.adminToken, AllowInsecureHTTP: true})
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
	client, _ := newClient(&pdbmuxConfig{BaseURL: m.server.URL, AdminToken: m.adminToken, AllowInsecureHTTP: true})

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
	client, _ := newClient(&pdbmuxConfig{BaseURL: m.server.URL, AdminToken: "nope", AllowInsecureHTTP: true})
	if err := client.RevokeToken(context.Background(), "abc"); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("expected 401, got %v", err)
	}
}

func TestClient_RevokeIsIdempotent(t *testing.T) {
	m := newMockPdbmux(t)
	client, _ := newClient(&pdbmuxConfig{BaseURL: m.server.URL, AdminToken: m.adminToken, AllowInsecureHTTP: true})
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
		{"http without opt-in", &pdbmuxConfig{BaseURL: "http://pdbmux.example.com", AdminToken: "x"}},
		{"other scheme", &pdbmuxConfig{BaseURL: "ftp://pdbmux.example.com", AdminToken: "x", AllowInsecureHTTP: true}},
		{"no scheme", &pdbmuxConfig{BaseURL: "pdbmux.example.com", AdminToken: "x"}},
		{"no host", &pdbmuxConfig{BaseURL: "https:///api", AdminToken: "x"}},
		{"unparsable", &pdbmuxConfig{BaseURL: "https://pdbmux.example.com:port", AdminToken: "x"}},
	}
	for _, tc := range cases {
		if _, err := newClient(tc.cfg); err == nil {
			t.Fatalf("%s: expected an error", tc.name)
		}
	}
}

func TestNewClient_HTTPOnlyWithOptIn(t *testing.T) {
	if _, err := newClient(&pdbmuxConfig{BaseURL: "http://pdbmux.example.com", AdminToken: "x", AllowInsecureHTTP: true}); err != nil {
		t.Fatalf("expected http accepted with allow_insecure_http: %v", err)
	}
}

func TestClient_TLSWithCACert(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))

	untrusted, err := newClient(&pdbmuxConfig{BaseURL: srv.URL, AdminToken: "x"})
	if err != nil {
		t.Fatalf("newClient: %v", err)
	}
	if err := untrusted.RevokeToken(context.Background(), "abc"); err == nil {
		t.Fatal("expected the self-signed certificate to be refused without ca_cert")
	}

	trusted, err := newClient(&pdbmuxConfig{BaseURL: srv.URL, AdminToken: "x", CACert: caPEM})
	if err != nil {
		t.Fatalf("newClient: %v", err)
	}
	if err := trusted.RevokeToken(context.Background(), "abc"); err != nil {
		t.Fatalf("expected the call to succeed with ca_cert: %v", err)
	}
}

func TestClient_DoesNotFollowRedirects(t *testing.T) {
	var targetHits int
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits++
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(target.Close)
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	t.Cleanup(redirector.Close)

	client, err := newClient(&pdbmuxConfig{BaseURL: redirector.URL, AdminToken: "secret", AllowInsecureHTTP: true})
	if err != nil {
		t.Fatalf("newClient: %v", err)
	}
	err = client.RevokeToken(context.Background(), "abc")
	if err == nil || !strings.Contains(err.Error(), "307") {
		t.Fatalf("expected the redirect returned as a 307 error, got %v", err)
	}
	if targetHits != 0 {
		t.Fatalf("expected the redirect not followed, target hit %d times", targetHits)
	}
}

func TestClient_ErrorBodyTruncated(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, strings.Repeat("x", 4096), http.StatusBadRequest)
	}))
	t.Cleanup(srv.Close)

	client, _ := newClient(&pdbmuxConfig{BaseURL: srv.URL, AdminToken: "secret", AllowInsecureHTTP: true})
	err := client.RevokeToken(context.Background(), "abc")
	var apiErr *apiError
	if !errors.As(err, &apiErr) {
		t.Fatalf("expected an apiError, got %v", err)
	}
	if len(apiErr.Body) != maxErrorBodyBytes+len("...") || !strings.HasSuffix(apiErr.Body, "...") {
		t.Fatalf("expected the body truncated to %d bytes, got %d", maxErrorBodyBytes, len(apiErr.Body))
	}
}
