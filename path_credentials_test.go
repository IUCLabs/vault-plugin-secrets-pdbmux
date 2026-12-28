package pdbmux

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/vault/sdk/framework"
	"github.com/hashicorp/vault/sdk/logical"
)

func setupDecomm(t *testing.T) (*pdbmuxBackend, logical.Storage, *mockPdbmux) {
	t.Helper()
	b, s := getTestBackend(t)
	m := newMockPdbmux(t)
	writeTestConfig(t, b, s, m.server.URL, m.adminToken)
	createRole(t, b, s, "decomm", map[string]interface{}{
		"operations":        "deactivate,ca-clean",
		"backends":          "pdb-a",
		"certname_patterns": "*.example.com",
		"ttl":               "15m",
		"max_ttl":           "1h",
	})
	return b, s, m
}

func readCreds(t *testing.T, b *pdbmuxBackend, s logical.Storage, req *logical.Request) *logical.Response {
	t.Helper()
	if req.Operation == "" {
		req.Operation = logical.ReadOperation
	}
	if req.Path == "" {
		req.Path = "creds/decomm"
	}
	req.Storage = s
	resp, err := b.HandleRequest(context.Background(), req)
	if err != nil || resp == nil {
		t.Fatalf("mint creds: err=%v resp=%v", err, resp)
	}
	return resp
}

func TestCredentials_MintPayloadAndRevoke(t *testing.T) {
	b, s, m := setupDecomm(t)
	ctx := context.Background()

	resp := readCreds(t, b, s, &logical.Request{DisplayName: "oidc-alice@example.com"})
	if resp.IsError() || resp.Secret == nil {
		t.Fatalf("expected a secret, got %v", resp)
	}

	var body map[string]json.RawMessage
	if err := json.Unmarshal(m.lastBody, &body); err != nil {
		t.Fatalf("decoding mint body: %v", err)
	}
	for _, k := range []string{"subject", "operations", "backends", "certname_patterns", "label", "ttl_seconds"} {
		if _, ok := body[k]; !ok {
			t.Fatalf("mint body missing %q: %s", k, m.lastBody)
		}
	}
	if len(body) != 6 {
		t.Fatalf("mint body has unexpected fields: %s", m.lastBody)
	}

	req := m.lastRequest
	if req.Subject != "vault:pdbmux:decomm:oidc-alice@example.com" {
		t.Fatalf("unexpected subject %q", req.Subject)
	}
	if strings.Join(req.Operations, ",") != "ca-clean,deactivate" ||
		strings.Join(req.Backends, ",") != "pdb-a" ||
		strings.Join(req.CertnamePatterns, ",") != "*.example.com" {
		t.Fatalf("unexpected scope forwarded: %+v", req)
	}
	if req.TTLSeconds != 900 {
		t.Fatalf("expected ttl_seconds 900, got %d", req.TTLSeconds)
	}
	if !strings.HasPrefix(req.Label, "vault-decomm-") {
		t.Fatalf("expected a generated label, got %q", req.Label)
	}
	if got := m.authHeaders[len(m.authHeaders)-1]; got != "Bearer "+m.adminToken {
		t.Fatalf("unexpected Authorization header %q", got)
	}

	if !strings.HasPrefix(resp.Data["token"].(string), "pdbm_") {
		t.Fatalf("unexpected token %v", resp.Data["token"])
	}
	if resp.Data["subject"] != req.Subject || resp.Data["label"] != req.Label {
		t.Fatalf("response does not echo subject/label: %v", resp.Data)
	}
	if resp.Secret.TTL < 15*time.Minute-2*time.Second || resp.Secret.TTL > 15*time.Minute ||
		resp.Secret.MaxTTL != resp.Secret.TTL || resp.Secret.Renewable {
		t.Fatalf("unexpected lease: ttl=%s max=%s renewable=%v", resp.Secret.TTL, resp.Secret.MaxTTL, resp.Secret.Renewable)
	}
	id := resp.Data["id"].(string)
	if resp.Secret.InternalData["id"] != id || resp.Secret.InternalData["role"] != "decomm" {
		t.Fatalf("unexpected internal data: %v", resp.Secret.InternalData)
	}
	for _, k := range []string{"expires_at", "pdbmux_expires_at"} {
		if _, err := time.Parse(time.RFC3339Nano, resp.Secret.InternalData[k].(string)); err != nil {
			t.Fatalf("internal %s not RFC3339: %v", k, err)
		}
	}
	if m.activeCount() != 1 {
		t.Fatalf("expected 1 active token, got %d", m.activeCount())
	}

	if _, err := b.HandleRequest(ctx, &logical.Request{
		Operation: logical.RevokeOperation,
		Path:      "creds/decomm",
		Storage:   s,
		Secret:    resp.Secret,
	}); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if m.activeCount() != 0 || len(m.revoked) != 1 || m.revoked[0] != id {
		t.Fatalf("expected token %s revoked, got revoked=%v active=%d", id, m.revoked, m.activeCount())
	}
}

func TestCredentials_LabelPrecedence(t *testing.T) {
	b, s, m := setupDecomm(t)

	createRole(t, b, s, "labelled", map[string]interface{}{
		"operations": "deactivate", "backends": "pdb-a", "certname_patterns": "*", "label": "role-label", "ttl": "5m",
	})
	readCreds(t, b, s, &logical.Request{Path: "creds/labelled"})
	if m.lastRequest.Label != "role-label" {
		t.Fatalf("expected role label, got %q", m.lastRequest.Label)
	}

	readCreds(t, b, s, &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      "creds/labelled",
		Data:      map[string]interface{}{"label": "  ticket-123  "},
	})
	if m.lastRequest.Label != "ticket-123" {
		t.Fatalf("expected request label to win, got %q", m.lastRequest.Label)
	}

	resp := readCreds(t, b, s, &logical.Request{
		Operation: logical.UpdateOperation,
		Data:      map[string]interface{}{"label": "bad\x00label"},
	})
	if !resp.IsError() {
		t.Fatalf("expected a control-character label to be refused, got %v", resp)
	}
}

func TestBuildSubject(t *testing.T) {
	cases := []struct {
		role, display, want string
	}{
		{"decomm", "", "vault:pdbmux:decomm"},
		{"decomm", "token", "vault:pdbmux:decomm:token"},
		{"decomm", "oidc-alice@example.com", "vault:pdbmux:decomm:oidc-alice@example.com"},
		{"decomm", "kubernetes-ns/sa name\n", "vault:pdbmux:decomm:kubernetes-ns_sa_name"},
		{"decomm", "ünïcode:x", "vault:pdbmux:decomm:n_code_x"},
		{"decomm", "///", "vault:pdbmux:decomm"},
	}
	for _, tc := range cases {
		got, err := buildSubject(tc.role, tc.display)
		if err != nil || got != tc.want {
			t.Fatalf("buildSubject(%q,%q) = %q, %v; want %q", tc.role, tc.display, got, err, tc.want)
		}
	}

	got, err := buildSubject("decomm", strings.Repeat("a", 500))
	if err != nil || len(got) != maxSubjectLength || !strings.HasPrefix(got, "vault:pdbmux:decomm:aaa") {
		t.Fatalf("expected a subject truncated to %d bytes, got %d (%v)", maxSubjectLength, len(got), err)
	}

	if _, err := buildSubject(strings.Repeat("r", 300), "x"); err == nil {
		t.Fatal("expected an over-long role name to be refused")
	}
}

func TestCredentials_LongDisplayNameAcceptedByPdbmux(t *testing.T) {
	b, s, m := setupDecomm(t)
	resp := readCreds(t, b, s, &logical.Request{DisplayName: strings.Repeat("x", 400)})
	if resp.IsError() || len(m.lastRequest.Subject) != maxSubjectLength {
		t.Fatalf("expected a %d-byte subject accepted, got %d (%v)", maxSubjectLength, len(m.lastRequest.Subject), resp)
	}
}

func TestCredentials_UnknownRole(t *testing.T) {
	b, s, _ := setupDecomm(t)
	resp := readCreds(t, b, s, &logical.Request{Path: "creds/nope"})
	if !resp.IsError() {
		t.Fatal("expected an error response for an unknown role")
	}
}

func TestCredentials_NotConfigured(t *testing.T) {
	b, s := getTestBackend(t)
	createRole(t, b, s, "decomm", map[string]interface{}{
		"operations": "deactivate", "backends": "pdb-a", "certname_patterns": "*", "ttl": "5m",
	})
	_, err := b.HandleRequest(context.Background(), &logical.Request{
		Operation: logical.ReadOperation,
		Path:      "creds/decomm",
		Storage:   s,
	})
	if err == nil || !strings.Contains(err.Error(), "not configured") {
		t.Fatalf("expected a not-configured error, got %v", err)
	}
}

func TestCredentials_PdbmuxRejectionSurfaces(t *testing.T) {
	b, s, m := setupDecomm(t)
	createRole(t, b, s, "unknown-backend", map[string]interface{}{
		"operations": "deactivate", "backends": "pdb-z", "certname_patterns": "*", "ttl": "5m",
	})
	resp, err := b.HandleRequest(context.Background(), &logical.Request{
		Operation: logical.ReadOperation,
		Path:      "creds/unknown-backend",
		Storage:   s,
	})
	if err != nil || resp == nil || !resp.IsError() {
		t.Fatalf("expected pdbmux's 400 as an error response, got err=%v resp=%v", err, resp)
	}
	if msg := resp.Data["error"].(string); !strings.Contains(msg, "400") || !strings.Contains(msg, "backends must be") {
		t.Fatalf("expected pdbmux's 400 reason surfaced, got %q", msg)
	}
	if m.activeCount() != 0 {
		t.Fatalf("expected no token minted, got %d", m.activeCount())
	}
}

func TestCredentials_PdbmuxServerErrorIsInternal(t *testing.T) {
	b, s, m := setupDecomm(t)
	m.failWith(http.StatusBadGateway)
	resp, err := b.HandleRequest(context.Background(), &logical.Request{
		Operation: logical.ReadOperation,
		Path:      "creds/decomm",
		Storage:   s,
	})
	if err == nil || !strings.Contains(err.Error(), "502") {
		t.Fatalf("expected a 502 to surface as an internal error, got err=%v resp=%v", err, resp)
	}
}

func TestCredentials_TTLClampedToMaxTTL(t *testing.T) {
	b, s, m := setupDecomm(t)
	resp := readCreds(t, b, s, &logical.Request{})
	if m.lastRequest.TTLSeconds != 900 || resp.Secret.TTL > 15*time.Minute {
		t.Fatalf("expected role ttl 15m, got lease %s ttl_seconds %d", resp.Secret.TTL, m.lastRequest.TTLSeconds)
	}

	role, err := b.getRole(context.Background(), s, "decomm")
	if err != nil {
		t.Fatalf("getRole: %v", err)
	}
	role.TTL, role.MaxTTL = 3*time.Hour, 2*time.Hour
	if err := setRole(context.Background(), s, "decomm", role); err != nil {
		t.Fatalf("setRole: %v", err)
	}
	readCreds(t, b, s, &logical.Request{})
	if m.lastRequest.TTLSeconds != 7200 {
		t.Fatalf("expected ttl clamped to max_ttl 2h, got ttl_seconds %d", m.lastRequest.TTLSeconds)
	}
}

func TestCredentials_TTLClampedToMaxTokenTTL(t *testing.T) {
	b, s, m := setupDecomm(t)
	createRole(t, b, s, "long", map[string]interface{}{
		"operations": "deactivate", "backends": "pdb-a", "certname_patterns": "*", "ttl": "20h",
	})
	resp, err := b.HandleRequest(context.Background(), &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      "config",
		Storage:   s,
		Data:      map[string]interface{}{"max_token_ttl": "1h"},
	})
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("lower max_token_ttl: err=%v resp=%v", err, resp)
	}
	m.setMaxTTL(time.Hour)

	creds := readCreds(t, b, s, &logical.Request{Path: "creds/long"})
	if creds.IsError() || m.lastRequest.TTLSeconds != 3600 {
		t.Fatalf("expected ttl clamped to max_token_ttl 1h, got ttl_seconds %d (%v)", m.lastRequest.TTLSeconds, creds)
	}
}

func TestCredentials_LeaseNotRenewableAndBoundedByExpiry(t *testing.T) {
	b, s, _ := setupDecomm(t)
	resp := readCreds(t, b, s, &logical.Request{})
	if resp.Secret.Renewable {
		t.Fatal("expected a non-renewable lease")
	}
	expiresAt, err := time.Parse(time.RFC3339, resp.Data["expires_at"].(string))
	if err != nil {
		t.Fatalf("parse expires_at: %v", err)
	}

	issueTime := time.Now()
	for _, increment := range []time.Duration{0, time.Hour, 48 * time.Hour} {
		ttl, _, err := framework.CalculateTTL(b.System(), increment, resp.Secret.TTL, 0, resp.Secret.MaxTTL, 0, issueTime)
		if err != nil {
			t.Fatalf("CalculateTTL(increment=%s): %v", increment, err)
		}
		if end := issueTime.Truncate(time.Second).Add(ttl); end.After(expiresAt) {
			t.Fatalf("increment %s: lease ends %s, after the token expiry %s", increment, end, expiresAt)
		}
	}
}

func TestCredentials_RenewRefused(t *testing.T) {
	b, s, _ := setupDecomm(t)
	resp := readCreds(t, b, s, &logical.Request{})

	renewResp, err := b.HandleRequest(context.Background(), &logical.Request{
		Operation: logical.RenewOperation,
		Path:      "creds/decomm",
		Storage:   s,
		Secret:    resp.Secret,
	})
	if !errors.Is(err, logical.ErrUnsupportedOperation) || renewResp != nil {
		t.Fatalf("expected renewal refused as unsupported, got err=%v resp=%v", err, renewResp)
	}
}

func TestCredentials_RevokeAfterExpirySkipsPdbmux(t *testing.T) {
	b, s, m := setupDecomm(t)
	resp := readCreds(t, b, s, &logical.Request{})
	past := time.Now().Add(-time.Minute).Format(time.RFC3339Nano)
	resp.Secret.InternalData["expires_at"] = past
	resp.Secret.InternalData["pdbmux_expires_at"] = past
	m.failWith(http.StatusServiceUnavailable)

	if _, err := b.HandleRequest(context.Background(), &logical.Request{
		Operation: logical.RevokeOperation,
		Path:      "creds/decomm",
		Storage:   s,
		Secret:    resp.Secret,
	}); err != nil {
		t.Fatalf("expected an expired lease to revoke without pdbmux, got %v", err)
	}
	if len(m.revoked) != 0 {
		t.Fatalf("expected no pdbmux revoke call, got %v", m.revoked)
	}
}

func TestCredentials_RevokeBeforeExpiryFailsOnError(t *testing.T) {
	b, s, m := setupDecomm(t)
	resp := readCreds(t, b, s, &logical.Request{})
	m.failWith(http.StatusServiceUnavailable)

	if _, err := b.HandleRequest(context.Background(), &logical.Request{
		Operation: logical.RevokeOperation,
		Path:      "creds/decomm",
		Storage:   s,
		Secret:    resp.Secret,
	}); err == nil || !strings.Contains(err.Error(), "503") {
		t.Fatalf("expected the revoke to fail so Vault retries, got %v", err)
	}
}

func TestCredentials_RevokeCallsPdbmuxUntilEveryExpiryPlusGrace(t *testing.T) {
	now := time.Now()
	ts := func(d time.Duration) string { return now.Add(d).Format(time.RFC3339Nano) }
	cases := []struct {
		name             string
		vault, pdbmux    string
		wantPdbmuxCalled bool
	}{
		{"both past grace", ts(-time.Minute), ts(-time.Minute), false},
		{"pdbmux expiry later", ts(-time.Minute), ts(time.Minute), true},
		{"vault expiry later", ts(time.Minute), ts(-time.Minute), true},
		{"within grace", ts(-2 * time.Second), ts(-2 * time.Second), true},
		{"legacy lease past grace", now.Add(-time.Minute).Format(time.RFC3339), "", false},
		{"legacy lease not expired", now.Add(time.Minute).Format(time.RFC3339), "", true},
		{"unparseable expiry", "not-a-time", ts(-time.Minute), true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b, s, m := setupDecomm(t)
			resp := readCreds(t, b, s, &logical.Request{})
			resp.Secret.InternalData["expires_at"] = tc.vault
			if tc.pdbmux == "" {
				delete(resp.Secret.InternalData, "pdbmux_expires_at")
			} else {
				resp.Secret.InternalData["pdbmux_expires_at"] = tc.pdbmux
			}

			if _, err := b.HandleRequest(context.Background(), &logical.Request{
				Operation: logical.RevokeOperation,
				Path:      "creds/decomm",
				Storage:   s,
				Secret:    resp.Secret,
			}); err != nil {
				t.Fatalf("revoke: %v", err)
			}
			if called := len(m.revoked) == 1; called != tc.wantPdbmuxCalled {
				t.Fatalf("pdbmux revoke called=%v, want %v", called, tc.wantPdbmuxCalled)
			}
		})
	}
}

func TestCredentials_PdbmuxNon400ClientErrorsAreInternal(t *testing.T) {
	for _, status := range []int{http.StatusNotFound, http.StatusRequestEntityTooLarge, http.StatusTooManyRequests} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			b, s, m := setupDecomm(t)
			m.failWith(status)
			resp, err := b.HandleRequest(context.Background(), &logical.Request{
				Operation: logical.ReadOperation,
				Path:      "creds/decomm",
				Storage:   s,
			})
			if err == nil || (resp != nil && resp.IsError()) {
				t.Fatalf("expected %d as an internal error, got err=%v resp=%v", status, err, resp)
			}
		})
	}
}

func TestCredentials_EffectiveTTLBelowMinimumRefusedBeforeMint(t *testing.T) {
	b, s, m := setupDecomm(t)
	b.System().(*logical.StaticSystemView).MaxLeaseTTLVal = time.Second

	resp, err := b.HandleRequest(context.Background(), &logical.Request{
		Operation: logical.ReadOperation,
		Path:      "creds/decomm",
		Storage:   s,
	})
	if err != nil || resp == nil || !resp.IsError() || !strings.Contains(resp.Data["error"].(string), "minimum") {
		t.Fatalf("expected an error response, got err=%v resp=%v", err, resp)
	}
	for _, hint := range []string{"ttl/max_ttl", "max lease ttl", "max_token_ttl"} {
		if msg := resp.Data["error"].(string); !strings.Contains(msg, hint) {
			t.Fatalf("expected the refusal to name %q, got %q", hint, msg)
		}
	}
	if len(m.authHeaders) != 0 {
		t.Fatalf("expected pdbmux not called, got %d calls", len(m.authHeaders))
	}
}
