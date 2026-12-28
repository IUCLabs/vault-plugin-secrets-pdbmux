package pdbmux

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/vault/sdk/logical"
)

func getTestBackend(t *testing.T) (*pdbmuxBackend, logical.Storage) {
	t.Helper()

	config := logical.TestBackendConfig()
	config.StorageView = &logical.InmemStorage{}
	config.System = logical.TestSystemView()

	b, err := Factory(context.Background(), config)
	if err != nil {
		t.Fatalf("unexpected error creating backend: %v", err)
	}
	return b.(*pdbmuxBackend), config.StorageView
}

type mockToken struct {
	req       mintTokenRequest
	expiresAt time.Time
	revoked   bool
}

// mockPdbmux fakes pdbmux's admin token API, mirroring its bearer auth, strict
// JSON decoding and mint validation.
type mockPdbmux struct {
	server *httptest.Server

	mu         sync.Mutex
	tokens     map[string]*mockToken
	counter    int
	adminToken string
	backends   []string
	maxTTL     time.Duration
	failStatus int

	authHeaders []string
	lastRequest mintTokenRequest
	lastBody    []byte
	revoked     []string
}

func newMockPdbmux(t *testing.T) *mockPdbmux {
	t.Helper()
	m := &mockPdbmux{
		tokens:     make(map[string]*mockToken),
		adminToken: "pdbmux-admin-secret-0123456789abcdef",
		backends:   []string{"pdb-a", "pdb-b"},
		maxTTL:     24 * time.Hour,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/admin/tokens", m.handleMint)
	mux.HandleFunc("DELETE /api/admin/tokens/{id}", m.handleRevoke)

	m.server = httptest.NewServer(m.authMiddleware(mux))
	t.Cleanup(m.server.Close)
	return m
}

func (m *mockPdbmux) authMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		m.authHeaders = append(m.authHeaders, r.Header.Get("Authorization"))
		failStatus := m.failStatus
		m.mu.Unlock()
		if failStatus != 0 {
			http.Error(w, http.StatusText(failStatus), failStatus)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+m.adminToken {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (m *mockPdbmux) failWith(status int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.failStatus = status
}

func (m *mockPdbmux) setMaxTTL(d time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.maxTTL = d
}

func (m *mockPdbmux) activeCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, t := range m.tokens {
		if !t.revoked {
			n++
		}
	}
	return n
}

func (m *mockPdbmux) handleMint(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	defer m.mu.Unlock()

	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	m.lastBody = body

	var req mintTokenRequest
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	m.lastRequest = req

	if len(req.Subject) > maxSubjectLength || !strings.HasPrefix(req.Subject, subjectPrefix) {
		http.Error(w, "bad subject", http.StatusBadRequest)
		return
	}
	for _, op := range req.Operations {
		if !slices.Contains(knownOperations, op) {
			http.Error(w, "operations must be known", http.StatusBadRequest)
			return
		}
	}
	for _, be := range req.Backends {
		if !slices.Contains(m.backends, be) {
			http.Error(w, "backends must be a non-empty subset of the configured backends", http.StatusBadRequest)
			return
		}
	}
	if len(req.Operations) == 0 || len(req.Backends) == 0 || len(req.CertnamePatterns) == 0 {
		http.Error(w, "empty scope", http.StatusBadRequest)
		return
	}
	if req.TTLSeconds <= 0 || req.TTLSeconds > int64(m.maxTTL/time.Second) {
		http.Error(w, fmt.Sprintf("ttl_seconds must be between 1 and %d", int64(m.maxTTL/time.Second)), http.StatusBadRequest)
		return
	}

	m.counter++
	id := fmt.Sprintf("00000000-0000-4000-8000-%012d", m.counter)
	exp := time.Now().UTC().Truncate(time.Second).Add(time.Duration(req.TTLSeconds) * time.Second)
	m.tokens[id] = &mockToken{req: req, expiresAt: exp}

	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"id":         id,
		"token":      "pdbm_" + id,
		"expires_at": exp.Format(time.RFC3339),
	})
}

func (m *mockPdbmux) handleRevoke(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	defer m.mu.Unlock()

	id := r.PathValue("id")
	m.revoked = append(m.revoked, id)
	if tok, ok := m.tokens[id]; ok {
		tok.revoked = true
	}
	w.WriteHeader(http.StatusNoContent)
}

func writeTestConfig(t *testing.T, b *pdbmuxBackend, s logical.Storage, baseURL, adminToken string) {
	t.Helper()
	resp, err := b.HandleRequest(context.Background(), &logical.Request{
		Operation: logical.CreateOperation,
		Path:      "config",
		Storage:   s,
		Data: map[string]interface{}{
			"base_url":            baseURL,
			"admin_token":         adminToken,
			"allow_insecure_http": true,
		},
	})
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("failed to write config: err=%v resp=%v", err, resp)
	}
}

func createRole(t *testing.T, b *pdbmuxBackend, s logical.Storage, name string, data map[string]interface{}) {
	t.Helper()
	resp, err := b.HandleRequest(context.Background(), &logical.Request{
		Operation: logical.CreateOperation,
		Path:      "roles/" + name,
		Storage:   s,
		Data:      data,
	})
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("create role %s: err=%v resp=%v", name, err, resp)
	}
}

func TestBackend_ConfigChangeRebuildsClient(t *testing.T) {
	b, s := getTestBackend(t)
	m := newMockPdbmux(t)
	writeTestConfig(t, b, s, m.server.URL, "wrong-token")
	createRole(t, b, s, "decomm", map[string]interface{}{
		"operations": "deactivate", "backends": "pdb-a", "certname_patterns": "*.example.com", "ttl": "15m",
	})

	read := func() (*logical.Response, error) {
		return b.HandleRequest(context.Background(), &logical.Request{
			Operation: logical.ReadOperation,
			Path:      "creds/decomm",
			Storage:   s,
		})
	}
	if _, err := read(); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("expected a 401 with the wrong admin token, got %v", err)
	}

	writeTestConfig(t, b, s, m.server.URL, m.adminToken)
	if resp, err := read(); err != nil || resp == nil || resp.Secret == nil {
		t.Fatalf("expected mint to succeed after the config update: err=%v resp=%v", err, resp)
	}
}

func TestNewFactory_RunningVersion(t *testing.T) {
	cases := map[string]string{
		"":                    "",
		"dev":                 "",
		"2d02c72":             "",
		"v1.2.3":              "v1.2.3",
		"0.1.0":               "v0.1.0",
		"v1.2":                "",
		"1234567":             "",
		"v1.2.3+build.1":      "v1.2.3+build.1",
		"v0.1.0-3-gabc-dirty": "v0.1.0-3-gabc-dirty",
	}
	for in, want := range cases {
		conf := logical.TestBackendConfig()
		conf.StorageView = &logical.InmemStorage{}
		b, err := NewFactory(in)(context.Background(), conf)
		if err != nil {
			t.Fatalf("NewFactory(%q): %v", in, err)
		}
		if got := b.(*pdbmuxBackend).RunningVersion; got != want {
			t.Fatalf("NewFactory(%q) RunningVersion = %q, want %q", in, got, want)
		}
	}
}
