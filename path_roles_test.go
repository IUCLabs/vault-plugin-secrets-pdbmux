package pdbmux

import (
	"context"
	"strings"
	"testing"

	"github.com/hashicorp/vault/sdk/logical"
)

func writeRole(t *testing.T, b *pdbmuxBackend, s logical.Storage, op logical.Operation, name string, data map[string]interface{}) *logical.Response {
	t.Helper()
	resp, err := b.HandleRequest(context.Background(), &logical.Request{
		Operation: op,
		Path:      "roles/" + name,
		Storage:   s,
		Data:      data,
	})
	if err != nil {
		t.Fatalf("write role %s: %v", name, err)
	}
	return resp
}

func TestRole_WriteReadListDelete(t *testing.T) {
	b, s := getTestBackend(t)
	ctx := context.Background()

	createRole(t, b, s, "decomm", map[string]interface{}{
		"operations":        "delete,deactivate,delete",
		"backends":          "pdb-b, pdb-a",
		"certname_patterns": "*.EXAMPLE.com,web1.example.com",
		"label":             "decomm",
		"ttl":               "15m",
		"max_ttl":           "1h",
	})

	resp, err := b.HandleRequest(ctx, &logical.Request{
		Operation: logical.ReadOperation,
		Path:      "roles/decomm",
		Storage:   s,
	})
	if err != nil || resp == nil {
		t.Fatalf("read role: err=%v resp=%v", err, resp)
	}
	checks := map[string]string{
		"operations":        "deactivate,delete",
		"backends":          "pdb-a,pdb-b",
		"certname_patterns": "*.example.com,web1.example.com",
	}
	for field, want := range checks {
		if got := strings.Join(resp.Data[field].([]string), ","); got != want {
			t.Fatalf("%s: want %q, got %q", field, want, got)
		}
	}
	if resp.Data["label"] != "decomm" {
		t.Fatalf("unexpected label: %v", resp.Data["label"])
	}
	if resp.Data["ttl"].(int64) != 900 || resp.Data["max_ttl"].(int64) != 3600 {
		t.Fatalf("unexpected ttls: %v/%v", resp.Data["ttl"], resp.Data["max_ttl"])
	}

	resp, err = b.HandleRequest(ctx, &logical.Request{
		Operation: logical.ListOperation,
		Path:      "roles/",
		Storage:   s,
	})
	if err != nil || resp == nil {
		t.Fatalf("list roles: err=%v resp=%v", err, resp)
	}
	if keys := resp.Data["keys"].([]string); len(keys) != 1 || keys[0] != "decomm" {
		t.Fatalf("unexpected role list: %v", keys)
	}

	if _, err := b.HandleRequest(ctx, &logical.Request{
		Operation: logical.DeleteOperation,
		Path:      "roles/decomm",
		Storage:   s,
	}); err != nil {
		t.Fatalf("delete role: %v", err)
	}
	role, err := b.getRole(ctx, s, "decomm")
	if err != nil || role != nil {
		t.Fatalf("expected role gone after delete: role=%v err=%v", role, err)
	}
}

func TestRole_Validation(t *testing.T) {
	valid := map[string]interface{}{
		"operations":        "deactivate",
		"backends":          "pdb-a",
		"certname_patterns": "*",
		"ttl":               "5m",
	}
	with := func(kv ...interface{}) map[string]interface{} {
		out := map[string]interface{}{}
		for k, v := range valid {
			out[k] = v
		}
		for i := 0; i < len(kv); i += 2 {
			if kv[i+1] == nil {
				delete(out, kv[i].(string))
			} else {
				out[kv[i].(string)] = kv[i+1]
			}
		}
		return out
	}

	cases := []struct {
		name    string
		data    map[string]interface{}
		wantErr string
	}{
		{"unknown operation", with("operations", "deactivate,purge"), `unknown operation "purge"`},
		{"missing operations", with("operations", nil), "operations must be a non-empty"},
		{"empty operations", with("operations", ""), "operations must"},
		{"missing backends", with("backends", nil), "backends must be a non-empty"},
		{"missing patterns", with("certname_patterns", nil), "certname_patterns must be a non-empty"},
		{"slash in pattern", with("certname_patterns", "a/b"), "may only contain"},
		{"space in pattern", with("certname_patterns", "web 1.example.com"), "may only contain"},
		{"at in pattern", with("certname_patterns", "web@example.com"), "may only contain"},
		{"missing ttl", with("ttl", nil), "ttl is required"},
		{"zero ttl", with("ttl", "0"), "ttl is required"},
		{"ttl below minimum", with("ttl", "1s"), "ttl must be at least 2s"},
		{"ttl above max_token_ttl", with("ttl", "25h"), "max_token_ttl"},
		{"max_ttl above max_token_ttl", with("max_ttl", "48h"), "max_token_ttl"},
		{"bad glob", with("certname_patterns", "web[.example.com"), "not a valid glob"},
		{"control char label", with("label", "a\nb"), "no control characters"},
		{"long label", with("label", strings.Repeat("x", maxLabelLength+1)), "at most 256 bytes"},
		{"ttl above max_ttl", with("ttl", "2h", "max_ttl", "1h"), "ttl must not be greater than max_ttl"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b, s := getTestBackend(t)
			resp := writeRole(t, b, s, logical.CreateOperation, "r", tc.data)
			if resp == nil || !resp.IsError() {
				t.Fatalf("expected an error response, got %v", resp)
			}
			if got := resp.Data["error"].(string); !strings.Contains(got, tc.wantErr) {
				t.Fatalf("want error containing %q, got %q", tc.wantErr, got)
			}
		})
	}
}

func TestRole_CleanOperationsRejectBroadPatterns(t *testing.T) {
	broad := []string{"*", "?*", "*.*", "[!.]*", "*.com", "*example.com", "web*", "*.example.*"}
	for _, p := range broad {
		t.Run(p, func(t *testing.T) {
			b, s := getTestBackend(t)
			resp := writeRole(t, b, s, logical.CreateOperation, "clean", map[string]interface{}{
				"operations":        "ca-clean",
				"backends":          "pdb-a",
				"certname_patterns": p,
				"ttl":               "5m",
			})
			if resp == nil || !resp.IsError() || !strings.Contains(resp.Data["error"].(string), "too broad") {
				t.Fatalf("expected %q to be refused for ca-clean, got %v", p, resp)
			}
		})
	}

	narrow := []string{"*.ci.example.com", "web*.example.com", "web1.example.com", "[a-c]*.example.com", "web?.EXAMPLE.com"}
	for _, p := range narrow {
		t.Run(p, func(t *testing.T) {
			b, s := getTestBackend(t)
			resp := writeRole(t, b, s, logical.CreateOperation, "clean", map[string]interface{}{
				"operations":        "clean,deactivate",
				"backends":          "pdb-a",
				"certname_patterns": p,
				"ttl":               "5m",
			})
			if resp != nil && resp.IsError() {
				t.Fatalf("expected %q to be accepted for clean, got %v", p, resp)
			}
		})
	}
}

func TestRole_UpdateRevalidatesMergedRole(t *testing.T) {
	b, s := getTestBackend(t)
	createRole(t, b, s, "r", map[string]interface{}{
		"operations":        "deactivate",
		"backends":          "pdb-a",
		"certname_patterns": "*",
		"ttl":               "15m",
	})

	resp := writeRole(t, b, s, logical.UpdateOperation, "r", map[string]interface{}{"operations": "deactivate,clean"})
	if resp == nil || !resp.IsError() {
		t.Fatalf("expected adding clean to an all-covering role to be refused, got %v", resp)
	}

	resp = writeRole(t, b, s, logical.UpdateOperation, "r", map[string]interface{}{"backends": "pdb-b"})
	if resp != nil && resp.IsError() {
		t.Fatalf("partial update: %v", resp)
	}
	role, err := b.getRole(context.Background(), s, "r")
	if err != nil {
		t.Fatalf("getRole: %v", err)
	}
	if strings.Join(role.Operations, ",") != "deactivate" || strings.Join(role.Backends, ",") != "pdb-b" || role.TTL.Minutes() != 15 {
		t.Fatalf("unexpected role after partial update: %+v", role)
	}
}

func TestRole_TTLBoundByConfiguredMaxTokenTTL(t *testing.T) {
	b, s := getTestBackend(t)
	resp, err := b.HandleRequest(context.Background(), &logical.Request{
		Operation: logical.CreateOperation,
		Path:      "config",
		Storage:   s,
		Data: map[string]interface{}{
			"base_url":      "https://pdbmux.example.com",
			"admin_token":   "x",
			"max_token_ttl": "1h",
		},
	})
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("write config: err=%v resp=%v", err, resp)
	}

	data := map[string]interface{}{
		"operations": "deactivate", "backends": "pdb-a", "certname_patterns": "*", "ttl": "2h",
	}
	resp = writeRole(t, b, s, logical.CreateOperation, "r", data)
	if resp == nil || !resp.IsError() || !strings.Contains(resp.Data["error"].(string), "max_token_ttl (1h0m0s)") {
		t.Fatalf("expected ttl above the configured max_token_ttl refused, got %v", resp)
	}

	data["ttl"] = "1h"
	if resp := writeRole(t, b, s, logical.CreateOperation, "r", data); resp != nil && resp.IsError() {
		t.Fatalf("expected ttl equal to max_token_ttl accepted, got %v", resp)
	}
}
