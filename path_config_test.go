package pdbmux

import (
	"context"
	"slices"
	"testing"

	"github.com/hashicorp/vault/sdk/logical"
)

func TestConfig_WriteReadDelete(t *testing.T) {
	b, s := getTestBackend(t)
	ctx := context.Background()

	resp, err := b.HandleRequest(ctx, &logical.Request{
		Operation: logical.CreateOperation,
		Path:      "config",
		Storage:   s,
		Data: map[string]interface{}{
			"base_url":                "https://pdbmux.example.com",
			"admin_token":             "pdbmux-admin-secret",
			"ca_cert":                 "",
			"request_timeout_seconds": 15,
		},
	})
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("write config: err=%v resp=%v", err, resp)
	}

	// Read must not leak the admin token.
	resp, err = b.HandleRequest(ctx, &logical.Request{
		Operation: logical.ReadOperation,
		Path:      "config",
		Storage:   s,
	})
	if err != nil || resp == nil {
		t.Fatalf("read config: err=%v resp=%v", err, resp)
	}
	if resp.Data["base_url"] != "https://pdbmux.example.com" {
		t.Fatalf("unexpected base_url: %v", resp.Data["base_url"])
	}
	if resp.Data["request_timeout_seconds"] != 15 {
		t.Fatalf("unexpected timeout: %v", resp.Data["request_timeout_seconds"])
	}
	if _, ok := resp.Data["admin_token"]; ok {
		t.Fatal("admin_token must not be returned on read")
	}

	if _, err := b.HandleRequest(ctx, &logical.Request{
		Operation: logical.DeleteOperation,
		Path:      "config",
		Storage:   s,
	}); err != nil {
		t.Fatalf("delete config: %v", err)
	}
	cfg, err := getConfig(ctx, s)
	if err != nil {
		t.Fatalf("getConfig: %v", err)
	}
	if cfg != nil {
		t.Fatal("expected config to be nil after delete")
	}
}

func TestConfig_RequiredFields(t *testing.T) {
	b, s := getTestBackend(t)
	ctx := context.Background()

	resp, err := b.HandleRequest(ctx, &logical.Request{
		Operation: logical.CreateOperation,
		Path:      "config",
		Storage:   s,
		Data:      map[string]interface{}{"base_url": "https://pdbmux.example.com"},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp == nil || !resp.IsError() {
		t.Fatal("expected an error response when admin_token is missing")
	}
}

func TestConfig_DefaultTimeout(t *testing.T) {
	b, s := getTestBackend(t)
	ctx := context.Background()

	writeTestConfig(t, b, s, "https://pdbmux.example.com", "pdbmux-admin-secret")

	cfg, err := getConfig(ctx, s)
	if err != nil {
		t.Fatalf("getConfig: %v", err)
	}
	if cfg.RequestTimeoutSeconds != 30 {
		t.Fatalf("expected default timeout 30, got %d", cfg.RequestTimeoutSeconds)
	}
}

func TestConfig_UpdateKeepsAdminTokenAndPersistsSealWrapped(t *testing.T) {
	b, s := getTestBackend(t)
	ctx := context.Background()
	writeTestConfig(t, b, s, "https://pdbmux.example.com", "pdbmux-admin-secret")

	resp, err := b.HandleRequest(ctx, &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      "config",
		Storage:   s,
		Data:      map[string]interface{}{"base_url": "https://pdbmux2.example.com"},
	})
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("update config: err=%v resp=%v", err, resp)
	}
	cfg, err := getConfig(ctx, s)
	if err != nil {
		t.Fatalf("getConfig: %v", err)
	}
	if cfg.BaseURL != "https://pdbmux2.example.com" || cfg.AdminToken != "pdbmux-admin-secret" {
		t.Fatalf("unexpected config after partial update: %+v", cfg)
	}
	if !slices.Contains(b.PathsSpecial.SealWrapStorage, configStoragePath) {
		t.Fatal("expected the config path to be seal-wrapped")
	}
}
