package pdbmux

import (
	"context"
	"errors"
	"time"

	"github.com/hashicorp/vault/sdk/framework"
	"github.com/hashicorp/vault/sdk/logical"
)

const (
	configStoragePath = "config"
	// defaultMaxTokenTTL mirrors pdbmux's own max_token_ttl default.
	defaultMaxTokenTTL = 24 * time.Hour
)

type pdbmuxConfig struct {
	BaseURL               string        `json:"base_url"`
	AdminToken            string        `json:"admin_token"`
	CACert                string        `json:"ca_cert"`
	RequestTimeoutSeconds int           `json:"request_timeout_seconds"`
	AllowInsecureHTTP     bool          `json:"allow_insecure_http"`
	MaxTokenTTL           time.Duration `json:"max_token_ttl"`
}

// maxTokenTTL is the configured cap, or pdbmux's default when unset (nil
// config included).
func (c *pdbmuxConfig) maxTokenTTL() time.Duration {
	if c == nil || c.MaxTokenTTL <= 0 {
		return defaultMaxTokenTTL
	}
	return c.MaxTokenTTL
}

func pathConfig(b *pdbmuxBackend) *framework.Path {
	return &framework.Path{
		Pattern: "config",
		DisplayAttrs: &framework.DisplayAttributes{
			OperationPrefix: "pdbmux",
			OperationSuffix: "config",
		},
		Fields: map[string]*framework.FieldSchema{
			"base_url": {
				Type:        framework.TypeString,
				Description: "Base URL of the pdbmux deployment, e.g. https://pdbmux.example.com.",
				Required:    true,
				DisplayAttrs: &framework.DisplayAttributes{
					Name: "Base URL",
				},
			},
			"admin_token": {
				Type:        framework.TypeString,
				Description: "pdbmux admin bearer token (PDBMUX_ADMIN_TOKEN) used to mint and revoke tokens.",
				Required:    true,
				DisplayAttrs: &framework.DisplayAttributes{
					Name:      "Admin Token",
					Sensitive: true,
				},
			},
			"ca_cert": {
				Type:        framework.TypeString,
				Description: "PEM-encoded CA certificate used to verify the pdbmux TLS certificate. Empty uses the system trust store.",
				DisplayAttrs: &framework.DisplayAttributes{
					Name: "CA Certificate (PEM)",
				},
			},
			"request_timeout_seconds": {
				Type:        framework.TypeInt,
				Description: "HTTP timeout in seconds for calls to the pdbmux admin API (default 30).",
				Default:     30,
			},
			"allow_insecure_http": {
				Type:        framework.TypeBool,
				Description: "Permit an http:// base_url. The admin token and minted tokens then cross the network in clear text.",
				Default:     false,
			},
			"max_token_ttl": {
				Type:        framework.TypeDurationSecond,
				Description: "pdbmux's max_token_ttl. Role ttl/max_ttl above it are refused and minted TTLs are clamped to it (default 24h).",
				Default:     int(defaultMaxTokenTTL / time.Second),
			},
		},
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.ReadOperation: &framework.PathOperation{
				Callback: b.pathConfigRead,
			},
			logical.CreateOperation: &framework.PathOperation{
				Callback: b.pathConfigWrite,
			},
			logical.UpdateOperation: &framework.PathOperation{
				Callback: b.pathConfigWrite,
			},
			logical.DeleteOperation: &framework.PathOperation{
				Callback: b.pathConfigDelete,
			},
		},
		ExistenceCheck:  b.pathConfigExistenceCheck,
		HelpSynopsis:    "Configure the connection to the pdbmux admin API.",
		HelpDescription: "Configure the base URL, admin token, and optional CA certificate the backend uses to mint pdbmux tokens.",
	}
}

func (b *pdbmuxBackend) pathConfigExistenceCheck(ctx context.Context, req *logical.Request, _ *framework.FieldData) (bool, error) {
	config, err := getConfig(ctx, req.Storage)
	if err != nil {
		return false, err
	}
	return config != nil, nil
}

func (b *pdbmuxBackend) pathConfigRead(ctx context.Context, req *logical.Request, _ *framework.FieldData) (*logical.Response, error) {
	config, err := getConfig(ctx, req.Storage)
	if err != nil {
		return nil, err
	}
	if config == nil {
		return nil, nil
	}

	// The admin token is deliberately not returned.
	return &logical.Response{
		Data: map[string]interface{}{
			"base_url":                config.BaseURL,
			"ca_cert":                 config.CACert,
			"request_timeout_seconds": config.RequestTimeoutSeconds,
			"allow_insecure_http":     config.AllowInsecureHTTP,
			"max_token_ttl":           int64(config.maxTokenTTL() / time.Second),
		},
	}, nil
}

func (b *pdbmuxBackend) pathConfigWrite(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	config, err := getConfig(ctx, req.Storage)
	if err != nil {
		return nil, err
	}
	if config == nil {
		if req.Operation == logical.UpdateOperation {
			return nil, errors.New("config not found during update operation")
		}
		config = &pdbmuxConfig{}
	}

	if v, ok := data.GetOk("base_url"); ok {
		config.BaseURL = v.(string)
	}
	if v, ok := data.GetOk("admin_token"); ok {
		config.AdminToken = v.(string)
	}
	if v, ok := data.GetOk("ca_cert"); ok {
		config.CACert = v.(string)
	}
	if v, ok := data.GetOk("request_timeout_seconds"); ok {
		config.RequestTimeoutSeconds = v.(int)
	} else if req.Operation == logical.CreateOperation {
		config.RequestTimeoutSeconds = data.Get("request_timeout_seconds").(int)
	}

	if v, ok := data.GetOk("allow_insecure_http"); ok {
		config.AllowInsecureHTTP = v.(bool)
	}
	if v, ok := data.GetOk("max_token_ttl"); ok {
		config.MaxTokenTTL = time.Duration(v.(int)) * time.Second
		if config.MaxTokenTTL < minTokenTTL {
			return logical.ErrorResponse("max_token_ttl must be at least %s", minTokenTTL), nil
		}
	} else if config.MaxTokenTTL <= 0 {
		config.MaxTokenTTL = defaultMaxTokenTTL
	}

	if _, err := newClient(config); err != nil {
		return logical.ErrorResponse(err.Error()), nil
	}

	entry, err := logical.StorageEntryJSON(configStoragePath, config)
	if err != nil {
		return nil, err
	}
	if err := req.Storage.Put(ctx, entry); err != nil {
		return nil, err
	}

	b.reset()

	return nil, nil
}

func (b *pdbmuxBackend) pathConfigDelete(ctx context.Context, req *logical.Request, _ *framework.FieldData) (*logical.Response, error) {
	if err := req.Storage.Delete(ctx, configStoragePath); err != nil {
		return nil, err
	}
	b.reset()
	return nil, nil
}

func getConfig(ctx context.Context, s logical.Storage) (*pdbmuxConfig, error) {
	entry, err := s.Get(ctx, configStoragePath)
	if err != nil {
		return nil, err
	}
	if entry == nil {
		return nil, nil
	}

	config := &pdbmuxConfig{}
	if err := entry.DecodeJSON(config); err != nil {
		return nil, err
	}
	return config, nil
}
