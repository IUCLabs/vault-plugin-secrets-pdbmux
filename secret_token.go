package pdbmux

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/hashicorp/vault/sdk/framework"
	"github.com/hashicorp/vault/sdk/logical"
)

const pdbmuxTokenType = "pdbmux_token"

func (b *pdbmuxBackend) pdbmuxToken() *framework.Secret {
	return &framework.Secret{
		Type: pdbmuxTokenType,
		Fields: map[string]*framework.FieldSchema{
			"token": {
				Type:        framework.TypeString,
				Description: "The pdbmux bearer token.",
			},
			"id": {
				Type:        framework.TypeString,
				Description: "The pdbmux token id (used for revocation).",
			},
		},
		Revoke: b.tokenRevoke,
		Renew:  b.tokenRenew,
	}
}

func (b *pdbmuxBackend) tokenRevoke(ctx context.Context, req *logical.Request, _ *framework.FieldData) (*logical.Response, error) {
	rawID, ok := req.Secret.InternalData["id"]
	if !ok {
		return nil, errors.New("secret is missing internal id data")
	}
	id, ok := rawID.(string)
	if !ok {
		return nil, errors.New("secret internal id data is not a string")
	}

	client, err := b.getClient(ctx, req.Storage)
	if err != nil {
		return nil, err
	}

	if err := client.RevokeToken(ctx, id); err != nil {
		return nil, fmt.Errorf("revoking pdbmux token: %w", err)
	}
	return nil, nil
}

// tokenRenew honours the role max_ttl but never extends the lease past the
// token's fixed pdbmux expiry.
func (b *pdbmuxBackend) tokenRenew(ctx context.Context, req *logical.Request, _ *framework.FieldData) (*logical.Response, error) {
	resp := &logical.Response{Secret: req.Secret}

	rawRole, ok := req.Secret.InternalData["role"]
	if !ok {
		return nil, errors.New("secret is missing internal role data")
	}
	roleName, ok := rawRole.(string)
	if !ok {
		return nil, errors.New("secret internal role data is not a string")
	}

	role, err := b.getRole(ctx, req.Storage, roleName)
	if err != nil {
		return nil, err
	}
	if role == nil {
		return nil, fmt.Errorf("role %q no longer exists; cannot renew", roleName)
	}

	remaining := time.Duration(-1)
	if rawExp, ok := req.Secret.InternalData["expires_at"].(string); ok {
		if expiresAt, err := time.Parse(time.RFC3339, rawExp); err == nil {
			remaining = time.Until(expiresAt)
		}
	}

	if remaining <= 0 {
		resp.Secret.TTL = 0
		return resp, nil
	}

	ttl := role.TTL
	if ttl <= 0 {
		ttl = req.Secret.TTL
	}
	if ttl <= 0 || ttl > remaining {
		ttl = remaining
	}
	resp.Secret.TTL = ttl
	if role.MaxTTL > 0 {
		resp.Secret.MaxTTL = role.MaxTTL
	}

	return resp, nil
}
