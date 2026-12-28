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

	// pdbmux already refuses an expired token; skipping the call lets the lease
	// clear even when pdbmux or the config is gone.
	if tokenExpired(req.Secret) {
		return nil, nil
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

// tokenRenew refuses: leases are issued non-renewable, so Vault should never
// call this, but a renewal must not outlive the token's fixed pdbmux expiry.
func (b *pdbmuxBackend) tokenRenew(_ context.Context, _ *logical.Request, _ *framework.FieldData) (*logical.Response, error) {
	return logical.ErrorResponse("pdbmux tokens are not renewable; read creds again"), logical.ErrInvalidRequest
}

// tokenExpired reports whether the token's recorded pdbmux expiry has passed.
func tokenExpired(secret *logical.Secret) bool {
	raw, ok := secret.InternalData["expires_at"].(string)
	if !ok {
		return false
	}
	expiresAt, err := time.Parse(time.RFC3339, raw)
	return err == nil && !time.Now().Before(expiresAt)
}
