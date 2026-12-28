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
		// No Renew: the framework then issues leases non-renewable and refuses
		// renewal, as pdbmux never extends a token's expiry.
		Revoke: b.tokenRevoke,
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

// revokeGrace covers clock skew between Vault and pdbmux.
const revokeGrace = 5 * time.Second

// tokenExpired reports whether every recorded expiry, Vault's and pdbmux's
// own, passed at least revokeGrace ago. Without a parseable expiry it reports
// false so pdbmux is always called.
func tokenExpired(secret *logical.Secret) bool {
	var latest time.Time
	for _, key := range []string{"expires_at", "pdbmux_expires_at"} {
		raw, ok := secret.InternalData[key].(string)
		if !ok {
			continue
		}
		t, err := time.Parse(time.RFC3339Nano, raw)
		if err != nil {
			return false
		}
		if t.After(latest) {
			latest = t
		}
	}
	return !latest.IsZero() && !time.Now().Before(latest.Add(revokeGrace))
}
