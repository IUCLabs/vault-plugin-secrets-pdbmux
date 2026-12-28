package pdbmux

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/hashicorp/go-uuid"
	"github.com/hashicorp/vault/sdk/framework"
	"github.com/hashicorp/vault/sdk/logical"
)

const (
	// subjectPrefix is required by pdbmux on every minted subject.
	subjectPrefix    = "vault:pdbmux:"
	maxSubjectLength = 256
)

func pathCredentials(b *pdbmuxBackend) *framework.Path {
	return &framework.Path{
		Pattern: "creds/" + framework.GenericNameRegex("name"),
		DisplayAttrs: &framework.DisplayAttributes{
			OperationPrefix: "pdbmux",
			OperationSuffix: "credentials",
		},
		Fields: map[string]*framework.FieldSchema{
			"name": {
				Type:        framework.TypeLowerCaseString,
				Description: "Name of the role to mint a token for.",
				Required:    true,
			},
			"label": {
				Type:        framework.TypeString,
				Description: "Label recorded on the minted token. Overrides the role's label.",
			},
		},
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.ReadOperation: &framework.PathOperation{
				Callback: b.pathCredentialsRead,
			},
			logical.UpdateOperation: &framework.PathOperation{
				Callback: b.pathCredentialsRead,
			},
		},
		HelpSynopsis:    "Mint a pdbmux token from a role.",
		HelpDescription: "Reading this path mints a new pdbmux token scoped to the named role's operations, backends, certname patterns and TTL.",
	}
}

func (b *pdbmuxBackend) pathCredentialsRead(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	roleName := data.Get("name").(string)

	role, err := b.getRole(ctx, req.Storage, roleName)
	if err != nil {
		return nil, err
	}
	if role == nil {
		return logical.ErrorResponse("role %q does not exist", roleName), nil
	}

	label := role.Label
	if v, ok := data.GetOk("label"); ok {
		label = v.(string)
	}
	if label, err = validateLabel(label); err != nil {
		return logical.ErrorResponse(err.Error()), nil
	}

	subject, err := buildSubject(roleName, req.DisplayName)
	if err != nil {
		return logical.ErrorResponse(err.Error()), nil
	}

	return b.mintToken(ctx, req, roleName, role, subject, label)
}

// buildSubject returns vault:pdbmux:<role>[:<display>], with the display name
// reduced to safe characters and truncated to keep the subject within
// pdbmux's limit.
func buildSubject(roleName, displayName string) (string, error) {
	subject := subjectPrefix + roleName
	if len(subject) > maxSubjectLength {
		return "", fmt.Errorf("role name is too long: subject must be at most %d bytes", maxSubjectLength)
	}
	display := sanitizeDisplayName(displayName)
	if room := maxSubjectLength - len(subject) - 1; display != "" && room > 0 {
		if len(display) > room {
			display = display[:room]
		}
		subject += ":" + display
	}
	return subject, nil
}

func sanitizeDisplayName(s string) string {
	mapped := strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
			return r
		case r == '.', r == '_', r == '-', r == '@':
			return r
		default:
			return '_'
		}
	}, s)
	return strings.Trim(mapped, "_")
}

func (b *pdbmuxBackend) mintToken(ctx context.Context, req *logical.Request, roleName string, role *pdbmuxRole, subject, label string) (*logical.Response, error) {
	client, err := b.getClient(ctx, req.Storage)
	if err != nil {
		return nil, err
	}

	ttl, maxTTL := b.resolveTTLs(role)
	if ttl < time.Second {
		return nil, fmt.Errorf("effective ttl %s is below pdbmux's 1s minimum", ttl)
	}

	if label == "" {
		suffix, err := uuid.GenerateUUID()
		if err != nil {
			return nil, fmt.Errorf("generating token label suffix: %w", err)
		}
		label = fmt.Sprintf("vault-%s-%s", roleName, suffix[:8])
	}

	minted, err := client.MintToken(ctx, mintTokenRequest{
		Subject:          subject,
		Operations:       role.Operations,
		Backends:         role.Backends,
		CertnamePatterns: role.CertnamePatterns,
		Label:            label,
		TTLSeconds:       int64(ttl / time.Second),
	})
	if err != nil {
		return nil, fmt.Errorf("minting pdbmux token: %w", err)
	}

	expiresAt := time.Now().Add(ttl)
	if minted.ExpiresAt != nil {
		expiresAt = *minted.ExpiresAt
	}

	internal := map[string]interface{}{
		"id":         minted.ID,
		"role":       roleName,
		"expires_at": expiresAt.Format(time.RFC3339),
	}
	external := map[string]interface{}{
		"token":             minted.Token,
		"id":                minted.ID,
		"subject":           subject,
		"label":             label,
		"operations":        role.Operations,
		"backends":          role.Backends,
		"certname_patterns": role.CertnamePatterns,
		"expires_at":        expiresAt.Format(time.RFC3339),
	}

	resp := b.Secret(pdbmuxTokenType).Response(external, internal)
	resp.Secret.TTL = ttl
	resp.Secret.MaxTTL = maxTTL
	resp.Secret.Renewable = true

	return resp, nil
}

// resolveTTLs clamps the role's TTL/MaxTTL against the mount and system limits.
func (b *pdbmuxBackend) resolveTTLs(role *pdbmuxRole) (ttl, maxTTL time.Duration) {
	sysMaxTTL := b.System().MaxLeaseTTL()

	maxTTL = role.MaxTTL
	if maxTTL <= 0 || maxTTL > sysMaxTTL {
		maxTTL = sysMaxTTL
	}

	ttl = role.TTL
	if ttl <= 0 {
		ttl = b.System().DefaultLeaseTTL()
	}
	if ttl > maxTTL {
		ttl = maxTTL
	}
	return ttl, maxTTL
}
