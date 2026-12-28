package pdbmux

import (
	"context"
	"strings"
	"sync"

	goversion "github.com/hashicorp/go-version"
	"github.com/hashicorp/vault/sdk/framework"
	"github.com/hashicorp/vault/sdk/logical"
)

type pdbmuxBackend struct {
	*framework.Backend

	lock   sync.RWMutex
	client *pdbmuxClient
}

// Factory returns a configured pdbmux secrets backend that reports no version.
func Factory(ctx context.Context, conf *logical.BackendConfig) (logical.Backend, error) {
	return NewFactory("")(ctx, conf)
}

// NewFactory returns a Factory whose backend self-reports version to Vault.
// Vault adopts a self-reported version on unversioned registration and refuses
// one that is not semver, so anything else (e.g. "dev") is reported as empty.
func NewFactory(version string) logical.Factory {
	return func(ctx context.Context, conf *logical.BackendConfig) (logical.Backend, error) {
		b := backend(runningVersion(version))
		if err := b.Setup(ctx, conf); err != nil {
			return nil, err
		}
		return b, nil
	}
}

func runningVersion(v string) string {
	if v == "" {
		return ""
	}
	if _, err := goversion.NewSemver(v); err != nil {
		return ""
	}
	return v
}

func backend(version string) *pdbmuxBackend {
	b := &pdbmuxBackend{}

	b.Backend = &framework.Backend{
		Help:        strings.TrimSpace(backendHelp),
		BackendType: logical.TypeLogical,
		PathsSpecial: &logical.Paths{
			LocalStorage: []string{},
			SealWrapStorage: []string{
				configStoragePath,
			},
		},
		Paths: framework.PathAppend(
			[]*framework.Path{
				pathConfig(b),
				pathRole(b),
				pathRolesList(b),
				pathCredentials(b),
			},
		),
		Secrets: []*framework.Secret{
			b.pdbmuxToken(),
		},
		Invalidate:     b.invalidate,
		WALRollback:    nil,
		RunningVersion: version,
	}

	return b
}

func (b *pdbmuxBackend) reset() {
	b.lock.Lock()
	defer b.lock.Unlock()
	b.client = nil
}

func (b *pdbmuxBackend) invalidate(_ context.Context, key string) {
	if key == configStoragePath {
		b.reset()
	}
}

func (b *pdbmuxBackend) getClient(ctx context.Context, s logical.Storage) (*pdbmuxClient, error) {
	b.lock.RLock()
	if b.client != nil {
		defer b.lock.RUnlock()
		return b.client, nil
	}
	b.lock.RUnlock()

	b.lock.Lock()
	defer b.lock.Unlock()

	if b.client != nil {
		return b.client, nil
	}

	config, err := getConfig(ctx, s)
	if err != nil {
		return nil, err
	}
	if config == nil {
		return nil, errBackendNotConfigured
	}

	client, err := newClient(config)
	if err != nil {
		return nil, err
	}
	b.client = client
	return b.client, nil
}

const backendHelp = `
The pdbmux secrets backend mints short-lived pdbmux bearer tokens by calling
pdbmux's admin API. Each token is scoped to a set of node operations
(deactivate, delete, ca-clean, clean), PuppetDB backends and certname globs,
and is bound to a Vault lease: revoking the lease revokes the token in pdbmux.

After mounting this backend, configure it with the pdbmux connection details
using the "config" path, then define one or more roles that constrain the
scope and TTLs of issued tokens. Reading "creds/<role>" mints a new token
whose lifetime Vault manages.
`
