# vault-plugin-secrets-pdbmux

A HashiCorp Vault / OpenBao secrets engine that mints short-lived **pdbmux
tokens** for node write operations (deactivate, delete, ca-clean, clean).

[pdbmux](https://github.com/IUCLabs/pdbmux) gates its `/pdbmux/v1/*` write
operations behind bearer tokens minted through a bearer-gated admin API. This
engine calls that API to mint a token per request, scoped to a set of
operations, PuppetDB backends and certname globs, and binds each token to a
Vault lease: revoking the lease revokes the token in pdbmux.

The same binary runs on Vault and OpenBao; every command below works with
`bao` in place of `vault`.

To manage the engine's mount, config, and roles from Terraform, use
[terraform-provider-vault-secrets-pdbmux](https://github.com/IUCLabs/terraform-provider-vault-secrets-pdbmux).

## Requirements

- Vault or OpenBao with external plugin support (built against Vault SDK
  v0.14.0; no other versions are tested in this repo)
- A pdbmux instance with authenticated operations enabled (`database_url`, `token_pepper`, `admin_token`) and its admin bearer token
- pdbmux from the first release containing
  [IUCLabs/pdbmux#3](https://github.com/IUCLabs/pdbmux/pull/3) (auth
  hardening; not released yet), whose mint validation (certname patterns, subject, label,
  ttl) the role checks in this engine match
- Go 1.25+ to build from source

## Installation

Release assets download through artifactapi's GitHub proxy, which serves
`https://artifactapi.k8s.syd1.au.unkin.net/api/v1/remote/github/IUCLabs/vault-plugin-secrets-pdbmux/releases/download/<tag>/<file>`.
Each method below ends with `SHA256` set for [registration](#register-and-enable).
With OpenBao, use `bao` in place of `vault`.

```sh
TAG=vX.Y.Z  # the release to install
V=${TAG#v}
BASE=https://artifactapi.k8s.syd1.au.unkin.net/api/v1/remote/github/IUCLabs/vault-plugin-secrets-pdbmux/releases/download/$TAG
```

### RPM

Install the Vault RPM or the OpenBao RPM, not both. Set the server's
`plugin_directory` to the directory the RPM installs into.

Vault: installs `/usr/libexec/vault-plugins/vault-plugin-secrets-pdbmux`.

```sh
dnf install vault-plugin-secrets-pdbmux  # from artifactapi rpm-internal, or from the release:
dnf install "$BASE/vault-plugin-secrets-pdbmux-$V-1.x86_64.rpm"

SHA256=$(sha256sum /usr/libexec/vault-plugins/vault-plugin-secrets-pdbmux | cut -d' ' -f1)
```

OpenBao: installs `/usr/libexec/openbao-plugins/vault-plugin-secrets-pdbmux`.

```sh
dnf install openbao-plugin-secrets-pdbmux  # from artifactapi rpm-internal, or from the release:
dnf install "$BASE/openbao-plugin-secrets-pdbmux-$V-1.x86_64.rpm"

SHA256=$(sha256sum /usr/libexec/openbao-plugins/vault-plugin-secrets-pdbmux | cut -d' ' -f1)
```

### Released binary

`vault-plugin-secrets-pdbmux_<version>_SHA256SUMS` lists the binary and the RPMs.

```sh
curl -fLO "$BASE/vault-plugin-secrets-pdbmux_${V}_linux_amd64"
curl -fLO "$BASE/vault-plugin-secrets-pdbmux_${V}_SHA256SUMS"
sha256sum --check --ignore-missing "vault-plugin-secrets-pdbmux_${V}_SHA256SUMS"

install -m 0755 "vault-plugin-secrets-pdbmux_${V}_linux_amd64" <plugin_directory>/vault-plugin-secrets-pdbmux
SHA256=$(sha256sum <plugin_directory>/vault-plugin-secrets-pdbmux | cut -d' ' -f1)
```

### Kubernetes image volume

`ghcr.io/iuclabs/vault-plugin-secrets-pdbmux:<tag>` is a `FROM scratch` image holding only
`/vault-plugin-secrets-pdbmux`. Mount it read-only into the Vault/OpenBao container with an
[image volume](https://kubernetes.io/docs/concepts/storage/volumes/#image):
Image volumes are beta from Kubernetes 1.33 but off by default (enable the
`ImageVolume` feature gate), on by default from 1.35, and GA in 1.36. Vault and OpenBao only run a binary that sits directly in
`plugin_directory`, not in a subdirectory, so mount the file itself with
`subPath`, which on image volumes needs 1.33+.

```yaml
spec:
  containers:
    - name: vault
      volumeMounts:
        - name: plugin-pdbmux
          mountPath: /vault/plugins/vault-plugin-secrets-pdbmux  # <plugin_directory>/vault-plugin-secrets-pdbmux
          subPath: vault-plugin-secrets-pdbmux
          readOnly: true
  volumes:
    - name: plugin-pdbmux
      image:
        reference: ghcr.io/iuclabs/vault-plugin-secrets-pdbmux:vX.Y.Z
        pullPolicy: IfNotPresent
```

The image holds the released binary, so its sha256 is the `linux_amd64` line
of `SHA256SUMS`:

```sh
SHA256=$(curl -fsSL "$BASE/vault-plugin-secrets-pdbmux_${V}_SHA256SUMS" | awk '/_linux_amd64$/ {print $1}')
```

### From source

```sh
VERSION=$TAG make build  # writes ./dist/vault-plugin-secrets-pdbmux
```

Copy it into `plugin_directory` and take `SHA256` from `sha256sum` as above.
Register it with the version the binary reports: build with `VERSION=$TAG`
and register with `-version="$TAG"`. Without `VERSION`, `make build` stamps
`git describe` output, which the plugin reports only when it is a full
`X.Y.Z` version.

### Register and enable

Register with an explicit version. The plugin reports its release version to
Vault, so an unversioned `vault plugin register` adopts that version anyway and
the mount pins to it; register versioned from the start so upgrades stay
explicit.

```sh
vault plugin register -sha256="$SHA256" -version="$TAG" secret vault-plugin-secrets-pdbmux
vault secrets enable -path=pdbmux vault-plugin-secrets-pdbmux
```

To upgrade, install the new binary, register it under its own version, move
the mount to that version, then reload:

```sh
vault plugin register -sha256="$SHA256" -version="$TAG" secret vault-plugin-secrets-pdbmux
vault secrets tune -plugin-version="$TAG" pdbmux
vault write sys/plugins/reload/backend plugin=vault-plugin-secrets-pdbmux scope=global
```

`scope=global` reloads the plugin on every node of an HA or integrated-storage
(raft) cluster; without it only the node that receives the request reloads.

Registering a new sha256 without `-version` and reloading does not upgrade a
mount pinned to a version: it keeps running the old registration. An RPM
upgrade replaces the binary in place, so the old registration's sha256 no
longer matches the file on disk and the reload fails until the new binary is
registered with `-version` and the mount tuned to it, as above.

[terraform-vault](https://github.com/IUCLabs/terraform-vault) has no pdbmux
support yet. To manage the engine there, add a pdbmux entry to its plugin
catalog YAML under `config/plugins` (with `version` and `sha256`, so the
plugin registers versioned and the mount pins to it) and a mount for it; a
release bump is then a change to `version` and `sha256` there.

## Configuration

Point the engine at pdbmux's admin API:

```sh
vault write pdbmux/config \
  base_url=https://pdbmux.example.com \
  admin_token="$PDBMUX_ADMIN_TOKEN"
```

`admin_token` is never returned on read. `base_url` must be `https://`
(`http://` needs `allow_insecure_http=true`). Add `ca_cert=@ca.pem` if pdbmux's
TLS certificate is not signed by a CA in the system trust store. Set
`max_token_ttl` to match pdbmux's own `max_token_ttl` if it is not the default
`24h`.

## Usage

Create a role that limits what a token may do, where, and for how long:

```sh
vault write pdbmux/roles/decomm \
  operations="deactivate,delete,ca-clean,clean" \
  backends="pdb-a" \
  certname_patterns="*.example.com" \
  ttl=15m max_ttl=1h
```

Mint a token:

```sh
$ vault read pdbmux/creds/decomm
Key                  Value
---                  -----
lease_id             pdbmux/creds/decomm/AbC...
lease_duration       14m59s
lease_renewable      false
backends             [pdb-a]
certname_patterns    [*.example.com]
expires_at           2026-01-01T12:15:00Z
id                   6f1c...
label                vault-decomm-1a2b3c4d
operations           [ca-clean clean deactivate delete]
subject              vault:pdbmux:decomm:oidc-alice
token                pdbm_...
```

Revoke it early:

```sh
vault lease revoke pdbmux/creds/decomm/AbC...
```

Every role needs a `ttl` of at least `2s` and at most the config's `max_token_ttl` (default
`24h`, matching pdbmux). Leases are not renewable: the token's pdbmux expiry
is fixed at mint, so read `creds/<role>` again for longer access.

## Documentation

Full path reference, with every parameter:

- [`config`](docs/config.md) – connection to pdbmux
- [`roles`](docs/roles.md) – token scope and TTLs
- [`creds`](docs/creds.md) – minting, renewal, and revocation

## Development

```sh
make build   # build into ./dist
make test    # unit tests
make lint    # go vet
```

## License

[MIT](LICENSE)
