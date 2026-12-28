# roles

A role constrains the tokens minted from `creds/<name>`: which node operations
they may perform, on which pdbmux backends and certnames, and how long their
leases last.

The examples assume the engine is mounted at `pdbmux/`.

| Method   | Path                 |
| -------- | -------------------- |
| `POST`   | `pdbmux/roles/:name` |
| `GET`    | `pdbmux/roles/:name` |
| `LIST`   | `pdbmux/roles`       |
| `DELETE` | `pdbmux/roles/:name` |

## Create or update a role

On update, omitted fields keep their stored value; the merged role is
validated again.

### Parameters

| Name                | Type     | Required | Description |
| ------------------- | -------- | -------- | ----------- |
| `name`              | string   | yes      | Role name (part of the URL, lower-cased). |
| `operations`        | list     | yes      | Comma-separated, non-empty subset of `deactivate`, `delete`, `ca-clean`, `clean`. |
| `backends`          | list     | yes      | Comma-separated, non-empty list of pdbmux backend names. pdbmux refuses names it does not have configured at mint. |
| `certname_patterns` | list     | yes      | Comma-separated, non-empty list of certname globs (`path.Match` syntax). Lower-cased on write, then limited to `a-z 0-9 . _ -` and the glob characters `* ? [ ] \ ! ^`. |
| `label`             | string   | no       | Default label recorded on minted tokens (at most 256 bytes, no control characters). Empty generates `vault-<role>-<random>`. |
| `ttl`               | duration | yes      | Token lifetime and lease TTL, sent to pdbmux as `ttl_seconds`. Must be at least `2s` and at most the config's `max_token_ttl`. |
| `max_ttl`           | duration | no       | Upper bound on `ttl`. Must not be lower than `ttl` or above the config's `max_token_ttl`. |

Unknown operations, empty lists and malformed globs are rejected when the role
is written. When `operations` includes `ca-clean` or `clean`, every pattern
must be a literal certname or end in a literal domain of at least two labels
after its last wildcard (`*.ci.example.com`, `web*.example.com`); `*`, `*.*`,
`*.com` and the like are refused, matching pdbmux's own check.

pdbmux refuses `ttl_seconds` above its `max_token_ttl` (default `24h`), so
`ttl` and `max_ttl` are checked on write against the config's `max_token_ttl`
(`24h` when unset or when no config is written yet). If `max_token_ttl` is
later lowered, mints clamp `ttl` to it. The mount's max lease TTL also clamps
`ttl`; a mint whose clamped `ttl` falls below `2s` is refused before pdbmux is
called.

### Examples

```sh
# Deactivate anything, from one backend
vault write pdbmux/roles/deactivate \
  operations="deactivate" backends="pdb-a" certname_patterns="*" ttl=15m

# Full decommission of CI hosts
vault write pdbmux/roles/decomm-ci \
  operations="deactivate,delete,ca-clean,clean" \
  backends="pdb-a,pdb-b" \
  certname_patterns="*.ci.example.com" \
  ttl=15m max_ttl=1h
```

## Read a role

`ttl` and `max_ttl` are returned in seconds.

```sh
$ vault read pdbmux/roles/decomm-ci
Key                  Value
---                  -----
backends             [pdb-a pdb-b]
certname_patterns    [*.ci.example.com]
label                n/a
max_ttl              3600
operations           [ca-clean clean deactivate delete]
ttl                  900
```

## List roles

```sh
$ vault list pdbmux/roles
Keys
----
deactivate
decomm-ci
```

## Delete a role

```sh
vault delete pdbmux/roles/decomm-ci
```

Tokens already minted from the role stay valid until their lease ends.
