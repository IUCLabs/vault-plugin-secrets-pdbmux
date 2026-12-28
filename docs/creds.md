# creds

Reading `creds/<name>` mints a new pdbmux token for the named role and wraps
it in a lease.

The examples assume the engine is mounted at `pdbmux/`.

| Method         | Path                 |
| -------------- | -------------------- |
| `GET` / `POST` | `pdbmux/creds/:name` |

## Mint a token

### Parameters

| Name    | Type   | Required | Description |
| ------- | ------ | -------- | ----------- |
| `name`  | string | yes      | Role to mint for (part of the URL). |
| `label` | string | no       | Label recorded on the token in pdbmux (`POST` only). Overrides the role's `label`; at most 256 bytes, no control characters. |

### Example

```sh
$ vault write pdbmux/creds/decomm-ci label="INC-1234"
Key                  Value
---                  -----
lease_id             pdbmux/creds/decomm-ci/AbC...
lease_duration       15m
lease_renewable      true
backends             [pdb-a pdb-b]
certname_patterns    [*.ci.example.com]
expires_at           2026-01-01T12:15:00Z
id                   6f1c...
label                INC-1234
operations           [ca-clean clean deactivate delete]
subject              vault:pdbmux:decomm-ci:oidc-alice
token                pdbm_...
```

### Response fields

| Field               | Description |
| ------------------- | ----------- |
| `token`             | The pdbmux token. Send it to `/pdbmux/v1/*` as `Authorization: Bearer <token>`. |
| `id`                | pdbmux's token id, used for revocation. |
| `subject`           | `vault:pdbmux:<role>:<display name>`; see below. |
| `label`             | The label recorded on the token. |
| `operations`        | Operations the token may perform (from the role). |
| `backends`          | Backends the token may act on (from the role). |
| `certname_patterns` | Certname globs the token may act on (from the role). |
| `expires_at`        | The token's fixed expiry in pdbmux (RFC 3339). |

### Subject

The subject is `vault:pdbmux:<role>`, followed by `:<display name>` when the
caller's Vault token has one. Characters outside `A-Z a-z 0-9 . _ - @` in the
display name become `_`, and the display name is truncated so the subject
stays within pdbmux's 256-byte limit. pdbmux logs the subject on every mint.

## Renewal

The token's expiry is fixed in pdbmux when it is minted, and pdbmux does not
extend issued tokens. Renewing the lease therefore never goes past
`expires_at`: the new TTL is capped at the time remaining, and an expired
token is not renewed. Mint a new token for longer access.

```sh
vault lease renew pdbmux/creds/decomm-ci/AbC...
```

## Revocation

Revoking the lease revokes the token in pdbmux
(`DELETE /api/admin/tokens/{id}`, idempotent):

```sh
vault lease revoke pdbmux/creds/decomm-ci/AbC...

# every token minted from one role
vault lease revoke -prefix pdbmux/creds/decomm-ci
```
