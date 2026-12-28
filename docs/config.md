# config

The `config` path holds the connection to pdbmux's admin API. The engine
uses it to mint (`POST /api/admin/tokens`) and revoke
(`DELETE /api/admin/tokens/{id}`) tokens. The stored config is seal-wrapped.

The examples assume the engine is mounted at `pdbmux/`.

| Method   | Path            |
| -------- | --------------- |
| `POST`   | `pdbmux/config` |
| `GET`    | `pdbmux/config` |
| `DELETE` | `pdbmux/config` |

## Write config

Creates or updates the config. On update, omitted fields keep their stored
value.

### Parameters

| Name                      | Type   | Required | Default | Description                                                                 |
| ------------------------- | ------ | -------- | ------- | --------------------------------------------------------------------------- |
| `base_url`                | string | on first write |         | Base URL of the pdbmux deployment, e.g. `https://pdbmux.example.com`. Must be `https://` with a host; `http://` only with `allow_insecure_http`. |
| `admin_token`             | string | on first write |         | pdbmux admin bearer token. Write-only: never returned on read.            |
| `ca_cert`                 | string | no       | `""`    | PEM CA certificate used to verify pdbmux's TLS certificate. Empty uses the system trust store. |
| `request_timeout_seconds` | int    | no       | `30`    | HTTP timeout, in seconds, for admin API calls.                              |
| `allow_insecure_http`     | bool   | no       | `false` | Permit an `http://` `base_url`. The admin token and minted tokens then cross the network in clear text. |
| `max_token_ttl`           | duration | no     | `24h`   | pdbmux's own `max_token_ttl`. Role `ttl`/`max_ttl` above it are refused, and minted TTLs are clamped to it. Set it to match pdbmux. Must be at least `2s`. |

The write is refused, and nothing is stored, when `base_url` is not a valid
`https://` URL with a host (or `http://` without `allow_insecure_http=true`),
`ca_cert` is not a valid PEM bundle, or `max_token_ttl` is below `2s`.

### Example

```sh
vault write pdbmux/config \
  base_url=https://pdbmux.example.com \
  admin_token="$PDBMUX_ADMIN_TOKEN" \
  ca_cert=@ca.pem \
  request_timeout_seconds=15
```

## Read config

Returns everything except `admin_token`.

```sh
$ vault read pdbmux/config
Key                        Value
---                        -----
base_url                   https://pdbmux.example.com
ca_cert                    -----BEGIN CERTIFICATE-----...
request_timeout_seconds    15
allow_insecure_http        false
max_token_ttl              86400
```

`max_token_ttl` is returned in seconds.

## Delete config

```sh
vault delete pdbmux/config
```

Existing leases cannot be revoked in pdbmux until a config is written again.
