# Still Backend

Low-latency Go backend for **Still** — distraction-free, Instagram-DM-inspired private chat & calling.

## Features
- **Binary Protobuf over WebSockets** (`/v1/ws`, `permessage-deflate` disabled) + HTTP/2 REST API (`chi/v5`, `pgx/v5`, `go-redis/v9`)
- **Security**: Argon2id password hashing, Ed25519 JWT access tokens (`15 min`), rotating opaque refresh tokens with reuse-detection family revocation, RFC 6238 TOTP 2FA + single-use recovery codes, Redis Lua sliding-window rate limiting
- **E2EE-Ready**: Per-device ciphertext envelope storage & fan-out, atomic `FOR UPDATE SKIP LOCKED` prekey consumption, `GET /v1/conversations/{id}/devices` active device discovery
- **Messaging**: Monotonic per-conversation `seq` cursor delta sync (`GET /v1/conversations/{id}/messages` + WS `SyncReq`), idempotent `client_msg_id`, edits, unsends, reactions, typing, read receipts, online presence, 20 synced chat themes
- **Media**: Presigned HMAC upload/download URLs for encrypted attachment blobs (`local` dev driver or S3/R2 env config)
- **Calling**: WebRTC signaling relay over persistent WS, atomic Redis call-answer race protection, Coturn HMAC-SHA1 TURN credentials
- **Observability**: JSON `slog` logs, `/healthz`, `/readyz`, and Prometheus `/metrics` (`:9090`)

## Required Environment Variables (Production)

| Variable | Description |
| :--- | :--- |
| `STILL_DATABASE_URL` | PostgreSQL 17 connection string (migrations run automatically on startup) |
| `STILL_REDIS_ADDR` | Redis `host:port` (optional in degraded dev; recommended in prod) |
| `STILL_REDIS_PASSWORD` | Redis password (if enabled) |
| `STILL_PUBLIC_BASE_URL` | Public HTTPS URL of this server (used for signed media URLs) |
| `STILL_JWT_PRIVATE_KEY_B64` | Base64 of 32-byte Ed25519 seed (`openssl rand -base64 32`) |
| `STILL_TOTP_ENC_KEY_B64` | Base64 of 32-byte AES-256-GCM key (`openssl rand -base64 32`) |
| `STILL_BLOB_SIGNING_KEY_B64` | Base64 of 32-byte HMAC-SHA256 key (`openssl rand -base64 32`) |
| `STILL_TURN_SHARED_SECRET` | Shared secret matching Coturn `use-auth-secret` (`openssl rand -hex 24`) |
| `STILL_TURN_URLS` | Comma-separated STUN/TURN URLs (default `stun:stun.l.google.com:19302`) |
| `STILL_STORAGE_DRIVER` | `local` (default) or `s3` (Cloudflare R2 / AWS S3 / B2 / MinIO) |
| `STILL_LOCAL_BLOB_DIR` | Directory for encrypted blobs when `STILL_STORAGE_DRIVER=local` |
| `STILL_S3_ENDPOINT` | Required for `s3`, e.g. `https://<account-id>.r2.cloudflarestorage.com` |
| `STILL_S3_BUCKET` | Bucket name when `STILL_STORAGE_DRIVER=s3` |
| `STILL_S3_REGION` | Region (`auto` for Cloudflare R2) |
| `STILL_S3_ACCESS_KEY` | S3/R2 API access key ID |
| `STILL_S3_SECRET_KEY` | S3/R2 API secret access key |
| `MAILCORE_API_URL` | MailCore send endpoint (default `https://mail.still.publicvm.com/api/v1/send`) |
| `MAILCORE_API_KEY` | Scoped `mp_live_...` MailCore API key (**backend only**, never ship in app) |
| `MAILCORE_FROM` | Scoped sender alias (default `verify@still.publicvm.com`) |
| `OTP_HMAC_SECRET` | Random 64-hex secret for HMAC-SHA256 email OTP hashes |

*(For quick local testing only, set `STILL_DEV_MODE=true` to auto-generate ephemeral dev keys.)*

## Run Locally

```bash
go test -race -count=1 ./...
STILL_DEV_MODE=true \
STILL_DATABASE_URL="postgres://postgres:postgres@127.0.0.1:5432/still?sslmode=disable" \
STILL_REDIS_ADDR="127.0.0.1:6379" \
go run ./cmd/server
```

## Deploy with Docker (Render / Railway / Fly.io / VPS)

```bash
docker build -t still-backend .
docker run -p 8080:8080 -p 9090:9090 --env-file .env still-backend
```

## Coturn TURN Relay (Production Calling)

`internal/calls/service.go` issues Coturn `use-auth-secret` HMAC-SHA1 credentials (12 h TTL) using `STILL_TURN_SHARED_SECRET`.

Ready-to-use, SSRF-hardened Coturn config files live in `deploy/coturn/`:
- `deploy/coturn/turnserver.conf` (blocks RFC1918, loopback, link-local, metadata, and multicast peer IPs; no secrets stored in git)
- `deploy/coturn/docker-compose.coturn.yml` (`network_mode: host`, injects `--realm`, `--external-ip`, and `--static-auth-secret` from `.env`)

Required firewall ports on the VPS (OS firewall and cloud panel):
- `3478/udp` and `3478/tcp` (STUN/TURN listener)
- `49160:49260/udp` (media relay port range)

Set `STILL_TURN_URLS` on `still-api` to:
```text
stun:stun.l.google.com:19302,turn:<domain>:3478?transport=udp,turn:<domain>:3478?transport=tcp
```
