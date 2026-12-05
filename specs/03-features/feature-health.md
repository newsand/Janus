# Feature: Health

## Source
Janus code `features/health/handler.go`; `janus/specs/auth.md` §15 (old layout, removed).

## Description
Liveness plus DB ping, public, no rate limit.

## Operations (api)
| name | kind | does | errors |
|---|---|---|---|
| HealthCheck | query | `GET /health` and `GET /v1/health` -> always `200 {"status":"ok","version":"1.2.0","database":"ok"|"error"}` (version = env `VERSION`, default `1.2.0`) (database `error` when the ping fails; the status code stays 200) | — |

## Flow
- Dado DB acessível, Quando GET /health, Então `database:"ok"`.

## Acceptance
- [ ] `docker compose up` starts app + Postgres and `/health` returns version `1.2.0` (env `VERSION` overrides). No automated test exists for this package.
