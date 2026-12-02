## [2026-11-30] Hashing: Argon2id for passwords, BLAKE3 for tokens

### Changed (implemented on branch `crypto-improve`)
- Passwords use Argon2id (m=19456 KiB, t=2, p=1, PHC string) instead of bcrypt cost 12.
  - Existing bcrypt hashes are verify-only and get rehashed on the next successful login.
  - The dummy hash is now Argon2id.
  - All hashing and checking moves to `internal/models/password.go`; `BcryptCost` and `dummyHashCost` go away.
- A password-hash concurrency limiter is new and mandatory: `PASSWORD_HASH_CONCURRENCY` (default GOMAXPROCS) and `PASSWORD_HASH_WAIT` (default 2s).
  - When the limiter is full, the endpoint answers `503 {"error":"server busy"}` with `Retry-After: 1`. This affects login, create user with a password, invite accept, reset and 2FA disable.
- Opaque tokens, API keys and service keys are hashed with BLAKE3-256 (`github.com/zeebo/blake3`, new dependency) instead of SHA-256.
  - During the transition, lookups read both algorithms (`IN (blake3, sha256)`).
  - API keys get `hash_alg` (migration 004) and are upgraded on their first valid verify.
- The 72-byte password cap disappears with bcrypt (resolves corrections M5 for writes; a long password against a legacy hash is a mismatch, never a 500).

### Rationale (measured in `../Stress/Resultados.md`, Janus with 2 CPUs)
- bcrypt 12 takes 197 ms per hash, so login peaks at about 9 req/s, and with 200 concurrent logins `/health` and verify go from a 7 ms p50 to 4-5 s. Argon2id at the OWASP minimum takes 20 ms (about 100 logins/s) and is memory-hard.
- For a 64-byte input, SHA-256 takes 270 ns and BLAKE3 64 ns. This is a consistency and CPU choice, not a security one: at the verify ceiling (~10k req/s) the saving is about 0.1% of the CPU, and verify throughput is bound elsewhere.

### Follow-ups
- Done in code:
  - `internal/models/password.go` holds the hashing and the limiter.
  - `HashToken` is BLAKE3, with `LegacyHashToken` and `TokenHashCandidates` for the transition; `RespondServerBusy` lives in `internal/middleware`.
  - The handlers in auth, users, password, twofa and apikeys use the new functions; migration 004 and `.env.example` are updated.
  - `PASSWORD_HASH_CONCURRENCY` and `PASSWORD_HASH_WAIT` are read by `config.PasswordHashConcurrency()` / `config.PasswordHashWait()`, not as `Config` fields, so the `Config` shape pinned by `load_characterization_test.go` stays unchanged.
  - New tests: `internal/models/password_test.go`, `features/auth/hash_migration_test.go`, `features/apikeys/verify_legacy_test.go`, `features/password/busy_test.go`, `features/users/busy_test.go`.
- Existing test changed (authorized; it was made obsolete by the algorithm switch): `features/password/handler_test.go` `passwordMatches` checks with `models.CheckPassword` instead of `bcrypt.CompareHashAndPassword`. The bcrypt seeds in the existing tests now act as legacy hashes.
- Load test (`../Stress/Resultados.md` section 6):
  - login goes from ~9/s to 60-64/s;
  - under 200 concurrent logins the probe p50 goes from 4-5 s to 22 ms, and the excess gets `503` within ~2 s instead of timing out;
  - verify stays at ~9.5-10k/s.
- `README.md` and `INTEGRATION.md` describe the new behavior (Argon2id, BLAKE3, `503 server busy`, the two new env vars). `INTEGRATION.md` also dropped the stale `account disabled` responses, which login and refresh no longer give.
- Ending the two transitions (removing bcrypt and the SHA-256 fallback) is an operational decision, not a design question. The transition-timing limitation is accepted on that basis.
- `RECOMENDACAO-ARGON2.md` (untracked) said to keep SHA-256 for tokens; this change overrides that point.

## [2026-11-26] Sync

### Done
- Janus spec rebuilt in the design-docs-specs-creator layout (00-brief, 01-architecture, 02-data-models, 03-features/feature-{auth,users,password,twofa,apikeys,health,mailer}, 04-contracts, 05-non-negotiables, 06-discretion, decisions pointer). Old `auth.md` and `architecture.md` removed; content migrated.
- Every endpoint, status code, body, model field, migration, env var, middleware and package checked against the code.

### Decisions outside the spec
- Code from `latest` already has the mailer (`internal/mailer`, `mail_outbox`, SMTP and SendPulse) and applies SQL migrations on boot. The API-key spec that said the mailer was not implemented was describing an older checkout; this file now matches the code.

### Follow-ups
- `audience_type` second type is still open.
- TBD: split auth/users handler.go per operation (L1 trigger exceeded).
