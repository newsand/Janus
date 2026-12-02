# Graph Report - .  (2026-11-27)

## Corpus Check
- 65 files · ~103,849 words
- Verdict: corpus is large enough that graph structure adds value.

## Summary
- 652 nodes · 1703 edges · 25 communities detected
- Extraction: 81% EXTRACTED · 18% INFERRED · 1% AMBIGUOUS · INFERRED: 313 edges (avg confidence: 0.81)
- Token cost: 0 input · 0 output

## Community Hubs (Navigation)
- [[_COMMUNITY_Auth Handlers & JWT Middleware|Auth Handlers & JWT Middleware]]
- [[_COMMUNITY_Product Brief & Architecture Rules|Product Brief & Architecture Rules]]
- [[_COMMUNITY_DB, Migrations & Health|DB, Migrations & Health]]
- [[_COMMUNITY_Config & Mailer Setup|Config & Mailer Setup]]
- [[_COMMUNITY_Auth Characterization Tests|Auth Characterization Tests]]
- [[_COMMUNITY_Users Characterization Tests|Users Characterization Tests]]
- [[_COMMUNITY_JWT Middleware Tests|JWT Middleware Tests]]
- [[_COMMUNITY_2FA Handler Tests|2FA Handler Tests]]
- [[_COMMUNITY_API Key Rename|API Key Rename]]
- [[_COMMUNITY_API Key Create|API Key Create]]
- [[_COMMUNITY_API Key List|API Key List]]
- [[_COMMUNITY_API Key Revoke|API Key Revoke]]
- [[_COMMUNITY_Rate Limit & Lockout Tests|Rate Limit & Lockout Tests]]
- [[_COMMUNITY_Janus Cover Art|Janus Cover Art]]
- [[_COMMUNITY_Data Models|Data Models]]
- [[_COMMUNITY_API Key Verify Tests|API Key Verify Tests]]
- [[_COMMUNITY_2FA Handlers|2FA Handlers]]
- [[_COMMUNITY_Owner UUID Regression (T28)|Owner UUID Regression (T28)]]
- [[_COMMUNITY_SendPulse Mailer|SendPulse Mailer]]
- [[_COMMUNITY_API Key Verify|API Key Verify]]
- [[_COMMUNITY_API Key Shared Lookup|API Key Shared Lookup]]
- [[_COMMUNITY_Env Config & Secret Validation|Env Config & Secret Validation]]
- [[_COMMUNITY_Libraries & Deployment|Libraries & Deployment]]
- [[_COMMUNITY_Migration Baseline|Migration Baseline]]
- [[_COMMUNITY_Disabled-Account Lockout Test|Disabled-Account Lockout Test]]

## God Nodes (most connected - your core abstractions)
1. `DB` - 58 edges
2. `charUsersSetup()` - 34 edges
3. `charUsersDo()` - 30 edges
4. `charSetup()` - 29 edges
5. `Error()` - 28 edges
6. `Load` - 25 edges
7. `charUsersBearer()` - 23 edges
8. `createTestUser()` - 23 edges
9. `HashToken()` - 23 edges
10. `setupTestDB()` - 21 edges

## Surprising Connections (you probably didn't know these)
- `main()` --implements--> `Feature spec: Health (liveness + DB ping)`  [INFERRED]
  main.go → specs/03-features/feature-health.md
- `main()` --references--> `Mailer worker polling with backoff retries (smtp/sendpulse)`  [INFERRED]
  main.go → specs/03-features/feature-mailer.md
- `dummyPasswordHash()` --implements--> `Rationale: 'account disabled' would confirm email exists; one bcrypt per attempt equalizes timing`  [INFERRED]
  features/auth/handler.go → specs/03-features/feature-auth.md
- `createTwoFAChallenge()` --implements--> `2FA challenge (opaque, hash only, 5 min TTL, one per user)`  [EXTRACTED]
  features/auth/handler.go → specs/03-features/feature-twofa.md
- `ServiceKeyAuth()` --implements--> `User CRUD behind service key (no per-user admin role)`  [INFERRED]
  internal/middleware/auth.go → specs/03-features/feature-users.md

## Hyperedges (group relationships)
- **MAILER_STUB skips provider validation, installs stubSender with no worker, and Enqueue delivers inline** — config_validate, mailer_init, outbox_enqueue, stub_stubsender [EXTRACTED 1.00]
- **Outbox delivery calls sender.Send only; newSender or the stub branch picks SMTP, SendPulse, or stub** — mailer_sender, mailer_newsender, smtp_smtpsender, sendpulse_sendpulsesender, stub_stubsender, outbox_processrow [EXTRACTED 1.00]
- **Janus iconography** — cover_two_faced_figure, cover_ornate_key, cover_classical_arch, cover_roman_god_janus [INFERRED 0.88]
- **Shared body and regalia** — cover_youthful_face, cover_aged_face, cover_ornate_key, cover_scythe, cover_laurel_wreaths [EXTRACTED 1.00]
- **Arch vista** — cover_classical_arch, cover_golden_spiral, cover_pastoral_landscape, cover_two_faced_figure [EXTRACTED 1.00]
- **Product backend routes jns_ API keys to Janus verify and validates eyJ JWTs locally into one principal** — janus_api_key_path_a_api_key, janus_api_key_path_b_jwt, janus_api_key_unified_principal, integration_api_key_verification, 02_data_models_api_key [EXTRACTED 0.90]
- **Service-key email flows (invite, magic link, recovery) via product-owned copy and outbox** — auth_invite, auth_magic_link, auth_password_recovery, auth_mailer_outbox, auth_service_keys, 02_data_models_one_shot_tokens [EXTRACTED 0.90]
- **2FA weaknesses blocking production use** — corrections_m1_disabled_user_2fa, corrections_m2_totp_replay, corrections_b1_xff_rate_limit_bypass, readme_2fa_not_production_ready, auth_known_limitations [INFERRED 0.80]
- **First-factor login to session/2FA challenge issuance** — handler_login, handler_consumemagiclink, handler_respondauthenticated, handler_createtwofachallenge, handler_respondwithnewsession, handler_issuetokenson [EXTRACTED 0.95]
- **One-shot token + mail_outbox enqueue in one transaction** — handler_createinvite, handler_requestmagiclink, handler_createmagictokentx, feature_mailer_transactional_outbox, feature_mailer_link_placeholder [INFERRED 0.85]
- **Characterization suites pinning behavior before refactors (T29/T30/T34)** — characterization_test_t29, get_update_characterization_test_t34, load_characterization_test_t30, characterization_testing_pattern [EXTRACTED 0.90]

## Communities

### Community 0 - "Auth Handlers & JWT Middleware"
Cohesion: 0.04
Nodes (92): bearerToken(), middleware.Claims, JWTAuth(), LoginRequest, MagicLinkConsumeRequest, MagicLinkRequest, RefreshRequest, refreshRow (+84 more)

### Community 1 - "Product Brief & Architecture Rules"
Cohesion: 0.03
Nodes (92): Non-goals (no roles, no OAuth redirect, no open signup, no Redis), Project brief: Janus, Scope In/Out table, Workspace spec set teste-login/specs (tasks, tdd, decisions), Design decisions (kept so code does not look drifted), Feature-organized code, named operations per route, Forbidden: hexagonal/clean/DDD, repositories, shared/helpers/utils, Architecture ladder at L0 (L1 trigger exceeded by auth/users) (+84 more)

### Community 2 - "DB, Migrations & Health"
Cohesion: 0.07
Nodes (54): Load, parseServiceKeys, Close, EnablePreparedStatements, gormDB, HealthCheck, Init, migrations (+46 more)

### Community 3 - "Config & Mailer Setup"
Cohesion: 0.06
Nodes (51): Config, DEV_ENV=true makes Validate a no-op so short secrets and missing mailer settings are allowed, MinSecretLength, TestValidate, Validate, ensureInit, ErrMissingLink, ErrTooLong (+43 more)

### Community 4 - "Auth Characterization Tests"
Cohesion: 0.2
Nodes (43): charAssertTokenResponse(), charCountRefresh(), charDecode(), charDo(), charEnable2FA(), charExpectBody(), charInsertMagic(), charKeys() (+35 more)

### Community 5 - "Users Characterization Tests"
Cohesion: 0.21
Nodes (41): charUsersActiveRefresh(), charUsersBearer(), charUsersCreateInvite(), charUsersCreateRefresh(), charUsersCreateUser(), charUsersDo(), charUsersExpectError(), charUsersInvite() (+33 more)

### Community 6 - "JWT Middleware Tests"
Cohesion: 0.24
Nodes (29): t33AssertUnauthorized(), t33Claims(), t33ErrorBody(), t33Serve(), t33SignToken(), t33UseConfig(), t33UseJWTSecret(), t33UseServiceKeys() (+21 more)

### Community 7 - "2FA Handler Tests"
Cohesion: 0.34
Nodes (28): t32AccessToken(), t32AssertError(), t32Body(), t32CreateChallenge(), t32CreateUser(), t32Do(), t32ReloadUser(), t32SecretPtr() (+20 more)

### Community 8 - "API Key Rename"
Cohesion: 0.26
Nodes (23): UpdateAPIKeyRequest, UpdateAPIKeyResponse, assertKeyUnchanged(), assertUpdateError(), insertUpdateTestKey(), patchUpdateAPIKey(), reloadUpdateTestKey(), TestUpdateAPIKeyDivergentAudienceReturns404WithoutEffect() (+15 more)

### Community 9 - "API Key Create"
Cohesion: 0.21
Nodes (22): CreateAPIKeyRequest, CreateAPIKeyResponse, bindCreateAPIKeyRequest(), CreateAPIKey(), expiresAt(), assertExpiresAround(), countAPIKeys(), createBody() (+14 more)

### Community 10 - "API Key List"
Cohesion: 0.24
Nodes (18): ListAPIKeysQuery, listAPIKeysResponse, assertListedIDs(), assertNoSecretsInListJSON(), getListAPIKeys(), insertListTestKey(), listedIDs(), TestListAPIKeysAudienceInjectionIsTreatedAsLiteral() (+10 more)

### Community 11 - "API Key Revoke"
Cohesion: 0.27
Nodes (17): RevokeAPIKeyRequest, revokeAPIKeyResponse, assertKeyStillActive(), assertRevokeNotFound(), insertRevokeTestKey(), postRevokeAPIKey(), reloadRevokeTestKey(), TestRevokeAPIKeyAlreadyRevokedKeepsPastRevokedAt() (+9 more)

### Community 12 - "Rate Limit & Lockout Tests"
Cohesion: 0.27
Nodes (18): t33AssertStatus(), t33Get(), t33RateLimitedEngine(), t33UseLockout(), t33UseRateLimit(), TestT33_Lockout_AfterDuration_UnlocksAndRestartsCount(), TestT33_Lockout_ClearLockout_UnlocksAndRestartsCount(), TestT33_Lockout_ClearUnknownIdentifier_IsNoop() (+10 more)

### Community 13 - "Janus Cover Art"
Cohesion: 0.19
Nodes (17): Aged face looking right, Classical marble archway, Aged painted surface, Crimson and cream robes, Opening and ending, Gate and threshold, Circular gold brooch, Golden spiral in the sky (+9 more)

### Community 14 - "Data Models"
Cohesion: 0.13
Nodes (7): APIKey, Invite, MagicToken, RecoverToken, RefreshToken, TwoFAChallenge, User

### Community 15 - "API Key Verify Tests"
Cohesion: 0.51
Nodes (12): insertVerifyTestKey(), newVerifyRawKey(), postVerifyAPIKey(), TestVerifyAPIKeyDoesNotWrite(), TestVerifyAPIKeyEveryInvalidReasonReturnsIdentical401(), TestVerifyAPIKeyInvalidRequestReturns400(), TestVerifyAPIKeyNotYetExpiredKeyReturns200(), TestVerifyAPIKeyRawKeyNeverInStdout() (+4 more)

### Community 16 - "2FA Handlers"
Cohesion: 0.29
Nodes (5): Enable(), generateTOTPSecret(), DisableRequest, EnableRequest, VerifyRequest

### Community 17 - "Owner UUID Regression (T28)"
Cohesion: 0.57
Nodes (7): ownerUUIDAssert400(), ownerUUIDBody(), ownerUUIDCountKeys(), ownerUUIDPost(), ownerUUIDSetupDBWithoutUsers(), TestCreateAPIKeyEmptyOrMissingOwnerStillReturns400InvalidRequest(), TestCreateAPIKeyNonUUIDOwnerReturns400InvalidOwner()

### Community 18 - "SendPulse Mailer"
Cohesion: 0.43
Nodes (7): ensureToken, modulo-financeiro sendpulse-mail-helper.ts, postJSON, Send, sendpulseTokenSkew, TestSendPulseTokenIsCached, TestSendPulseTokenRefreshedWhenExpired

### Community 19 - "API Key Verify"
Cohesion: 0.4
Nodes (5): verifiedAPIKey, VerifyAPIKeyRequest, VerifyAPIKeyResponse, findValidAPIKey(), VerifyAPIKey()

### Community 20 - "API Key Shared Lookup"
Cohesion: 0.7
Nodes (4): apiKeyIDParam(), changeScopedAPIKey(), mutateScopedAPIKey(), respondAPIKeyMutationError()

### Community 21 - "Env Config & Secret Validation"
Cohesion: 0.5
Nodes (4): Configuration table (internal/config mirrors .env.example), Rationale: strict production default (forgeable default secret risk), Configuration and startup secret validation (DEV_ENV, 45 chars), Environment variable configuration

### Community 22 - "Libraries & Deployment"
Cohesion: 1.0
Nodes (2): Libraries already decided (Gin, GORM, jwt/v5, pquerna/otp, bcrypt), Deployment (Nixpacks, Docker, manual)

### Community 23 - "Migration Baseline"
Cohesion: 1.0
Nodes (0): 

### Community 24 - "Disabled-Account Lockout Test"
Cohesion: 1.0
Nodes (1): TestLoginLockoutCountsWrongPasswordOnDisabledOnly

## Ambiguous Edges - Review These
- `Youthful face looking left` → `Past and future gazes`  [AMBIGUOUS]
  assets/cover.jpg · relation: conceptually_related_to
- `Aged face looking right` → `Past and future gazes`  [AMBIGUOUS]
  assets/cover.jpg · relation: conceptually_related_to
- `Scythe` → `Roman god Janus`  [AMBIGUOUS]
  assets/cover.jpg · relation: conceptually_related_to
- `B3: MAILER_STUB true by default, tokens logged` → `2026-11-26 spec sync (design-docs layout; auth.md/architecture.md declared removed)`  [AMBIGUOUS]
  specs/CHANGELOG.md · relation: conceptually_related_to
- `Design decisions (kept so code does not look drifted)` → `Mailer and outbox (product-owned copy, {{link}}, smtp/sendpulse)`  [AMBIGUOUS]
  specs/01-architecture.md · relation: conceptually_related_to
- `Janus Authentication Spec (auth.md)` → `2026-11-26 spec sync (design-docs layout; auth.md/architecture.md declared removed)`  [AMBIGUOUS]
  specs/CHANGELOG.md · relation: references
- `2026-11-26 spec sync (design-docs layout; auth.md/architecture.md declared removed)` → `Janus Architecture Spec (architecture.md)`  [AMBIGUOUS]
  specs/CHANGELOG.md · relation: references
- `Feature spec: Users and invites` → `MAILER_STUB mode (logs, marks sent, invite returns token)`  [AMBIGUOUS]
  specs/03-features/feature-users.md · relation: conceptually_related_to
- `Feature spec: Mailer and outbox` → `Feature spec: Auth (login, session, magic link)`  [AMBIGUOUS]
  specs/03-features/feature-auth.md · relation: conceptually_related_to

## Knowledge Gaps
- **93 isolated node(s):** `VerifyRequest`, `EnableRequest`, `DisableRequest`, `charUsersResponse`, `CreateUserRequest` (+88 more)
  These have ≤1 connection - possible missing edges or undocumented components.
- **Thin community `Libraries & Deployment`** (2 nodes): `Libraries already decided (Gin, GORM, jwt/v5, pquerna/otp, bcrypt)`, `Deployment (Nixpacks, Docker, manual)`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.
- **Thin community `Migration Baseline`** (1 nodes): `baselineIfNeeded()`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.
- **Thin community `Disabled-Account Lockout Test`** (1 nodes): `TestLoginLockoutCountsWrongPasswordOnDisabledOnly`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **What is the exact relationship between `Youthful face looking left` and `Past and future gazes`?**
  _Edge tagged AMBIGUOUS (relation: conceptually_related_to) - confidence is low._
- **What is the exact relationship between `Aged face looking right` and `Past and future gazes`?**
  _Edge tagged AMBIGUOUS (relation: conceptually_related_to) - confidence is low._
- **What is the exact relationship between `Scythe` and `Roman god Janus`?**
  _Edge tagged AMBIGUOUS (relation: conceptually_related_to) - confidence is low._
- **What is the exact relationship between `B3: MAILER_STUB true by default, tokens logged` and `2026-11-26 spec sync (design-docs layout; auth.md/architecture.md declared removed)`?**
  _Edge tagged AMBIGUOUS (relation: conceptually_related_to) - confidence is low._
- **What is the exact relationship between `Design decisions (kept so code does not look drifted)` and `Mailer and outbox (product-owned copy, {{link}}, smtp/sendpulse)`?**
  _Edge tagged AMBIGUOUS (relation: conceptually_related_to) - confidence is low._
- **What is the exact relationship between `Janus Authentication Spec (auth.md)` and `2026-11-26 spec sync (design-docs layout; auth.md/architecture.md declared removed)`?**
  _Edge tagged AMBIGUOUS (relation: references) - confidence is low._
- **What is the exact relationship between `2026-11-26 spec sync (design-docs layout; auth.md/architecture.md declared removed)` and `Janus Architecture Spec (architecture.md)`?**
  _Edge tagged AMBIGUOUS (relation: references) - confidence is low._