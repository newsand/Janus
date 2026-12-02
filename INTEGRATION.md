# Guia de Integração — Janus

> **Versão:** 1.2 (2026-09-18) — Adicionado: check local de exp + contrato recomendado para product APIs.

Guia para clientes (front-ends, BFFs, apps mobile) consumirem o serviço de autenticação.

**Escopo do serviço:** identidade via JWT. O Janus **não** gerencia roles, permissões ou RBAC — isso é responsabilidade do sistema que consome o JWT (Vistoria, etc.).

---

## Índice

1. [Visão Geral dos Tokens](#visão-geral-dos-tokens)
2. [Armazenamento de Tokens](#armazenamento-de-tokens)
3. [Fluxo: Login](#fluxo-login)
4. [Fluxo: Refresh com Proteção contra Loop Infinito](#fluxo-refresh-com-proteção-contra-loop-infinito)
5. [Fluxo: Login com 2FA](#fluxo-login-com-2fa)
6. [Fluxo: Recuperação de Senha](#fluxo-recuperação-de-senha)
7. [Fluxo: Invite (Accept)](#fluxo-invite-accept)
8. [Fluxo: Magic Link](#fluxo-magic-link)
9. [Service Key — Uso Exclusivo Server-Side](#service-key--uso-exclusivo-server-side)
10. [Impacto de Usuário Desabilitado](#impacto-de-usuário-desabilitado)
11. [Referência de Erros](#referência-de-erros)
12. [Anti-Patterns (Checklist)](#anti-patterns-checklist)
13. [API Keys — Verificação Server-Side](#api-keys--verificação-server-side)

---

## Visão Geral dos Tokens

| Token | Tipo | TTL | Uso |
|-------|------|-----|-----|
| `access_token` | JWT (HS256) | 15 minutos | Header `Authorization: Bearer <token>` em toda requisição protegida |
| `refresh_token` | Opaco (hex) | 14 dias | Único uso: obter novo par de tokens via `/v1/auth/refresh` |

**Rotação obrigatória:** cada uso do `refresh_token` o invalida e emite um novo par. Se um `refresh_token` já usado for apresentado novamente, o servidor revoga **toda a família** de tokens daquela sessão (proteção contra roubo).

### Estrutura do Access JWT

```json
{
  "sub": "uuid-v4-do-usuario",
  "iat": 1726664400,
  "exp": 1726665300,
  "jti": "uuid-v4-do-token",
  "2fa_verified": true
}
```

- `sub`: ID do usuário (use para correlacionar com seu sistema de roles)
- `2fa_verified`: sempre `true` se o token foi emitido (nunca emite sem 2FA verificado quando habilitado)

---

## Armazenamento de Tokens

### Recomendação Padrão: BFF com Cookie HttpOnly

Se sua arquitetura permite um Backend-For-Frontend (Node, Go, Python entre o browser e APIs), armazene o `refresh_token` em cookie HttpOnly+Secure+SameSite=Strict. O BFF faz o refresh e repassa apenas o `access_token` (curto) para o front.

**Vantagens:**
- XSS não consegue ler o refresh token
- CSRF mitigado por SameSite

### Alternativa SPA (sem BFF): Memory + localStorage

Se não há BFF, armazene:
- `access_token` em memória (variável JavaScript)
- `refresh_token` em `localStorage` (persistência entre refreshes de página)

**⚠️ Riscos:**
- `localStorage` é acessível via XSS. Se seu app tiver vulnerabilidade XSS, o atacante pode exfiltrar o refresh token. Mitigue com CSP rigoroso e sanitização de inputs.
- Múltiplas tabs podem causar race condition no refresh. Veja [coordenação multi-tab](#-warning-race-condition-multi-tab).

```javascript
// Exemplo simplificado — para produção, veja implementação completa na seção Refresh
let accessToken = null;

// BroadcastChannel para sincronizar tokens entre tabs
const tokenChannel = new BroadcastChannel('auth_tokens');
tokenChannel.onmessage = (event) => {
  if (event.data.type === 'TOKENS_UPDATED') {
    accessToken = event.data.accessToken;
    localStorage.setItem('refresh_token', event.data.refreshToken);
  } else if (event.data.type === 'LOGGED_OUT') {
    accessToken = null;
    localStorage.removeItem('refresh_token');
    window.location.href = '/login';
  }
};

function storeTokens(tokens) {
  accessToken = tokens.access_token;
  localStorage.setItem('refresh_token', tokens.refresh_token);
}

function clearTokens() {
  accessToken = null;
  localStorage.removeItem('refresh_token');
}
```

---

## Fluxo: Login

### Passos

1. Usuário submete email + senha
2. POST `/v1/auth/login`
3. **Se 2FA desabilitado:** recebe tokens → armazena → usuário autenticado
4. **Se 2FA habilitado:** recebe `requires_2fa: true` → segue para [Fluxo 2FA](#fluxo-login-com-2fa)

### Request

```bash
curl -X POST https://auth.example.com/v1/auth/login \
  -H "Content-Type: application/json" \
  -d '{
    "email": "usuario@exemplo.com",
    "password": "<password>"
  }'
```

### Response — Sucesso (sem 2FA)

```http
HTTP/1.1 200 OK
```
```json
{
  "access_token": "<access_token>",
  "refresh_token": "<refresh_token>",
  "token_type": "Bearer",
  "expires_in": 900
}
```

### Response — Requer 2FA

```http
HTTP/1.1 200 OK
```
```json
{
  "requires_2fa": true,
  "challenge_token": "<challenge_token>"
}
```

### Response — Erros

| HTTP | Body | Causa |
|------|------|-------|
| 400 | `{"error": "invalid request"}` | JSON malformado ou campos ausentes |
| 401 | `{"error": "invalid credentials"}` | Email não existe, senha incorreta, ou conta sem senha definida |
| 429 | `{"error": "account temporarily locked"}` | Muitas tentativas falhas (lockout) |
| 500 | `{"error": "internal error"}` | Erro interno |
| 503 | `{"error": "server busy"}` | Fila de hash de senha cheia; header `Retry-After: 1`. Tente de novo depois do intervalo. Não conta tentativa para o lockout |

Conta desabilitada também responde `401 invalid credentials`: não existe resposta `account disabled`.

### Diagrama de Sequência

```
┌────────┐          ┌────────────┐
│ Client │          │ Janus      │
└───┬────┘          └─────┬──────┘
    │  POST /v1/auth/login│
    │  {email, password}  │
    │────────────────────>│
    │                     │
    │   [2FA desabilitado]│
    │<────────────────────│
    │   {access_token,    │
    │    refresh_token,   │
    │    token_type,      │
    │    expires_in}      │
    │                     │
    │   [2FA habilitado]  │
    │<────────────────────│
    │   {requires_2fa,    │
    │    challenge_token} │
    ▼                     ▼
```

---

## Fluxo: Refresh com Proteção contra Loop Infinito

O refresh token renova o access token antes/após expiração. **Crítico:** implemente proteção contra loop infinito de refresh.

### Quando Fazer Refresh

**Nem todo 401 significa "access expirou".** Faça refresh quando **qualquer** destas condições for verdadeira:

| Condição | Como Verificar | Ação |
|----------|----------------|------|
| **1. JWT expirado localmente** | Decode payload (base64url), verifique `exp < now` | Refresh **antes** da requisição (proativo) |
| **2. Auth 401 do Janus** | Body contém erro conhecido (ver abaixo) | Refresh após 401 |
| **3. Auth 401 padronizado de produto** | Body ou header indica auth expirado (ver contrato) | Refresh após 401 |

**NÃO faça refresh** em 401/403 de **autorização** (permissão negada, tenant errado, recurso não autorizado) — exiba erro ao usuário.

### Verificação Local de Expiração (Proativa)

Antes de cada requisição, verifique se o JWT já expirou localmente. Isso evita requisições desnecessárias e resolve o problema de product APIs que retornam 401 genérico.

```javascript
function isAccessExpired() {
  if (!accessToken) return true;
  
  try {
    // Decode payload (segunda parte do JWT) — NÃO verifica assinatura
    const [, payloadB64] = accessToken.split('.');
    const payload = JSON.parse(atob(payloadB64.replace(/-/g, '+').replace(/_/g, '/')));
    
    // Margem de 30s para evitar race com clock skew
    return payload.exp * 1000 < Date.now() + 30000;
  } catch {
    return true; // Token malformado → trata como expirado
  }
}
```

### Erros Conhecidos do Janus (Auth 401)

Faça refresh quando o body do 401 for **exatamente** um destes:

- `{"error": "invalid token"}`
- `{"error": "missing authorization header"}`
- `{"error": "invalid authorization header"}`

### Contrato Recomendado para Product APIs (Vistoria, etc.)

**Problema:** Product APIs frequentemente usam middleware genérico que retorna 401 sem body padronizado quando o JWT expira. O cliente não consegue distinguir de erros de autorização.

**Solução recomendada:** Product APIs devem emitir **um** destes quando o JWT está expirado/inválido:

| Opção | Formato | Exemplo |
|-------|---------|---------|
| **A. Body padronizado** | `{"error": "invalid token"}` | Igual ao Janus |
| **B. Header WWW-Authenticate** | `Bearer error="invalid_token"` | RFC 6750 |
| **C. Código estável** | `{"code": "AUTH_EXPIRED", ...}` | Extensível |

O cliente deve tratar qualquer uma dessas como auth 401 → refresh.

```javascript
// Erros que indicam "auth expirado" (refresh)
const AUTH_ERRORS = new Set([
  'invalid token',
  'missing authorization header',
  'invalid authorization header',
]);

// Códigos estáveis de produto que indicam auth expirado
const AUTH_EXPIRED_CODES = new Set([
  'AUTH_EXPIRED',
  'TOKEN_EXPIRED',
  'INVALID_TOKEN',
]);

function isAuthExpiredResponse(response, body) {
  if (response.status !== 401) return false;
  
  // Opção A: erro conhecido do Janus
  if (body?.error && AUTH_ERRORS.has(body.error)) return true;
  
  // Opção B: WWW-Authenticate header (RFC 6750)
  const wwwAuth = response.headers.get('WWW-Authenticate') || '';
  if (wwwAuth.includes('error="invalid_token"')) return true;
  
  // Opção C: código estável de produto
  if (body?.code && AUTH_EXPIRED_CODES.has(body.code)) return true;
  
  return false;
}
```

**Se seu product API não segue este contrato:** O cliente usará a verificação local de `exp` (proativa) e fará refresh antes de enviar requisições com JWT expirado.

### Algoritmo Obrigatório

```
ANTES de cada requisição protegida:
  SE isAccessExpired() (exp local < now + 30s):
    → Faz refresh PROATIVO (antes de enviar a requisição)
    → SE refresh falha → logout

APÓS receber resposta:
  SE status = 401:
    1. Parse response body (clone para não consumir)
    
    2. VERIFICA se é auth-expired:
       - SE body.error ∈ {"invalid token", "missing authorization header", 
                          "invalid authorization header"}:
         → É auth 401 ✓
       - SE header WWW-Authenticate contém error="invalid_token":
         → É auth 401 ✓
       - SE body.code ∈ {"AUTH_EXPIRED", "TOKEN_EXPIRED", "INVALID_TOKEN"}:
         → É auth 401 ✓
       - SENÃO:
         → É authorization failure → NÃO faz refresh → exibe erro → PARA

    3. SE é auth 401:
       SE refresh já falhou nesta sessão (flag refreshFailed = true):
         → logout() → PARA
       
       SENÃO:
         → Faz refresh (com lock multi-tab)
         → SE refresh sucesso:
           → armazena novos tokens (broadcast para outras tabs)
           → retry da requisição original (UMA vez só)
         → SE refresh falha:
           → refreshFailed = true
           → logout()
```

### ⚠️ WARNING: Race Condition Multi-Tab

**Problema:** A flag `isRefreshing` existe apenas na memória de uma tab. Se o usuário tem duas tabs abertas e ambas recebem 401 simultaneamente:

1. Tab A: `isRefreshing = true`, envia refresh token `R1`
2. Tab B: `isRefreshing = true` (sua própria flag), envia **o mesmo** refresh token `R1`
3. Servidor: Tab A consome `R1`, emite `R2`. Tab B apresenta `R1` já usado → **reuse detection** → revoga toda a família → **usuário deslogado em todas as tabs**.

**Solução obrigatória:** Coordene refresh entre tabs usando `BroadcastChannel` + `navigator.locks` (ou leader-election).

### Implementação de Referência (JavaScript/TypeScript)

```javascript
// ============================================================
// CONFIGURAÇÃO
// ============================================================
const AUTH_BASE_URL = 'https://auth.example.com';

// Erros conhecidos do Janus
const AUTH_ERRORS = new Set([
  'invalid token',
  'missing authorization header',
  'invalid authorization header',
]);

// Códigos estáveis de produto que indicam auth expirado
const AUTH_EXPIRED_CODES = new Set([
  'AUTH_EXPIRED',
  'TOKEN_EXPIRED',
  'INVALID_TOKEN',
]);

// ============================================================
// ESTADO (per-tab, mas refresh é coordenado via locks)
// ============================================================
let accessToken = null;
let refreshFailed = false;

// Canal para sincronizar tokens entre tabs
const tokenChannel = new BroadcastChannel('auth_tokens');
tokenChannel.onmessage = (event) => {
  if (event.data.type === 'TOKENS_UPDATED') {
    accessToken = event.data.accessToken;
    localStorage.setItem('refresh_token', event.data.refreshToken);
  } else if (event.data.type === 'LOGGED_OUT') {
    accessToken = null;
    localStorage.removeItem('refresh_token');
    window.location.href = '/login';
  }
};

// ============================================================
// FUNÇÕES DE TOKEN
// ============================================================

function storeTokens(tokens) {
  accessToken = tokens.access_token;
  localStorage.setItem('refresh_token', tokens.refresh_token);
}

function clearTokens() {
  accessToken = null;
  localStorage.removeItem('refresh_token');
}

function broadcastTokens(tokens) {
  tokenChannel.postMessage({
    type: 'TOKENS_UPDATED',
    accessToken: tokens.access_token,
    refreshToken: tokens.refresh_token,
  });
}

function broadcastLogout() {
  tokenChannel.postMessage({ type: 'LOGGED_OUT' });
}

// ============================================================
// VERIFICAÇÃO LOCAL DE EXPIRAÇÃO (PROATIVA)
// ============================================================

function isAccessExpired() {
  if (!accessToken) return true;
  
  try {
    // Decode payload (segunda parte do JWT) — NÃO verifica assinatura
    const [, payloadB64] = accessToken.split('.');
    const payload = JSON.parse(
      atob(payloadB64.replace(/-/g, '+').replace(/_/g, '/'))
    );
    
    // Margem de 30s para evitar race com clock skew
    return payload.exp * 1000 < Date.now() + 30000;
  } catch {
    return true; // Token malformado → trata como expirado
  }
}

// ============================================================
// VERIFICAÇÃO DE AUTH 401 (REATIVA)
// ============================================================

async function isAuthExpiredResponse(response) {
  if (response.status !== 401) return false;
  
  // Opção B: WWW-Authenticate header (RFC 6750)
  const wwwAuth = response.headers.get('WWW-Authenticate') || '';
  if (wwwAuth.includes('error="invalid_token"')) return true;
  
  // Opções A e C: verificar body
  try {
    const cloned = response.clone();
    const body = await cloned.json();
    
    // Opção A: erro conhecido do Janus
    if (body.error && AUTH_ERRORS.has(body.error)) return true;
    
    // Opção C: código estável de produto
    if (body.code && AUTH_EXPIRED_CODES.has(body.code)) return true;
  } catch {
    // Body não é JSON — não é auth error conhecido
  }
  
  return false;
}

// ============================================================
// REFRESH (com coordenação multi-tab)
// ============================================================

async function doRefresh() {
  return navigator.locks.request(
    'auth_refresh_lock',
    { mode: 'exclusive' },
    async () => {
      // Verifica se outra tab já fez refresh enquanto esperávamos o lock
      // (accessToken pode ter sido atualizado via BroadcastChannel)
      if (!isAccessExpired()) {
        return null; // Já foi renovado por outra tab
      }
      
      const currentRefresh = localStorage.getItem('refresh_token');
      if (!currentRefresh) {
        throw new Error('No refresh token');
      }

      const response = await fetch(`${AUTH_BASE_URL}/v1/auth/refresh`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ refresh_token: currentRefresh }),
      });

      if (!response.ok) {
        throw new Error('Refresh failed');
      }

      return response.json();
    }
  );
}

async function ensureValidToken() {
  if (!isAccessExpired()) return;
  
  if (refreshFailed) {
    await logout();
    throw new Error('Session expired');
  }
  
  try {
    const newTokens = await doRefresh();
    if (newTokens) {
      storeTokens(newTokens);
      broadcastTokens(newTokens);
    }
  } catch (error) {
    refreshFailed = true;
    await logout();
    throw error;
  }
}

// ============================================================
// FETCH COM AUTH
// ============================================================

async function fetchWithAuth(url, options = {}) {
  // PROATIVO: renova token antes da requisição se expirado
  if (!options._isRetry) {
    await ensureValidToken();
  }
  
  const response = await fetch(url, {
    ...options,
    headers: {
      ...options.headers,
      'Authorization': `Bearer ${accessToken}`,
    },
  });

  // REATIVO: trata auth 401 (caso servidor rejeite mesmo após check local)
  if (response.status === 401 && !options._isRetry) {
    if (await isAuthExpiredResponse(response)) {
      // Tenta refresh e retry
      try {
        const newTokens = await doRefresh();
        if (newTokens) {
          storeTokens(newTokens);
          broadcastTokens(newTokens);
        }
        return fetchWithAuth(url, { ...options, _isRetry: true });
      } catch (error) {
        refreshFailed = true;
        await logout();
        throw error;
      }
    }
    // Não é auth expired → é authorization failure → retorna response original
  }

  return response;
}

// ============================================================
// LOGOUT (DEVE CHAMAR A API)
// ============================================================

async function logout() {
  // Best-effort: tenta revogar refresh no servidor
  if (accessToken && !isAccessExpired()) {
    try {
      await fetch(`${AUTH_BASE_URL}/v1/auth/logout`, {
        method: 'POST',
        headers: { 'Authorization': `Bearer ${accessToken}` },
      });
    } catch {
      // Ignora erro — refresh pode ficar ativo até TTL/reuse
    }
  }

  clearTokens();
  broadcastLogout();
  refreshFailed = false;
  window.location.href = '/login';
}
```

### Fallback sem navigator.locks

Se precisar suportar browsers antigos (Safari < 16.4), use leader-election via localStorage:

```javascript
async function refreshWithLeaderElection() {
  const lockKey = 'auth_refresh_lock';
  const lockValue = `${Date.now()}-${Math.random()}`;
  
  // Tenta adquirir lock
  const existing = localStorage.getItem(lockKey);
  if (existing) {
    const [timestamp] = existing.split('-');
    // Lock expirado (> 10s)?
    if (Date.now() - parseInt(timestamp) < 10000) {
      // Outra tab está fazendo refresh — espera e usa o resultado
      await new Promise(r => setTimeout(r, 1000));
      return; // Tokens já atualizados via BroadcastChannel
    }
  }
  
  localStorage.setItem(lockKey, lockValue);
  
  try {
    // Double-check após set
    if (localStorage.getItem(lockKey) !== lockValue) {
      return; // Perdeu a corrida
    }
    
    // Faz o refresh...
    const tokens = await doRefresh();
    storeTokens(tokens);
    broadcastTokens(tokens);
    
  } finally {
    if (localStorage.getItem(lockKey) === lockValue) {
      localStorage.removeItem(lockKey);
    }
  }
}
```

### Request Refresh

```bash
curl -X POST https://auth.example.com/v1/auth/refresh \
  -H "Content-Type: application/json" \
  -d '{
    "refresh_token": "<refresh_token>"
  }'
```

### Response — Sucesso

```http
HTTP/1.1 200 OK
```
```json
{
  "access_token": "<access_token>",
  "refresh_token": "<new_refresh_token>",
  "token_type": "Bearer",
  "expires_in": 900
}
```

**⚠️ Importante:** O `refresh_token` retornado é **diferente** do enviado. Descarte o antigo imediatamente.

### Response — Erros

| HTTP | Body | Causa |
|------|------|-------|
| 400 | `{"error": "invalid request"}` | JSON malformado ou campo ausente |
| 401 | `{"error": "invalid refresh token"}` | Token não encontrado, já usado, reuse detectado, ou usuário desabilitado |
| 401 | `{"error": "refresh token expired"}` | TTL expirado (14 dias) |
| 500 | `{"error": "internal error"}` | Erro interno |

---

## Fluxo: Login com 2FA

**Aviso:** o 2FA do Janus **ainda não é funcional/seguro o bastante para produção**. **Não** habilite `2fa_enabled=true` em prod. Falhas conhecidas: usuário desabilitado ainda pode receber tokens no fluxo 2FA; replay de TOTP possível; sem limite de tentativas no challenge. Ver `corrections.md`.

Quando o usuário tem 2FA habilitado, o login retorna um `challenge_token` ao invés de tokens. O cliente deve coletar o código TOTP e enviá-lo.

### Passos

1. POST `/v1/auth/login` → recebe `{"requires_2fa": true, "challenge_token": "..."}`
2. Exibe tela de entrada do código (6 dígitos do app autenticador)
3. POST `/v1/auth/2fa/verify` com `challenge_token` + `code`
4. Recebe tokens → armazena → usuário autenticado

### Request

```bash
curl -X POST https://auth.example.com/v1/auth/2fa/verify \
  -H "Content-Type: application/json" \
  -d '{
    "challenge_token": "<challenge_token>",
    "code": "123456"
  }'
```

### Response — Sucesso

```http
HTTP/1.1 200 OK
```
```json
{
  "access_token": "<access_token>",
  "refresh_token": "<refresh_token>",
  "token_type": "Bearer",
  "expires_in": 900
}
```

### Response — Erros

| HTTP | Body | Causa |
|------|------|-------|
| 400 | `{"error": "invalid request"}` | JSON malformado ou campos ausentes |
| 401 | `{"error": "invalid or expired challenge"}` | Challenge não encontrado ou expirado (TTL: 5 min) |
| 401 | `{"error": "2FA not enabled"}` | Usuário não tem 2FA habilitado |
| 401 | `{"error": "invalid code"}` | Código TOTP incorreto |
| 500 | `{"error": "internal error"}` | Erro interno |

### Diagrama de Sequência

```
┌────────┐          ┌────────────┐          ┌───────────────┐
│ Client │          │ Janus      │          │ Authenticator │
└───┬────┘          └─────┬──────┘          └───────┬───────┘
    │  POST /v1/auth/login│                         │
    │────────────────────>│                         │
    │                     │                         │
    │  {requires_2fa,     │                         │
    │   challenge_token}  │                         │
    │<────────────────────│                         │
    │                     │                         │
    │  Usuário abre app   │                         │
    │─────────────────────────────────────────────> │
    │                     │                         │
    │  Código TOTP        │                         │
    │<─────────────────────────────────────────────│
    │                     │                         │
    │  POST /v1/auth/2fa/verify                     │
    │  {challenge_token, code}                      │
    │────────────────────>│                         │
    │                     │                         │
    │  {access_token,     │                         │
    │   refresh_token...} │                         │
    │<────────────────────│                         │
    ▼                     ▼                         ▼
```

---

## Fluxo: Recuperação de Senha

O **browser não chama** `/password/forgot` no Janus. O front do produto pede ao **backend do produto**; esse backend chama o Janus com **service key** e fornece a copy do e-mail (`subject` + `body` com `{{link}}`).

### Passos

1. Usuário clica "Esqueci minha senha" no produto
2. Backend do produto POST `/v1/password/forgot` (service key) com `email`, `subject`, `body`
3. Janus valida `{{link}}` (ausente → 422); se ok, **resposta sempre 200 genérico** (não revela se email existe)
4. Se o user existe: gera token, `Prepare` injeta o link, enfileira outbox → e-mail OOB
5. Usuário clica no link; front do produto extrai o token
6. POST `/v1/password/reset` (público) com token + nova senha
7. Todos os refresh tokens são revogados → usuário deve fazer login novamente

### Request — Forgot (service key)

```bash
curl -X POST https://auth.example.com/v1/password/forgot \
  -H "Authorization: Bearer <service_key>" \
  -H "Content-Type: application/json" \
  -d '{
    "email": "usuario@exemplo.com",
    "subject": "Redefinir senha",
    "body": "Ola,\n\nRedefina sua senha: {{link}}\n"
  }'
```

### Response — Forgot (200 genérico se request válido)

```http
HTTP/1.1 200 OK
```
```json
{
  "message": "if the email exists, a recovery link will be sent"
}
```

| HTTP | Causa |
|------|-------|
| 401 | Service key ausente/inválida |
| 400 | JSON inválido / campos obrigatórios ausentes |
| 422 | `body` sem `{{link}}` |

### Request — Reset

```bash
curl -X POST https://auth.example.com/v1/password/reset \
  -H "Content-Type: application/json" \
  -d '{
    "token": "<reset_token>",
    "new_password": "<new_password>"
  }'
```

### Response — Reset Sucesso

```http
HTTP/1.1 200 OK
```
```json
{
  "message": "password reset successful"
}
```

### Response — Reset Erros

| HTTP | Body | Causa |
|------|------|-------|
| 400 | `{"error": "invalid request", "details": "..."}` | JSON malformado ou senha < 8 chars |
| 401 | `{"error": "invalid or expired token"}` | Token não encontrado, já usado, ou expirado (TTL: 1h) |
| 500 | `{"error": "internal error"}` | Erro interno |
| 503 | `{"error": "server busy"}` | Fila de hash de senha cheia (`Retry-After: 1`); o token não é consumido, pode tentar de novo |

---

## Fluxo: Invite (Accept)

Convites são criados pelo **backend do produto** via service key. O produto envia `subject` + `body` (com `{{link}}`); o Janus só injeta a URL do convite e entrega OOB (outbox/SMTP ou stub).

### Passos

1. Backend cria invite via `POST /v1/invites` (service key + copy do e-mail)
2. Usuário recebe email com link contendo token
3. Front coleta senha (obrigatória) e nome (opcional)
4. POST `/v1/invites/accept` (público) com token + password + nome
5. Conta ativada → usuário pode fazer login

### Request — Criar invite (service key)

```bash
curl -X POST https://auth.example.com/v1/invites \
  -H "Authorization: Bearer <service_key>" \
  -H "Content-Type: application/json" \
  -d '{
    "email": "novo@exemplo.com",
    "subject": "Convite",
    "body": "Ola,\n\nAceite o convite: {{link}}\n"
  }'
```

Com `MAILER_STUB=true`, a resposta 201 pode incluir `token` e `expires_at` (só para dev). Com SMTP real, o token fica só no e-mail.

### Request — Accept (público)

```bash
curl -X POST https://auth.example.com/v1/invites/accept \
  -H "Content-Type: application/json" \
  -d '{
    "token": "<invite_token>",
    "password": "<password>",
    "nome": "Nome do Usuário"
  }'
```

### Response — Sucesso

```http
HTTP/1.1 200 OK
```
```json
{
  "message": "account activated",
  "user_id": "uuid-v4-do-usuario"
}
```

**Nota:** O accept **não** retorna tokens. Após aceitar, o usuário deve fazer login normalmente.

### Response — Erros

| HTTP | Body | Causa |
|------|------|-------|
| 400 | `{"error": "invalid request", "details": "..."}` | JSON malformado ou senha < 8 chars |
| 401 | `{"error": "invalid or expired invite"}` | Token não encontrado, já usado, ou expirado (TTL: 7 dias) |
| 409 | `{"error": "account already exists"}` | Conta já existe com senha definida |
| 500 | `{"error": "internal error"}` | Erro interno |
| 503 | `{"error": "server busy"}` | Fila de hash de senha cheia (`Retry-After: 1`); o convite não é consumido, pode tentar de novo |

Erros típicos ao **criar** invite: `401` (service key), `400` (request), `422` (sem `{{link}}`), `500` (DB/enqueue).

---

## Fluxo: Magic Link

Magic link permite login sem senha para usuários existentes com senha já definida.

O **browser não chama** `/auth/magic-link` no Janus. O produto faz proxy com service key e manda a copy do e-mail (`subject`/`body` com `{{link}}`). O consume permanece público.

### Restrições

- **Não cria conta:** apenas usuários já existentes e ativos
- **Requer senha definida:** contas que só receberam invite mas nunca aceitaram não podem usar magic link
- **2FA ainda exigido:** se o usuário tem 2FA habilitado, após consumir o magic link ainda precisa do código TOTP

### Passos

1. Usuário informa email no produto
2. Backend do produto POST `/v1/auth/magic-link` (service key + `subject`/`body`)
3. Janus: sem `{{link}}` → 422; senão **sempre 200** genérico (não revela se email existe)
4. Se email existe e elegível: token + outbox → e-mail OOB
5. Front extrai token e POST `/v1/auth/magic-link/consume` (público)
6. **Se 2FA desabilitado:** recebe tokens → autenticado
7. **Se 2FA habilitado:** recebe `requires_2fa` → segue para verificação TOTP

### Request — Solicitar Magic Link (service key)

```bash
curl -X POST https://auth.example.com/v1/auth/magic-link \
  -H "Authorization: Bearer <service_key>" \
  -H "Content-Type: application/json" \
  -d '{
    "email": "usuario@exemplo.com",
    "subject": "Seu link de acesso",
    "body": "Entre aqui: {{link}}\n"
  }'
```

### Response — Solicitar (200 genérico se request válido)

```http
HTTP/1.1 200 OK
```
```json
{
  "message": "if the email exists, a magic link will be sent"
}
```

### Request — Consumir Magic Link

```bash
curl -X POST https://auth.example.com/v1/auth/magic-link/consume \
  -H "Content-Type: application/json" \
  -d '{
    "token": "<magic_token>"
  }'
```

### Response — Consumir Sucesso (sem 2FA)

```http
HTTP/1.1 200 OK
```
```json
{
  "access_token": "<access_token>",
  "refresh_token": "<refresh_token>",
  "token_type": "Bearer",
  "expires_in": 900
}
```

### Response — Consumir com 2FA

```http
HTTP/1.1 200 OK
```
```json
{
  "requires_2fa": true,
  "challenge_token": "<challenge_token>"
}
```

Após receber `requires_2fa`, siga o [Fluxo 2FA](#fluxo-login-com-2fa) com o `challenge_token`.

### Response — Consumir Erros

| HTTP | Body | Causa |
|------|------|-------|
| 400 | `{"error": "invalid request"}` | JSON malformado ou campo ausente |
| 401 | `{"error": "invalid or expired token"}` | Token não encontrado, já usado, expirado (TTL: 15 min), ou usuário desabilitado |
| 500 | `{"error": "internal error"}` | Erro interno |

### Diagrama de Sequência

```
┌────────┐     ┌─────────────┐     ┌────────────┐     ┌───────┐
│ Client │     │ Product BFF │     │ Janus      │     │ Email │
└───┬────┘     └──────┬──────┘     └─────┬──────┘     └───┬───┘
    │  pede magic     │                  │                │
    │────────────────>│                  │                │
    │                 │ POST /magic-link │                │
    │                 │ service key +    │                │
    │                 │ email/subject/   │                │
    │                 │ body {{link}}    │                │
    │                 │─────────────────>│                │
    │                 │ 200 genérico     │ outbox→SMTP    │
    │                 │<─────────────────│───────────────>│
    │  ok             │                  │                │
    │<────────────────│                  │                │
    │  clica link     │                  │                │
    │<──────────────────────────────────────────────────│
    │ POST /magic-link/consume {token}   │                │
    │───────────────────────────────────>│                │
    │ {access...} ou {requires_2fa...}   │                │
    │<───────────────────────────────────│                │
    ▼                 ▼                  ▼                ▼
```

---

## Service Key — Uso Exclusivo Server-Side

**⚠️ CRÍTICO: Service keys NUNCA devem estar no browser, app mobile, ou qualquer código client-side.**

Service keys são segredos de máquina para o backend do produto chamar CRUD, invites e pedidos de e-mail (magic-link / password-forgot). Se vazarem, um atacante pode criar/desabilitar usuários e disparar e-mails com copy arbitrária no From do Janus.

### Uso Correto

```
┌──────────┐       ┌─────────────┐       ┌────────────┐
│ Browser  │──────>│ Seu Backend │──────>│ Janus      │
│ (SPA)    │       │ (BFF/API)   │       │            │
└──────────┘       └─────────────┘       └────────────┘
     │                   │                     │
     │ request sem       │ Authorization:      │
     │ service key       │ Bearer <SERVICE_KEY>│
     │                   │                     │
```

### Endpoints que Requerem Service Key

- `POST /v1/users` — criar usuário
- `GET /v1/users` — listar usuários
- `GET /v1/users/:id` — obter usuário
- `PATCH /v1/users/:id` — atualizar/desabilitar usuário
- `POST /v1/invites` — criar convite (`email` + `subject` + `body` com `{{link}}`)
- `POST /v1/auth/magic-link` — pedir magic link (`email` + `subject` + `body` com `{{link}}`)
- `POST /v1/password/forgot` — pedir recover (`email` + `subject` + `body` com `{{link}}`)

### E-mail: template do produto

O Janus **não** tem copy de produto hardcoded. O backend envia `subject`/`body`; o body **deve** conter `{{link}}` (Janus substitui pela URL com token). Sem placeholder → `422`. Entrega via `mail_outbox` + worker (SMTP) ou stub em dev.

### Exemplo Server-Side (Node.js)

```javascript
// Backend (Node.js) — NUNCA exponha isso ao front
const SERVICE_KEY = process.env.AUTH_SERVICE_KEY;

async function createInvite(email) {
  const response = await fetch('https://auth.example.com/v1/invites', {
    method: 'POST',
    headers: {
      'Authorization': `Bearer ${SERVICE_KEY}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({
      email,
      subject: 'Convite',
      body: 'Ola,\n\nAceite: {{link}}\n',
    }),
  });

  return response.json();
}
```

---

## API Keys — Verificação Server-Side

API key é a credencial que um **sistema terceiro** usa para chamar o **backend do produto** — nunca o Janus. O Janus guarda e verifica a chave e devolve **só identidade**; **quem autoriza é o produto** (sem scopes/roles na resposta). Todas as rotas `/v1/api-keys*` exigem **service key** (`ServiceKeyAuth`), então só o backend do produto as chama — nunca o browser nem o terceiro.

| Método | Rota | Uso |
|---|---|---|
| POST | `/v1/api-keys` | criar: `{owner_user_id, audience, audience_type?: "text", expires_in_days?: 1..365 \| null, name?}` → `201 {key, api_key}` |
| GET | `/v1/api-keys?owner_user_id=&audience=` | listar metadados (nunca hash nem chave crua) → `200 {api_keys}` |
| POST | `/v1/api-keys/:id/revoke` | revogar, body opcional `{audience}` → `200 {api_key}` · `404 api key not found` |
| PATCH | `/v1/api-keys/:id` | renomear `{name, audience?}` → `200 {api_key}` · outro campo → `400 only name is editable` · `404 api key not found` |
| POST | `/v1/api-keys/verify` | `{key, audience}` → `200 {valid, key_id, owner_user_id, audience}` · `401 invalid api key` |

Regras:

- A chave crua (`jns_` + 64 hex) aparece **uma única vez**, no `201` do create. O Janus guarda só o hash BLAKE3; o produto também não deve guardar nem logar a chave crua.
- `expires_in_days` ausente/`null` = nunca expira; fora de `1..365` → `400 expires_in_days must be between 1 and 365`.
- `audience_type` só aceita `"text"` (reservado para um 2º tipo de verificação futuro).
- Verify responde um `401 {"error":"invalid api key"}` **idêntico** para chave desconhecida, sem prefixo `jns_`, revogada, expirada, dono desabilitado ou audience diferente — não tente distinguir o motivo.
- O produto pode separar o tipo de credencial pelo prefixo do bearer: `jns_` = API key (verificar no Janus com a própria `audience`), `eyJ` = JWT de usuário.

```javascript
// Backend do produto (nunca no browser)
async function verifyApiKey(key) {
  const res = await fetch(`${JANUS_URL}/v1/api-keys/verify`, {
    method: 'POST',
    headers: {
      'Authorization': `Bearer ${process.env.JANUS_SERVICE_KEY}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ key, audience: 'meu-produto' }),
  });
  if (res.status === 401) return null; // invalid api key
  if (!res.ok) throw new Error('identity service unavailable');
  return res.json(); // { valid, key_id, owner_user_id, audience } — o produto decide o que permitir
}
```

---

## Impacto de Usuário Desabilitado

Quando um admin desabilita um usuário via `PATCH /v1/users/:id` com `disabled_at`:

| Token | Comportamento |
|-------|---------------|
| `refresh_token` | **Revogado imediatamente** — qualquer tentativa de refresh retorna 401 `invalid refresh token` |
| `access_token` | **Permanece válido até TTL** (~15 min) — o middleware não re-verifica `disabled_at` a cada request |

### Implicações para o Cliente

1. **Logout não é instantâneo:** Um usuário desabilitado pode continuar usando o sistema por até 15 minutos com um access token já emitido.

2. **Para forçar logout imediato** em sistemas críticos, considere:
   - Reduzir `ACCESS_TOKEN_TTL` (trade-off: mais refreshes)
   - Implementar blacklist de `jti` no seu sistema (fora do escopo deste serviço)
   - Aceitar o delay de 15 minutos (adequado para maioria dos casos)

3. **Refresh falha imediatamente:** Mesmo com access válido, o usuário não conseguirá renovar. Após expirar, será forçado a fazer login (que falhará).

---

## Referência de Erros

### Erros de Autenticação (401)

| Erro | Endpoint(s) | Significado |
|------|-------------|-------------|
| `missing authorization header` | Qualquer protegido | Header `Authorization` ausente |
| `invalid authorization header` | Qualquer protegido | Formato inválido (esperado: `Bearer <token>`) |
| `invalid token` | Qualquer com JWT | JWT inválido, expirado, ou assinatura incorreta |
| `invalid service key` | CRUD / invites / magic-link / forgot | Service key não reconhecida |
| (422) `body must contain {{link}}` | invites / magic-link / forgot | Template do produto sem placeholder |
| `invalid credentials` | Login, 2FA disable | Email/senha incorretos, conta sem senha ou conta desabilitada |
| `invalid refresh token` | Refresh | Token não encontrado, já usado, ou usuário desabilitado |
| `refresh token expired` | Refresh | TTL expirado |
| `invalid or expired token` | Magic consume, Reset | Token one-shot inválido/expirado/usado |
| `invalid or expired challenge` | 2FA verify | Challenge expirado (5 min) |
| `invalid or expired invite` | Accept invite | Convite inválido/expirado/usado |
| `invalid code` | 2FA verify/enable | Código TOTP incorreto |
| `2FA not enabled` | 2FA verify | Usuário não tem 2FA |

### Erros de Validação (400)

| Erro | Significado |
|------|-------------|
| `invalid request` | JSON malformado ou campos obrigatórios ausentes |
| `password must be at least 8 characters` | Senha muito curta |
| `password or code required` | 2FA disable sem autenticação |
| `2FA already enabled` | Tentativa de habilitar 2FA já ativo |
| `2FA not enabled` | Tentativa de desabilitar 2FA inativo |
| `setup 2FA first by calling without code` | Enable 2FA com código antes de gerar secret |

### Erros de Conflito (409)

| Erro | Significado |
|------|-------------|
| `email already exists` | Email já cadastrado |
| `account already exists` | Invite para conta já ativa |

### Outros

| HTTP | Erro | Significado |
|------|------|-------------|
| 404 | `user not found` | ID de usuário não existe |
| 429 | `account temporarily locked` | Lockout por tentativas falhas |
| 500 | `internal error` | Erro interno do servidor |
| 503 | `server busy` | Fila de hash de senha cheia, só em login, `POST /v1/users` com senha, accept de convite, reset de senha e desligar 2FA com senha. Vem com `Retry-After: 1`: espere e tente de novo, não trate como erro de credencial |

---

## Anti-Patterns (Checklist)

Use esta lista para code review de integrações:

### ❌ Service Key no Client-Side

```javascript
// ERRADO — nunca faça isso
const response = await fetch('/v1/users', {
  headers: { 'Authorization': `Bearer ${VITE_SERVICE_KEY}` } // ← VAZOU
});
```

**Correção:** Mova chamadas CRUD para seu backend.

### ❌ Refresh em Qualquer 401

```javascript
// ERRADO — trata todo 401 como "token expirou"
async function fetchWithAuth(url) {
  const res = await fetch(url, { headers: { Authorization: `Bearer ${token}` }});
  if (res.status === 401) {
    await refresh(); // E se for 401 de permissão do produto?
    return fetchWithAuth(url); // Loop infinito em recurso não autorizado!
  }
}
```

**Correção:** Use verificação proativa de `exp` local + body/header matching para auth 401. Product 401 (permissão negada, tenant errado) não deve disparar refresh.

### ❌ Só Verificar Body sem Check Local de Exp

```javascript
// ERRADO — product API pode retornar 401 genérico sem body padronizado
async function isAuthError(response) {
  const body = await response.clone().json();
  return AUTH_ERRORS.has(body.error); // false se product API não segue contrato!
}
// → Cliente nunca faz refresh → fica preso
```

**Correção:** Verifique `exp` localmente **antes** de cada requisição. O check proativo resolve o caso de product APIs com 401 genérico.

### ❌ Loop Infinito de Refresh

```javascript
// ERRADO — pode loopar para sempre
async function fetchWithAuth(url) {
  const res = await fetch(url, { headers: { Authorization: `Bearer ${token}` }});
  if (res.status === 401) {
    await refresh(); // e se refresh também der 401?
    return fetchWithAuth(url); // loop infinito!
  }
}
```

**Correção:** Use flags `isRefreshing` e `refreshFailed` como mostrado na seção [Refresh](#fluxo-refresh-com-proteção-contra-loop-infinito).

### ❌ Ignorar `requires_2fa`

```javascript
// ERRADO — assume que login sempre retorna tokens
const { access_token } = await login(email, password);
localStorage.setItem('token', access_token); // undefined se 2FA!
```

**Correção:** Verifique `requires_2fa` antes de acessar tokens.

```javascript
const result = await login(email, password);
if (result.requires_2fa) {
  redirectTo2FA(result.challenge_token);
} else {
  storeTokens(result);
}
```

### ❌ Tratar Magic Link 200 como Erro

```javascript
// ERRADO — 200 não significa que email existe
const res = await requestMagicLink(email);
if (res.message.includes('will be sent')) {
  showSuccess('Enviamos o link!'); // ← OK
} else {
  showError('Email não encontrado'); // ← NUNCA acontece, sempre 200
}
```

**Correção:** Sempre exiba mensagem genérica de sucesso. A API nunca revela se o email existe.

### ❌ Não Descartar Refresh Token Antigo

```javascript
// ERRADO — guarda token que já foi invalidado
const newTokens = await refresh(oldRefreshToken);
tokens.push(newTokens.refresh_token); // acumula tokens inválidos!
```

**Correção:** Substitua, não acumule.

```javascript
const newTokens = await refresh(currentRefreshToken);
currentRefreshToken = newTokens.refresh_token; // substitui
```

### ❌ Retry Infinito no 401

```javascript
// ERRADO — retenta para sempre
async function fetchWithRetry(url, retries = Infinity) {
  // ...
}
```

**Correção:** Máximo 1 retry após refresh bem-sucedido. Se refresh falhar, logout.

### ❌ Refresh Sem Verificar se Já Está em Andamento

```javascript
// ERRADO — múltiplos refreshes simultâneos
interceptor.onError = async (error) => {
  if (error.status === 401) {
    await refresh(); // 5 requests falham = 5 refreshes!
  }
};
```

**Correção:** Use mutex/flag `isRefreshing` e fila de requests pendentes.

### ❌ Refresh Sem Coordenação Multi-Tab

```javascript
// ERRADO — flag isRefreshing só existe nesta tab
let isRefreshing = false;

async function handleUnauthorized() {
  if (isRefreshing) return; // Não protege contra OUTRA tab
  isRefreshing = true;
  await refresh(); // Tab A e Tab B enviam o mesmo refresh token!
  // → Reuse detection → família revogada → logout forçado
}
```

**Correção:** Use `navigator.locks` ou leader-election via localStorage + `BroadcastChannel` para sincronizar refresh entre tabs. Veja implementação na seção [Refresh](#fluxo-refresh-com-proteção-contra-loop-infinito).

### ❌ Logout Só Local (Não Chama API)

```javascript
// ERRADO — refresh token continua válido no servidor
function logout() {
  localStorage.removeItem('refresh_token');
  window.location.href = '/login';
  // Atacante com refresh token ainda pode usá-lo por até 14 dias!
}
```

**Correção:** Sempre chame `POST /v1/auth/logout` com Bearer access antes de limpar storage. Se access já expirou, faça best-effort (a chamada falhará, mas limpe local de qualquer forma — refresh ficará ativo até TTL ou reuse detection).

```javascript
async function logout() {
  if (accessToken) {
    try {
      await fetch(`${AUTH_BASE_URL}/v1/auth/logout`, {
        method: 'POST',
        headers: { 'Authorization': `Bearer ${accessToken}` },
      });
    } catch { /* best-effort */ }
  }
  clearTokens();
  window.location.href = '/login';
}
```

---

## Logout

Para logout explícito do usuário. **Importante:** sempre chame a API antes de limpar tokens locais.

### Request

```bash
curl -X POST https://auth.example.com/v1/auth/logout \
  -H "Authorization: Bearer <access_token>"
```

### Response

```http
HTTP/1.1 200 OK
```
```json
{
  "message": "logged out"
}
```

### Comportamento

- Revoga **todos** os refresh tokens do usuário (server-side)
- O access token atual continua válido até expirar (stateless), mas não poderá ser renovado
- Se não chamar a API, o refresh token permanece válido por até 14 dias (ou até reuse detection)

### Implementação Correta

```javascript
async function logout() {
  // 1. Tenta revogar no servidor (best-effort)
  if (accessToken) {
    try {
      await fetch('https://auth.example.com/v1/auth/logout', {
        method: 'POST',
        headers: { 'Authorization': `Bearer ${accessToken}` },
      });
    } catch {
      // Se access já expirou, a chamada falha.
      // Refresh fica ativo até TTL/reuse, mas não há como revogar sem access válido.
    }
  }

  // 2. Limpa storage local
  clearTokens();

  // 3. Notifica outras tabs (se usando BroadcastChannel)
  tokenChannel.postMessage({ type: 'LOGGED_OUT' });

  // 4. Redireciona
  window.location.href = '/login';
}
```

### E se o access já expirou?

Se o usuário ficou inativo e o access expirou antes de clicar "Sair":

1. A chamada ao logout falhará com 401
2. Limpe os tokens locais de qualquer forma
3. O refresh token permanecerá ativo no servidor até:
   - Seu TTL de 14 dias expirar, ou
   - Alguém tentar usá-lo (reuse detection se já foi usado)

Para cenários de alta segurança, considere chamar logout **antes** do access expirar (ex: em `beforeunload` ou timeout).

---

## GET /me

Obtém informações do usuário autenticado.

### Request

```bash
curl https://auth.example.com/v1/me \
  -H "Authorization: Bearer <access_token>"
```

### Response

```http
HTTP/1.1 200 OK
```
```json
{
  "id": "uuid-v4-do-usuario",
  "email": "usuario@exemplo.com",
  "nome": "Nome do Usuário",
  "2fa_enabled": false
}
```

**Nota:** Não retorna roles — autorização é responsabilidade do sistema que consome o JWT.
