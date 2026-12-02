# Recomendação: migrar hashing de senha de bcrypt para Argon2id

## Por que isso está sendo proposto

O Janus usa hoje **bcrypt** para hash de senha (`features/auth/handler.go`,
`features/password/handler.go`, custo 12) e **SHA-256** para tokens de alta
entropia (api keys, refresh tokens, magic links, 2FA challenge — ver
`internal/models/models.go:HashToken`). Essa escolha **não é o stack pessoal
do autor** (Argon2id + Blake2/Blake3 + AES/Twofish) e não há indício no
código ou no histórico de que tenha sido uma decisão deliberada — tudo
indica boilerplate herdado de tutorial/template Go/Gin, que tradicionalmente
usa `bcrypt` + `crypto/sha256` por serem as opções "óbvias" da stdlib/extended
stdlib.

**Não foi para reduzir dependências.** `golang.org/x/crypto` já é dependência
direta do projeto (`go.mod`) justamente por causa do bcrypt. Argon2id
(`golang.org/x/crypto/argon2`) e Blake2b/Blake2s
(`golang.org/x/crypto/blake2b`, `blake2s`) vivem no **mesmo módulo** — trocar
não adiciona nenhuma lib nova ao `go.sum`.

## Evidência do problema (teste de carga, ver `Stress/Resultados.md`)

Benchmark em Go, 1 núcleo, máquina sem carga:

| Algoritmo | ms/hash | hashes/s (2 CPUs) | memória |
|---|---|---|---|
| Bcrypt10 | 50 | 40 | ~4 KiB |
| Bcrypt12 (atual, produção) | 197 | 10 | ~4 KiB |
| Argon2id_19M_t2 | 20 | 102 | 19 MiB |
| Argon2id_46M_t1 | 29 | 70 | 46 MiB |
| Argon2id_64M_t3 | 105 | 19 | 64 MiB |

Impacto observado sob carga:
- **Login tem teto fixo de ~9 req/s** com 2 CPUs (bcrypt12 satura a CPU, não
  o banco).
- Com 200 logins em paralelo, o resto do Janus sofre colateralmente:
  `/health` e `/v1/api-keys/verify` vão de p50 7ms para **4,3–5,1s** (~700x).
- Argon2id nos parâmetros mínimos OWASP é **~10x mais barato** (20ms vs
  197ms) → daria ~100 logins/s em vez de ~10, com os mesmos 2 CPUs.

## Recomendação

### 1. Senhas (`password_hash` em `users`): bcrypt → Argon2id

Pontos de código a trocar:
- `features/auth/handler.go`: `dummyPasswordHash()` (linha 72-77) e a
  comparação em `Login()` (linha 105).
- `features/password/handler.go`: `bcrypt.GenerateFromPassword` em
  `Reset()` (linha 110), const `BcryptCost` (linha 21).
- Testes que geram hash de senha diretamente (`handler_test.go` dos dois
  pacotes) precisam gerar com o novo algoritmo.

Parâmetros sugeridos (OWASP mínimo, ponto 2 da tabela):
```go
import "golang.org/x/crypto/argon2"

const (
    argonTime    = 2         // iterações
    argonMemory  = 19 * 1024 // KiB (19 MiB)
    argonThreads = 1
    argonKeyLen  = 32
)

func HashPassword(password string) (string, error) {
    salt := make([]byte, 16)
    if _, err := rand.Read(salt); err != nil {
        return "", err
    }
    hash := argon2.IDKey([]byte(password), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
    return encodePHC(salt, hash), nil // formato PHC: $argon2id$v=19$m=19456,t=2,p=1$<salt>$<hash>
}
```
Usar o formato **PHC string** (`$argon2id$v=19$m=...,t=...,p=...$salt$hash`)
para guardar tudo num campo só — permite trocar parâmetros no futuro sem
quebrar hashes antigos (a lib decodifica os parâmetros do próprio hash na
hora de comparar).

**Migração de usuários existentes**: nunca forçar rehash em massa (não dá pra
recuperar a senha em texto puro). Fazer **rehash preguiçoso**: no login, se a
senha bater e o hash armazenado ainda for bcrypt (prefixo `$2a$`/`$2b$`),
gerar o hash Argon2id na hora e atualizar a linha. Em alguns meses a base
inteira migra organicamente.

### 2. Limite de concorrência (pré-requisito, item 2 do `Resultados.md`)

Argon2id com 19 MiB por hash em voo precisa de um semáforo
(`chan struct{}` com capacidade ~ nº de CPUs) para não deixar a memória
explodir sob ataque de força bruta distribuído. Sem isso, qualquer hash de
senha (bcrypt OU argon2) ainda pode derrubar o serviço por fila ilimitada.
Responder `503` rápido quando a fila do semáforo encher, em vez de deixar o
`WriteTimeout` estourar silenciosamente (achado #7 do `Resultados.md`).

### 3. SHA-256 em tokens de alta entropia: manter (não é o mesmo problema)

`HashToken()` (api keys, refresh tokens, magic links, 2FA challenges) hash
tokens aleatórios de 256 bits gerados pelo próprio servidor — não senhas
escolhidas por humanos. Não há ataque de força bruta online viável contra
isso (o espaço de busca é astronômico), então **custo computacional alto é
desperdício puro de CPU**, não defesa. SHA-256 é apropriado aqui.

Se quiser consistência de stack mesmo assim (Blake2b/Blake3 em vez de SHA-256
para tokens), é uma troca cosmética/de performance, não de segurança — Blake2b
é mais rápido que SHA-256 em CPUs modernas e já está em `golang.org/x/crypto`
(zero dependência nova). Prioridade baixa.

### 4. Twofish / AES: sem aplicação ainda

Hoje o Janus não faz criptografia simétrica de dados em repouso (nada além
de hash). Se no futuro surgir necessidade de armazenar segredos recuperáveis
(não hash, mas enc/dec real), AES-256-GCM é a escolha natural em Go
(`crypto/aes` + `crypto/cipher`, stdlib puro, sem dependência nova) — Twofish
exigiria lib externa (`golang.org/x/crypto/twofish` existe, mas AES-GCM tem
aceleração de hardware nativa na maioria das CPUs via AES-NI, o que Twofish
não tem). Guardar essa decisão para quando houver um caso de uso real.

## Prioridade de implementação

1. Limite de concorrência de hashing (circuit breaker / semáforo + 503 rápido)
2. Migrar `password_hash` para Argon2id com rehash preguiçoso no login
3. (Opcional, baixa prioridade) Blake2b no lugar de SHA-256 para tokens, por
   consistência de stack
4. Atualizar specs (`specs/`) e testes que hardcodeiam bcrypt/`BcryptCost`

Os itens 1 e 2 mudam comportamento observável do Janus (tempo de resposta do
login, formato do hash salvo) e precisam ir junto com atualização de specs.
