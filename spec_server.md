# SecureChat — Specifica Realizzativa: Server

**Versione:** 1.0 | **Data:** Marzo 2026
**Linguaggio:** Rust | **Trasporto:** REST/JSON (gRPC-ready)

---

## 1. Overview e Principi Architetturali

Il server SecureChat è un componente **zero-knowledge**: non ha mai accesso al contenuto dei messaggi né alle chiavi private degli utenti. Il suo ruolo è esclusivamente di routing, autenticazione dell'identità (non del contenuto) e storage temporaneo.

### 1.1 Principi Guida

- **Zero-knowledge:** il server non può decifrare alcun messaggio
- **Minimo privilegio:** il server conosce solo ciò che è strettamente necessario per il routing
- **Storage temporaneo:** i messaggi vengono cancellati alla conferma di lettura del client
- **gRPC-ready:** le interfacce sono definite in modo da consentire la migrazione al trasporto gRPC senza refactoring dell'architettura
- **Stateless HTTP:** ogni richiesta porta con sé tutto il contesto necessario

### 1.2 Stack Tecnologico

| Componente | Tecnologia | Motivazione |
|---|---|---|
| Runtime | Rust (stable) | Performance, memory safety, zero-cost abstractions |
| HTTP Framework | axum 0.7 | Tower-compatible, async nativo, ergonomico |
| Async Runtime | tokio 1.x | Standard de facto per Rust async |
| ORM / Query | sqlx 0.7 | Compile-time query check, async, no ORM overhead |
| DB primario | PostgreSQL 16 | Integrità transazionale, FK, audit log |
| Cache / Temp | Redis 7 | TTL nativo per messaggi pending, sessioni WS |
| Serializzazione | serde + serde_json | De/serializzazione JSON tipizzata |
| Autenticazione | JWT (RS256) | Stateless, verificabile senza DB lookup |
| Crittografia | ed25519-dalek, x25519-dalek | Verifica firme e derivazione chiavi |
| TLS | rustls | Pure-Rust TLS, nessuna dipendenza OpenSSL |
| WebSocket | axum WS + tokio | Push real-time ai client connessi |
| Logging | tracing + tracing-subscriber | Structured logging, async-aware |
| Config | config-rs | Multi-environment, env override |
| Migration DB | sqlx-cli migrate | Embedded migrations, CI-friendly |

---

## 2. Struttura del Progetto

```
server/
├── Cargo.toml
├── Cargo.lock
├── .env.example
├── migrations/
│   ├── 001_users.sql
│   ├── 002_key_bundles.sql
│   ├── 003_registration_challenges.sql
│   └── 004_key_revocation_log.sql
├── src/
│   ├── main.rs                  # Entry point, setup router
│   ├── config.rs                # Configurazione ambiente
│   ├── error.rs                 # Tipi di errore centralizzati
│   ├── api/                     # Handler HTTP — interfaccia contrattuale
│   │   ├── mod.rs
│   │   ├── auth.rs              # POST /register, POST /register/verify, POST /auth/token
│   │   ├── keys.rs              # GET /keys/{username}, POST /keys/revoke
│   │   └── messages.rs          # POST /messages, GET /messages/pending, DELETE /messages/{id}
│   ├── services/                # Business logic — indipendente dal trasporto
│   │   ├── mod.rs
│   │   ├── auth_service.rs
│   │   ├── key_service.rs
│   │   └── message_service.rs
│   ├── models/                  # Tipi di dominio
│   │   ├── user.rs
│   │   ├── key_bundle.rs
│   │   └── message.rs
│   ├── storage/
│   │   ├── mod.rs
│   │   ├── postgres.rs          # Repository pattern su PostgreSQL
│   │   └── redis.rs             # Repository pattern su Redis
│   ├── transport/
│   │   └── websocket.rs         # WS hub per notifiche real-time
│   └── middleware/
│       ├── auth.rs              # JWT extraction e verifica
│       └── rate_limit.rs        # Rate limiting per endpoint
└── tests/
    ├── integration/
    └── fixtures/
```

> **Principio chiave:** il layer `api/` contiene solo handler che delegano immediatamente ai `services/`. Questa separazione è il prerequisito per la migrazione gRPC: i `services/` rimangono invariati, si aggiunge un layer `grpc/` che chiama gli stessi services.

---

## 3. API Contract REST/JSON

Tutti gli endpoint sono prefissati con `/api/v1`. Il versioning nell'URL garantisce backward compatibility durante la migrazione gRPC.

### 3.1 Registrazione

#### `POST /api/v1/register`

Primo step: crea l'utente e restituisce un challenge da firmare.

```json
// Request
{
  "username":               "string (3-32 chars, alphanumeric + underscore)",
  "identity_key":           "base64(Ed25519 pubkey, 32 bytes)",
  "exchange_key":           "base64(X25519 pubkey, 32 bytes)",
  "exchange_key_signature": "base64(Ed25519 sig of exchange_key, 64 bytes)"
}

// Response 201
{
  "user_id":   "uuid",
  "challenge": "base64(32 random bytes)"
}
```

#### `POST /api/v1/register/verify`

Secondo step: prova il possesso della chiave privata firmando il challenge.

```json
// Request
{
  "user_id":   "uuid",
  "signature": "base64(Ed25519 sig of challenge, 64 bytes)"
}

// Response 200
{
  "access_token": "JWT RS256",
  "token_type":   "Bearer",
  "expires_in":   3600
}
```

#### `POST /api/v1/auth/token`

Rinnovo token tramite re-firma di un nuovo challenge. Stesso pattern del verify.

---

### 3.2 Key Management

#### `GET /api/v1/keys/{username}`

Recupera il key bundle pubblico di un utente. Non richiede autenticazione (le chiavi pubbliche sono pubbliche per definizione).

```json
// Response 200
{
  "user_id":                "uuid",
  "username":               "string",
  "identity_key":           "base64(Ed25519 pubkey)",
  "exchange_key":           "base64(X25519 pubkey)",
  "exchange_key_signature": "base64",
  "created_at":             "ISO8601"
}
```

#### `POST /api/v1/keys/revoke`

Revoca il key bundle corrente e registra una nuova keypair. Richiede JWT valido.

```json
// Request
{
  "identity_key":           "base64 (nuova)",
  "exchange_key":           "base64 (nuova)",
  "exchange_key_signature": "base64",
  "revocation_reason":      "string (opzionale)"
}
```

---

### 3.3 Messaggi

#### `POST /api/v1/messages`

Invia uno o più messaggi (batch per group chat). Richiede JWT.

```json
// Request
{
  "messages": [
    {
      "recipient_id":  "uuid",
      "ciphertext":    "base64 (payload opaque, cifrato XChaCha20-Poly1305)",
      "nonce":         "base64 (24 bytes random)",
      "ephemeral_key": "base64 (X25519 ephemeral pubkey, 32 bytes)"
    }
  ]
}

// Response 202
{
  "accepted": ["uuid_message1", "uuid_message2"],
  "failed":   []
}
```

#### `GET /api/v1/messages/pending`

Recupera tutti i messaggi in attesa per l'utente autenticato. Il server **non** cancella i messaggi automaticamente — attende la `DELETE` esplicita del client (conferma di decifrazione riuscita).

```json
// Response 200
{
  "messages": [
    {
      "message_id":    "uuid",
      "sender_id":     "uuid",
      "ciphertext":    "base64",
      "nonce":         "base64",
      "ephemeral_key": "base64",
      "sent_at":       "ISO8601"
    }
  ]
}
```

#### `DELETE /api/v1/messages/{message_id}`

ACK di lettura: il client chiama questo endpoint dopo aver decifrato con successo il messaggio. Il server cancella definitivamente da Redis.

```
Response 204 No Content
```

---

### 3.4 WebSocket

#### `WS /ws/v1/connect`

Connessione WebSocket per ricezione real-time. Autenticazione tramite query param `?token=JWT` all'handshake HTTP.

```json
// Server → Client (push)
{
  "type":          "new_message",
  "message_id":    "uuid",
  "sender_id":     "uuid",
  "ciphertext":    "base64",
  "nonce":         "base64",
  "ephemeral_key": "base64",
  "sent_at":       "ISO8601"
}

// Client → Server (heartbeat)
{ "type": "ping" }

// Server → Client (heartbeat)
{ "type": "pong" }
```

---

### 3.5 Codici di Errore

| HTTP Status | Codice Interno | Descrizione |
|---|---|---|
| 400 | `INVALID_REQUEST` | Payload malformato o parametri mancanti |
| 401 | `UNAUTHORIZED` | JWT assente, scaduto o firma non valida |
| 403 | `FORBIDDEN` | JWT valido ma operazione non autorizzata |
| 404 | `NOT_FOUND` | Utente, chiave o messaggio non trovato |
| 409 | `USERNAME_TAKEN` | Username già registrato |
| 410 | `KEY_REVOKED` | La chiave pubblica richiesta è stata revocata |
| 422 | `SIGNATURE_INVALID` | Firma del challenge non valida (registrazione) |
| 429 | `RATE_LIMITED` | Troppi tentativi, retry dopo X secondi |
| 500 | `INTERNAL_ERROR` | Errore interno non gestito |

---

## 4. Piano di Migrazione gRPC

L'architettura è progettata per rendere la migrazione gRPC una sostituzione del layer di trasporto senza modifiche ai `services/`.

### 4.1 Struttura Post-Migrazione

```
src/
├── api/          # REST handlers (invariati o deprecati)
├── grpc/         # Nuovo layer gRPC — chiama gli stessi services/
│   ├── mod.rs
│   ├── auth.rs
│   ├── keys.rs
│   └── messages.rs
├── services/     # INVARIATO — zero modifiche
├── proto/        # File .proto — fonte di verità
│   └── securechat.proto
└── main.rs       # Avvia entrambi i server in parallelo (fase transitoria)
```

### 4.2 Definizione Proto (Anticipata)

```protobuf
syntax = "proto3";
package securechat.v1;

service SecureChat {
  rpc Register(RegisterRequest)             returns (RegisterResponse);
  rpc VerifyRegistration(VerifyRequest)     returns (TokenResponse);
  rpc GetPublicKey(GetKeyRequest)           returns (KeyBundle);
  rpc RevokeKey(RevokeKeyRequest)           returns (RevokeKeyResponse);
  rpc SendMessages(SendMessagesRequest)     returns (SendMessagesResponse);
  rpc AckMessage(AckRequest)               returns (AckResponse);
  // Server streaming rimpiazza WebSocket
  rpc Subscribe(SubscribeRequest)           returns (stream IncomingMessage);
}
```

**Libreria Rust:** `tonic 0.11` — genera automaticamente il codice da `.proto` via `build.rs`.

---

## 5. Considerazioni di Sicurezza del Server

### 5.1 Cosa il Server Non Persiste Mai

- Chiavi private degli utenti
- Testo in chiaro dei messaggi
- Grafo delle conversazioni (chi scrive a chi)
- Indirizzi IP dei client nei log applicativi
- Conteggio messaggi per utente (metadata sensibili)

### 5.2 Rate Limiting

| Endpoint | Limite | Finestra |
|---|---|---|
| `POST /register` | 5 req | per IP, per ora |
| `POST /register/verify` | 10 req | per user_id, per ora |
| `POST /auth/token` | 20 req | per user_id, per ora |
| `POST /messages` | 200 req | per user_id, per minuto |
| `GET /messages/pending` | 60 req | per user_id, per minuto |

### 5.3 Validazioni Critiche

- `exchange_key_signature` **deve** essere verificata server-side al momento della registrazione
- Ogni challenge ha TTL di 5 minuti ed è monouso (`used_at` viene impostato all'uso)
- JWT usa RS256 (asimmetrico): la chiave pubblica di verifica è distribuibile agli admin
- Tutti gli input base64 vengono validati per lunghezza prima della decodifica

---

## 6. Configurazione e Deploy

### 6.1 Variabili d'Ambiente

| Variabile | Default | Descrizione |
|---|---|---|
| `DATABASE_URL` | — | PostgreSQL connection string (obbligatoria) |
| `REDIS_URL` | `redis://localhost:6379` | Redis connection string |
| `JWT_PRIVATE_KEY_PATH` | — | Path chiave RSA privata per firma JWT |
| `JWT_PUBLIC_KEY_PATH` | — | Path chiave RSA pubblica per verifica JWT |
| `SERVER_HOST` | `0.0.0.0` | Indirizzo di bind |
| `SERVER_PORT` | `8080` | Porta HTTP |
| `WS_HEARTBEAT_SECS` | `30` | Intervallo ping WebSocket |
| `MSG_TTL_DAYS` | `30` | TTL messaggi pending in Redis |
| `CHALLENGE_TTL_SECS` | `300` | TTL challenge registrazione |
| `RUST_LOG` | `info` | Livello di log (trace/debug/info/warn/error) |

### 6.2 Requisiti di Sistema

- Rust stable (1.75+)
- PostgreSQL 16+
- Redis 7+
- TLS terminato a livello reverse proxy (nginx / Caddy) — il server parla HTTP internamente

### 6.3 Avvio

```bash
# Setup iniziale
sqlx database create
sqlx migrate run

# Build e run
cargo build --release
./target/release/securechat-server
```
