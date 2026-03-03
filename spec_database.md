# SecureChat — Specifica Realizzativa: Database

**Versione:** 1.0 | **Data:** Marzo 2026
**Storage:** PostgreSQL 16 (persistente) + Redis 7 (temporaneo)

---

## 1. Architettura di Storage

Il layer di persistenza è diviso in due engine con responsabilità distinte e non sovrapponibili. La scelta riflette la natura dei dati gestiti.

| Criterio | PostgreSQL 16 | Redis 7 |
|---|---|---|
| Tipo di dati | Strutturati, relazionali, a lungo termine | Temporanei, key-value, con TTL nativo |
| Durabilità | ACID completo, WAL, fsync | Configurabile (AOF/RDB), perdita accettabile |
| Ciclo di vita | Permanente (con soft delete) | Auto-espirante per design |
| Contenuto | Users, key bundles, revocation log | Messaggi pending, sessioni WS, challenges |
| Query | SQL con join, indici, transazioni | O(1) get/set, O(log N) sorted set |
| Backup | pg_dump, WAL archiving | Non critico — dati volatili by design |

> **Principio zero-knowledge:** nessuna delle due store contiene mai testo in chiaro dei messaggi, chiavi private, o informazioni che permettano al server di leggere il contenuto delle comunicazioni.

---

## 2. Schema PostgreSQL

### 2.1 Tabella: `users`

Contiene il profilo minimale di ogni utente registrato. Il server non ha bisogno di sapere altro.

```sql
CREATE TABLE users (
    id          UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    username    TEXT        NOT NULL UNIQUE,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    is_active   BOOLEAN     NOT NULL DEFAULT FALSE
    -- FALSE finché POST /register/verify non va a buon fine
);

CREATE INDEX idx_users_username ON users(username);
```

| Colonna | Tipo | Constraint | Descrizione |
|---|---|---|---|
| `id` | UUID | PK, gen_random_uuid() | Identificatore univoco — mai esposto come intero sequenziale |
| `username` | TEXT | NOT NULL, UNIQUE | 3-32 caratteri, validato a livello applicativo |
| `created_at` | TIMESTAMPTZ | NOT NULL, DEFAULT NOW() | Timestamp con timezone |
| `is_active` | BOOLEAN | NOT NULL, DEFAULT FALSE | Diventa TRUE solo dopo verifica challenge |

> Non viene memorizzato né email né numero di telefono. L'identità è solo username + keypair crittografica.

---

### 2.2 Tabella: `key_bundles`

Contiene le chiavi pubbliche degli utenti. La `exchange_key` è firmata dall'`identity_key` per garantirne la coerenza — il server verifica questa firma durante la registrazione.

```sql
CREATE TABLE key_bundles (
    id                      UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id                 UUID        NOT NULL REFERENCES users(id),

    -- Ed25519 public key (32 bytes) — per verifica firme e autenticazione
    identity_key            BYTEA       NOT NULL,

    -- X25519 public key (32 bytes) — per ECDH key agreement
    exchange_key            BYTEA       NOT NULL,

    -- Ed25519 firma di exchange_key fatta con identity_key (64 bytes)
    -- Prova che le due chiavi appartengono allo stesso possessore
    exchange_key_signature  BYTEA       NOT NULL,

    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at              TIMESTAMPTZ,         -- NULL = chiave ancora valida

    -- Solo un key bundle attivo per utente alla volta
    CONSTRAINT one_active_bundle_per_user
        EXCLUDE USING btree (user_id WITH =)
        WHERE (revoked_at IS NULL)
);

CREATE INDEX idx_key_bundles_user_active
    ON key_bundles(user_id)
    WHERE revoked_at IS NULL;
```

| Colonna | Tipo | Lunghezza | Descrizione |
|---|---|---|---|
| `id` | UUID | 16 bytes | PK |
| `user_id` | UUID | 16 bytes | FK → users.id |
| `identity_key` | BYTEA | 32 bytes | Ed25519 public key |
| `exchange_key` | BYTEA | 32 bytes | X25519 public key |
| `exchange_key_signature` | BYTEA | 64 bytes | Ed25519 firma di exchange_key |
| `created_at` | TIMESTAMPTZ | 8 bytes | Data di registrazione della chiave |
| `revoked_at` | TIMESTAMPTZ | 8 bytes (nullable) | NULL = attiva, valorizzata = revocata |

---

### 2.3 Tabella: `registration_challenges`

Challenge monouso per il flusso di registrazione. Ogni record ha vita breve (5 minuti) e viene marcato come usato dopo il primo utilizzo. In produzione i challenge attivi vivono su Redis (TTL nativo), questa tabella funge da audit log.

```sql
CREATE TABLE registration_challenges (
    user_id     UUID        NOT NULL REFERENCES users(id),
    challenge   BYTEA       NOT NULL,  -- 32 bytes random
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at  TIMESTAMPTZ NOT NULL,  -- created_at + 5 minuti
    used_at     TIMESTAMPTZ,           -- NULL = non ancora usato
    PRIMARY KEY (user_id)
);
```

**Monouso:** il server controlla che `used_at IS NULL` prima di accettare una firma. Dopo la verifica, imposta `used_at = NOW()`. Questo previene replay attack sul challenge.

---

### 2.4 Tabella: `key_revocation_log`

Log **append-only** delle revoche. Non viene mai cancellato — serve come audit trail per rilevare pattern anomali (rotazioni frequenti = possibile compromissione) e per la futura implementazione di Key Transparency.

```sql
CREATE TABLE key_revocation_log (
    id              UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    key_bundle_id   UUID        NOT NULL REFERENCES key_bundles(id),
    user_id         UUID        NOT NULL REFERENCES users(id),
    revoked_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    reason          TEXT        -- 'device_lost' | 'rotation' | 'compromise' | NULL
);

-- Indice per audit: tutte le revoche di un utente in ordine cronologico
CREATE INDEX idx_revocation_log_user
    ON key_revocation_log(user_id, revoked_at DESC);
```

> **Regola di integrità:** nessun processo ha permessi di `DELETE` o `UPDATE` su questa tabella. Solo `INSERT` è consentito all'utente applicativo PostgreSQL.

---

## 3. Schema Redis

Redis gestisce tutti i dati a vita breve. La feature chiave è il **TTL nativo**: i dati scadono automaticamente senza job di cleanup schedulati.

### 3.1 Messaggi Pending

Ogni messaggio in attesa di consegna è un Hash Redis con TTL. La chiave include sia il `recipient_id` che il `message_id` per rendere possibile il lookup diretto.

```
# Struttura chiave
msg:{recipient_uuid}:{message_uuid}   →   Hash

# Campi dell'Hash
{
    sender_id:      "uuid"
    ciphertext:     "base64"   -- payload opaque, mai letto dal server
    nonce:          "base64"   -- 12 bytes (ChaChaPoly) o 24 bytes (XChaCha20)
    ephemeral_key:  "base64"   -- X25519 ephemeral pubkey (32 bytes)
    sent_at:        "unix_timestamp_ms"
}

TTL: 2592000  -- 30 giorni in secondi
```

### 3.2 Indice Messaggi per Destinatario

Sorted Set che permette di listare tutti i messaggi pending di un utente ordinati per timestamp, senza fare `SCAN` sull'intero keyspace Redis.

```
pending:{recipient_uuid}   →   SortedSet
    member: "{message_uuid}"
    score:  unix_timestamp_ms

# TTL: nessuno — gestito implicitamente
# Quando un messaggio viene cancellato:
#   1. DEL msg:{recipient}:{message_id}
#   2. ZREM pending:{recipient} {message_id}
```

### 3.3 Sessioni WebSocket

Mappa `user_id` → informazioni sulla connessione WebSocket attiva. Il TTL è breve e viene rinnovato ad ogni heartbeat. Se il server crasha senza inviare il frame di close, la sessione scade automaticamente entro 60 secondi.

```
ws_session:{user_uuid}   →   Hash
{
    server_instance: "uuid"       -- utile in deploy multi-nodo con Redis Cluster
    connected_at:    "unix_timestamp"
}

TTL: 60  -- rinnovato ad ogni heartbeat (ogni 30s)
```

### 3.4 Challenge di Registrazione

Versione Redis dei challenge — usata in produzione per il TTL automatico. La tabella PostgreSQL `registration_challenges` funge da audit log in background.

```
reg_challenge:{user_uuid}   →   String
    value: "base64(32 random bytes)"

TTL: 300  -- 5 minuti, poi scade automaticamente
```

---

## 4. Ciclo di Vita dei Dati

### 4.1 Ciclo di Vita di un Messaggio

| Evento | Azione Redis | Azione PostgreSQL |
|---|---|---|
| `POST /messages` ricevuto | `HSET msg:{r}:{id} ...`, `ZADD pending:{r} ts id` | Nessuna |
| Client online (WS push) | `HGETALL msg:{r}:{id}` per il push | Nessuna |
| Client offline (fetch) | `ZRANGE pending:{r}` per listing, `HGETALL` per payload | Nessuna |
| Client ACK (`DELETE /messages/{id}`) | `DEL msg:{r}:{id}`, `ZREM pending:{r} {id}` | Nessuna |
| TTL scaduto (30 giorni, no ACK) | Cancellazione automatica da Redis | Nessuna |

> **PostgreSQL non è mai coinvolto nel ciclo di vita dei messaggi.** I messaggi non lasciano mai Redis verso storage persistente — è by design.

### 4.2 Ciclo di Vita di una Keypair

| Evento | Azione PostgreSQL |
|---|---|
| Registrazione completata | `INSERT key_bundles` (revoked_at = NULL) |
| Rotazione / revoca | `UPDATE key_bundles SET revoked_at = NOW()` + `INSERT key_revocation_log` + `INSERT key_bundles` (nuovo record) |
| Cancellazione account | `UPDATE users SET is_active = FALSE` (soft delete) + `UPDATE key_bundles SET revoked_at = NOW()` |

Le chiavi revocate non vengono mai cancellate dal DB — rimangono come record storici nel `key_revocation_log` per audit e futura implementazione di Key Transparency.

---

## 5. Migration Strategy

Tutte le migration sono gestite con `sqlx-cli` e sono embedded nel binario server. Si eseguono automaticamente all'avvio in sviluppo, manualmente con approvazione in produzione.

### 5.1 Ordine delle Migration

| File | Contenuto |
|---|---|
| `001_users.sql` | `CREATE TABLE users` + indice su username |
| `002_key_bundles.sql` | `CREATE TABLE key_bundles` + EXCLUDE constraint + indice parziale |
| `003_registration_challenges.sql` | `CREATE TABLE registration_challenges` |
| `004_key_revocation_log.sql` | `CREATE TABLE key_revocation_log` + indice audit |
| `005_revoke_permissions.sql` | `REVOKE DELETE, UPDATE ON key_revocation_log FROM app_user` |

### 5.2 Utenti PostgreSQL

| Utente | Permessi | Uso |
|---|---|---|
| `securechat_app` | SELECT, INSERT, UPDATE, DELETE su `users` e `key_bundles`. Solo INSERT su `key_revocation_log`. SELECT su `registration_challenges`. | Utente dell'applicazione server a runtime |
| `securechat_migration` | Full DDL | CI/CD e deploy — non usato a runtime |
| `securechat_readonly` | SELECT su tutte le tabelle | Monitoring, query di debug |

---

## 6. Indici e Performance

### 6.1 Indici PostgreSQL

| Tabella | Indice | Tipo | Query servita |
|---|---|---|---|
| `users` | `idx_users_username` | B-Tree | `GET /keys/{username}` — lookup per username |
| `key_bundles` | `idx_key_bundles_user_active` | B-Tree parziale (`WHERE revoked_at IS NULL`) | `GET /keys/{username}` — solo chiave attiva |
| `key_revocation_log` | `idx_revocation_log_user` | B-Tree composito (user_id, revoked_at DESC) | Audit: storia revoche per utente |

### 6.2 Pattern Redis

| Operazione | Complessità | Note |
|---|---|---|
| Invio messaggio | O(log N) | `ZADD` sul sorted set `pending:{recipient}` |
| Lista pending per utente | O(log N + M) | `ZRANGE` con score range |
| Fetch singolo messaggio | O(1) | `HGETALL msg:{r}:{id}` |
| ACK e cancellazione | O(log N) | `DEL` + `ZREM` — eseguiti in pipeline |
| Check sessione WS | O(1) | `HGET ws_session:{user}` |

---

## 7. Configurazione e Sicurezza

### 7.1 Configurazione PostgreSQL

| Parametro | Valore Raccomandato | Motivazione |
|---|---|---|
| `max_connections` | 100 | Con connection pool (pgBouncer) è sufficiente |
| `shared_buffers` | 25% RAM | Cache query — regola empirica PostgreSQL |
| `wal_level` | `replica` | Necessario per point-in-time recovery |
| `log_min_duration_statement` | `1000ms` | Log solo query lente — no privacy leak |
| `log_connections` | `off` | No log IP client nei log PostgreSQL |
| `ssl` | `on` | TLS obbligatorio per connessioni remote |

### 7.2 Configurazione Redis

| Parametro | Valore Raccomandato | Motivazione |
|---|---|---|
| `appendonly` | `yes` | AOF per durabilità |
| `appendfsync` | `everysec` | Balance tra durabilità e performance |
| `requirepass` | (stringa forte) | Autenticazione obbligatoria |
| `bind` | `127.0.0.1` | Non esporre Redis su interfacce pubbliche |
| `maxmemory-policy` | `allkeys-lru` | Eviction policy — libera i dati meno recenti |
| `maxmemory` | `2gb` | Limite esplicito — previene OOM del sistema |

### 7.3 Cosa Non Viene Mai Salvato

- Testo in chiaro di qualsiasi messaggio
- Chiavi private degli utenti
- Indirizzi IP nei log applicativi
- Grafo delle conversazioni (chi ha scritto a chi)
- Storico dei messaggi (cancellati all'ACK, TTL in Redis)
