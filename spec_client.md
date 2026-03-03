# SecureChat — Specifica Realizzativa: Client macOS

**Versione:** 1.0 | **Data:** Marzo 2026
**Linguaggio:** Swift 5.10 | **Framework:** SwiftUI + CryptoKit

---

## 1. Overview e Principi

Il client macOS è il componente in cui risiede tutta la logica crittografica. Le chiavi private non lasciano mai il device: vengono generate localmente e conservate nel Keychain di macOS, idealmente nel Secure Enclave quando disponibile.

### 1.1 Principi Guida

- **Privacy by design:** la chiave privata non è mai serializzata su disco al di fuori del Keychain
- **Zero-trust sul server:** il client verifica sempre la coerenza delle chiavi ricevute
- **Separazione dei ruoli:** Ed25519 per firme/autenticazione, X25519 per ECDH/cifratura
- **Offline-first:** l'app funziona per la lettura dei messaggi già decifrati anche senza connessione
- **Confirmable delivery:** il messaggio viene cancellato dal server solo dopo ACK esplicito del client, che avviene solo dopo decifrazione riuscita

### 1.2 Requisiti di Sistema

- macOS 14.0+ (Sonoma)
- Xcode 15.3+
- Swift 5.10+
- Connessione TLS 1.3 verso il server

### 1.3 Dipendenze

| Libreria | Versione | Uso |
|---|---|---|
| CryptoKit | system (Apple) | X25519 ECDH, Ed25519 sign/verify, HKDF, ChaCha20-Poly1305 |
| Security.framework | system (Apple) | Keychain access, Secure Enclave |
| Network.framework | system (Apple) | WebSocket nativo NWConnection |
| SwiftUI | system (Apple) | UI dichiarativa |
| Combine / async-await | system (Apple) | Reactive bindings e concorrenza |

> **Zero dipendenze di terze parti** — solo framework Apple. Questo minimizza la superficie di attacco e semplifica l'audit di sicurezza.

---

## 2. Struttura del Progetto Xcode

```
SecureChat-macOS/
├── SecureChat.xcodeproj/
├── SecureChatApp.swift              # @main, WindowGroup
├── Features/
│   ├── Registration/
│   │   ├── RegistrationView.swift
│   │   └── RegistrationViewModel.swift
│   ├── KeyManagement/
│   │   ├── KeyGenerationView.swift   # UI per creazione keypair
│   │   └── KeyFingerprintView.swift  # Mostra fingerprint per verifica OOB
│   ├── Contacts/
│   │   ├── ContactsView.swift
│   │   ├── AddContactView.swift      # Fetch e verifica chiave contatto
│   │   └── ContactStore.swift        # @Observable, persiste su CoreData
│   └── Chat/
│       ├── ChatListView.swift
│       ├── ChatView.swift
│       └── ChatViewModel.swift
├── Services/
│   ├── CryptoService.swift           # CORE: tutte le operazioni crittografiche
│   ├── KeychainService.swift         # Wrapper Keychain / Secure Enclave
│   ├── APIClient.swift               # HTTP REST client tipizzato
│   └── WebSocketClient.swift         # NWConnection WebSocket
├── Models/
│   ├── User.swift
│   ├── Contact.swift
│   ├── Message.swift                 # Incluso stato: pending/delivered/read
│   └── KeyBundle.swift
├── Persistence/
│   ├── SecureChatContainer.swift     # CoreData stack
│   └── SecureChat.xcdatamodeld/
└── Resources/
    └── Assets.xcassets/
```

---

## 3. CryptoService — Componente Centrale

`CryptoService` è il cuore dell'applicazione. Ogni operazione crittografica passa da qui. Non ha stato interno — opera su dati forniti come parametri e restituisce risultati tipizzati.

### 3.1 Keypair dell'Utente

Ogni utente ha due keypair distinte generate al primo avvio:

- **IdentityKey (Ed25519):** usata per firmare le challenge di autenticazione e per firmare la exchange key. Questa chiave è stabile nel tempo e rappresenta l'identità dell'utente.
- **ExchangeKey (X25519):** usata per il key agreement ECDH nella cifratura dei messaggi. Può essere ruotata senza perdere l'identità.

```swift
// Generazione keypair
func generateIdentityKey() throws -> (
    private: Curve25519.Signing.PrivateKey,
    public:  Curve25519.Signing.PublicKey
) {
    let privateKey = Curve25519.Signing.PrivateKey()
    return (privateKey, privateKey.publicKey)
}

func generateExchangeKey() throws -> (
    private: Curve25519.KeyAgreement.PrivateKey,
    public:  Curve25519.KeyAgreement.PublicKey
) {
    let privateKey = Curve25519.KeyAgreement.PrivateKey()
    return (privateKey, privateKey.publicKey)
}

// La exchange key è firmata dall'identity key — prova di coerenza
func signExchangeKey(
    _ exchangePubKey: Curve25519.KeyAgreement.PublicKey,
    with identityPrivKey: Curve25519.Signing.PrivateKey
) throws -> Data {
    return try identityPrivKey.signature(for: exchangePubKey.rawRepresentation)
}
```

### 3.2 Cifratura di un Messaggio (ECDH + HKDF + ChaCha20-Poly1305)

Per ogni messaggio viene generata una **ephemeral key X25519 usa-e-getta**. Questo garantisce forward secrecy parziale: compromettere la exchange key statica di Alice non espone i messaggi passati.

```swift
func encryptMessage(
    plaintext: Data,
    recipientExchangeKey: Curve25519.KeyAgreement.PublicKey
) throws -> EncryptedMessage {
    // 1. Genera ephemeral keypair
    let ephemeralPriv = Curve25519.KeyAgreement.PrivateKey()
    let ephemeralPub  = ephemeralPriv.publicKey

    // 2. ECDH: shared secret tra ephemeral privata e recipient pubblica
    let sharedSecret = try ephemeralPriv.sharedSecretFromKeyAgreement(
        with: recipientExchangeKey
    )

    // 3. HKDF: deriva chiave simmetrica 32 bytes
    let symmetricKey = sharedSecret.hkdfDerivedSymmetricKey(
        using: SHA256.self,
        salt: Data(),           // opzionale: aggiungere sender_id + recipient_id
        sharedInfo: Data("SecureChat v1".utf8),
        outputByteCount: 32
    )

    // 4. Cifra con ChaChaPoly (XChaCha20-Poly1305)
    let sealed = try ChaChaPoly.seal(plaintext, using: symmetricKey)

    return EncryptedMessage(
        ciphertext:   sealed.ciphertext + sealed.tag,
        nonce:        Data(sealed.nonce),
        ephemeralKey: ephemeralPub.rawRepresentation
    )
}
```

### 3.3 Decifratura

```swift
func decryptMessage(
    _ msg: EncryptedMessage,
    myExchangePrivKey: Curve25519.KeyAgreement.PrivateKey
) throws -> Data {
    let senderEphemeralPub = try Curve25519.KeyAgreement.PublicKey(
        rawRepresentation: msg.ephemeralKey
    )
    let sharedSecret = try myExchangePrivKey.sharedSecretFromKeyAgreement(
        with: senderEphemeralPub
    )
    let symmetricKey = sharedSecret.hkdfDerivedSymmetricKey(
        using: SHA256.self,
        salt: Data(),
        sharedInfo: Data("SecureChat v1".utf8),
        outputByteCount: 32
    )
    let nonce = try ChaChaPoly.Nonce(data: msg.nonce)
    let sealedBox = try ChaChaPoly.SealedBox(
        nonce:      nonce,
        ciphertext: msg.ciphertext.dropLast(16),
        tag:        msg.ciphertext.suffix(16)
    )
    return try ChaChaPoly.open(sealedBox, using: symmetricKey)
}
```

### 3.4 Verifica Fingerprint Contatto

Per la verifica out-of-band dell'identità di un contatto, il fingerprint è il SHA-256 della concatenazione delle due identity key (locale + remota), codificato come sequenza di 12 parole da un dizionario breve.

```swift
func computeSafetyNumber(
    myIdentityKey:      Curve25519.Signing.PublicKey,
    contactIdentityKey: Curve25519.Signing.PublicKey
) -> String {
    // Concatenazione ordinata per rendere il risultato simmetrico
    let sorted = [myIdentityKey.rawRepresentation,
                  contactIdentityKey.rawRepresentation]
               .sorted()
               .reduce(Data(), +)
    let hash = SHA256.hash(data: sorted)
    return encode(hash)  // → "apple bridge cloud delta echo fox ..."
}
```

---

## 4. KeychainService

Tutte le chiavi private sono conservate nel Keychain di macOS. Non vengono mai scritte su disco in chiaro, non vengono mai incluse in backup non cifrati, non vengono mai trasmesse.

### 4.1 Attributi Keychain

| Chiave | kSecAttrService | kSecAttrAccount | Accessibilità |
|---|---|---|---|
| Identity Private (Ed25519) | `com.securechat.identity` | username | `whenUnlockedThisDeviceOnly` |
| Exchange Private (X25519) | `com.securechat.exchange` | username | `whenUnlockedThisDeviceOnly` |

**`whenUnlockedThisDeviceOnly`:** le chiavi sono accessibili solo quando il dispositivo è sbloccato e non vengono migrate ad altri device tramite iCloud Backup. Questo è il livello di protezione appropriato per chiavi crittografiche private.

### 4.2 Interfaccia

```swift
protocol KeychainServiceProtocol {
    func saveIdentityKey(_ key: Curve25519.Signing.PrivateKey) throws
    func loadIdentityKey() throws -> Curve25519.Signing.PrivateKey
    func saveExchangeKey(_ key: Curve25519.KeyAgreement.PrivateKey) throws
    func loadExchangeKey() throws -> Curve25519.KeyAgreement.PrivateKey
    func deleteAllKeys() throws  // per logout / reset
}
```

---

## 5. APIClient

Client HTTP tipizzato che mappa esattamente il contratto REST del server. Ogni endpoint ha un metodo dedicato con tipi Swift `Codable` in ingresso e uscita.

### 5.1 Struttura

```swift
actor APIClient {
    private let baseURL: URL
    private let session: URLSession
    private var accessToken: String?

    // Auth
    func register(username: String, bundle: KeyBundleRequest) async throws -> RegisterResponse
    func verifyRegistration(userId: UUID, signature: Data) async throws -> TokenResponse
    func refreshToken(userId: UUID, signature: Data) async throws -> TokenResponse

    // Keys
    func getPublicKey(username: String) async throws -> KeyBundleResponse
    func revokeKey(newBundle: KeyBundleRequest, reason: String?) async throws

    // Messages
    func sendMessages(_ messages: [OutgoingMessage]) async throws -> SendResponse
    func fetchPendingMessages() async throws -> [IncomingMessage]
    func ackMessage(id: UUID) async throws
}
```

> `APIClient` è definito come `actor` Swift per garantire thread-safety sull'`accessToken` e sulla sessione `URLSession` senza lock manuali.

### 5.2 Modelli di Request/Response

```swift
struct KeyBundleRequest: Encodable {
    let identityKey:          String  // base64
    let exchangeKey:          String  // base64
    let exchangeKeySignature: String  // base64
}

struct OutgoingMessage: Encodable {
    let recipientId:  UUID
    let ciphertext:   String  // base64
    let nonce:        String  // base64
    let ephemeralKey: String  // base64
}

struct IncomingMessage: Decodable, Identifiable {
    let id:           UUID    // = messageId
    let senderId:     UUID
    let ciphertext:   String
    let nonce:        String
    let ephemeralKey: String
    let sentAt:       Date
}
```

---

## 6. WebSocketClient

Gestisce la connessione WebSocket per ricevere messaggi in real-time. Usa `NWConnection` di `Network.framework` — nativo Apple, nessuna dipendenza.

```swift
actor WebSocketClient {
    private var connection: NWConnection?
    private let incomingMessages: AsyncStream<IncomingMessage>

    func connect(token: String) async throws
    func disconnect()
    // messages è un AsyncStream consumabile con for-await
    var messages: AsyncStream<IncomingMessage> { get }
}
```

**Reconnect policy:** backoff esponenziale con jitter (1s → 2s → 4s → 8s → max 60s). Il client riprova automaticamente alla perdita di connessione. Al reconnect chiama sempre `GET /messages/pending` per recuperare i messaggi arrivati durante il downtime.

---

## 7. Flussi Principali

### 7.1 Primo Avvio — Registrazione e Key Setup

1. L'utente inserisce username
2. `CryptoService.generateIdentityKey()` → keypair Ed25519
3. `CryptoService.generateExchangeKey()` → keypair X25519
4. `CryptoService.signExchangeKey()` → firma della exchange key con identity key
5. `KeychainService.save()` → entrambe le chiavi private nel Keychain
6. `APIClient.register()` → invia le due public key + firma al server
7. Server risponde con challenge (32 bytes random)
8. `CryptoService`: firma il challenge con identity private key
9. `APIClient.verifyRegistration()` → invia firma al server
10. Server verifica → risponde con JWT → salvato in Keychain

### 7.2 Aggiunta Contatto e Scambio Chiavi

1. Alice inserisce lo username di Bob
2. `APIClient.getPublicKey("bob")` → riceve `KeyBundleResponse`
3. `CryptoService` verifica che `exchange_key_signature` sia valida con `identity_key` ricevuta
4. Se valida: chiave di Bob salvata in `ContactStore` (CoreData)
5. UI mostra il safety number per verifica opzionale out-of-band
6. Alice può ora inviare messaggi a Bob

### 7.3 Invio Messaggio

1. Alice scrive il testo
2. `CryptoService.encryptMessage(plaintext, bobExchangeKey)` → `EncryptedMessage`
3. `APIClient.sendMessages([outgoing])` → `POST /api/v1/messages`
4. Server ACK 202 → il messaggio è in Redis con TTL
5. Il messaggio viene salvato localmente in CoreData con stato `sent`

### 7.4 Ricezione Messaggio (online)

1. `WebSocketClient` riceve push dal server
2. `CryptoService.decryptMessage(incoming, myExchangePrivKey)`
3. Se decifratura OK: messaggio salvato in CoreData con stato `read`
4. `APIClient.ackMessage(id)` → `DELETE /api/v1/messages/{id}`
5. Server cancella il messaggio da Redis
6. UI aggiornata

### 7.5 Ricezione Messaggio (offline / reconnect)

1. Al lancio dell'app o riconnessione WebSocket
2. `APIClient.fetchPendingMessages()` → `GET /api/v1/messages/pending`
3. Per ogni messaggio: decrypt → salva → ACK → server cancella
4. Tutti i passi sono **idempotenti**: se il processo si interrompe, al prossimo avvio il messaggio è ancora in Redis

---

## 8. Persistenza Locale (CoreData)

### 8.1 Entità

| Entità | Attributi Principali | Note |
|---|---|---|
| `UserProfile` | userId, username, createdAt | Un solo record — l'utente locale |
| `Contact` | userId, username, identityKeyB64, exchangeKeyB64, safetyNumberVerified | Chiavi pubbliche dei contatti |
| `Message` | messageId, senderId, recipientId, plaintextData, sentAt, status, conversationId | plaintextData cifrato con DataProtection |

**`plaintextData` cifrato:** i messaggi decifrati sono salvati localmente con `NSFileProtectionCompleteUnlessOpen`. Non è cifratura E2E — è protezione della copia locale sul device. La cifratura E2E riguarda il transito.

---

## 9. Sicurezza e Considerazioni

### 9.1 Threat Model del Client

| Minaccia | Mitigazione |
|---|---|
| Furto del device (sbloccato) | Chiavi in Keychain con `whenUnlockedThisDeviceOnly` |
| Furto del device (bloccato) | Keychain inaccessibile senza sblocco |
| Malware locale | Secure Enclave (dove disponibile) — la chiave non è mai in RAM |
| MITM durante key exchange | Verifica fingerprint out-of-band (safety number) |
| Server compromesso che sostituisce chiavi | Client verifica `exchange_key_signature` prima di usare una chiave |
| Replay attack | Nonce unico per ogni messaggio, AEAD con Poly1305 authentication tag |

### 9.2 Cosa il Client Non Fa Mai

- Non invia mai la chiave privata al server
- Non logga mai il plaintext dei messaggi
- Non memorizza il JWT fuori dal Keychain
- Non accetta chiavi non firmate dall'identity key del contatto
