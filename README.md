# TLS Multi-Certificate JKS Test

Java 17 / Maven demo with **separate** identity and trust stores, both shared by client and server:

| File | Contents |
|------|----------|
| `keystore.jks` | Key entries: `server` (serverAuth), `client` (clientAuth) |
| `trustStore.jks` | Trusted certs: `trust-server`, `trust-client` (no private keys) |

Both processes load the **same** `keystore.jks` and **same** `trustStore.jks`. The JDK `KeyManagerFactory` selects identity by EKU; `TrustManagerFactory` validates peers against the trust store.

## Prerequisites

- Java 17+
- Maven 3.8+
- OpenSSL and `keytool` (included with the JDK)

## 1. Generate keystores

```bash
chmod +x scripts/generate-keystore.sh
./scripts/generate-keystore.sh
```

This creates `keystore.jks` and `trustStore.jks` in the project root (default password: `changeit`).

```bash
keytool -list -keystore keystore.jks -storepass changeit
keytool -list -keystore trustStore.jks -storepass changeit
```

## 2. Build

```bash
mvn -q package
```

## 3. Run

**Terminal 1 — server:**

```bash
mvn -q exec:java -Dexec.mainClass=com.example.tls.ServerApp
```

**Terminal 2 — client:**

```bash
mvn -q exec:java -Dexec.mainClass=com.example.tls.ClientApp
```

Expected: HTTP 200 and mutual TLS handshake success.

## Configuration (system properties)

| Property | Default | Description |
|----------|---------|-------------|
| `tls.keystore` | `./keystore.jks` | Identity keystore (absolute path) |
| `tls.truststore` | `./trustStore.jks` | Trust store (absolute path) |
| `tls.store.password` | `changeit` | Password for both stores |
| `tls.server.port` | `8443` | HTTPS listen port |
| `tls.server.host` | `localhost` | Host for client URL |

Legacy alias: `tls.keystore.password` still works via `TlsConstants.KEYSTORE_PASSWORD`.

## How it works

1. **keystore.jks** — Two self-signed key pairs (`server` / `client`) with distinct EKU.
2. **trustStore.jks** — Peer public certificates imported as trusted-cert entries (standard JKS trust).
3. **Server** — Presents server key (EKU serverAuth), requires client cert trusted via `trustStore.jks`.
4. **Client** — Presents client key (EKU clientAuth), trusts server cert from `trustStore.jks`.
5. **No custom TrustManager** — `TrustManagerFactory.init(trustStore)` handles peer validation.

## Project layout

```
tls-test/
├── keystore.jks              # generated (gitignored)
├── trustStore.jks            # generated (gitignored)
├── pom.xml
├── scripts/generate-keystore.sh
└── src/main/java/com/example/tls/
    ├── TlsConstants.java
    ├── KeystoreSslSupport.java
    ├── ServerApp.java
    └── ClientApp.java
```
