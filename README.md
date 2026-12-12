# Boson DataChannel

End-to-end encrypted peer-to-peer QUIC-over-ICE data channel client for the
[Boson Network](https://github.com/bosonnetwork) (Java 17+ and Android API 33+).

`boson-datachannel` establishes direct or TURN-relayed ICE sessions between two Boson peers and
multiplexes reliable ordered QUIC streams and unreliable low-latency QUIC datagrams directly over
the negotiated transport path.

## Features

- **QUIC-over-ICE transport:** Combines RFC 8445 / RFC 8838 ICE NAT traversal (`BosonIce`, backed
  by Rust `rice-proto`) with RFC 9000 QUIC + RFC 9221 DATAGRAMs (`BosonQuiche`, backed by
  Cloudflare `quiche` and BoringSSL) on a single Vert.x event-loop context.
- **Mutual TLS 1.3 authentication:** Each channel generates an ephemeral in-memory self-signed
  ECDSA P-256 certificate and enforces the peer's 32-byte SHA-256 leaf fingerprint exchanged over
  signaling (`VERIFY_FINGERPRINT`), with optional Boson Ed25519 identity binding verification
  (`requireIdentityBinding(true)`).
- **Streams with real backpressure and unreliable datagrams:**
  - `DataStream` implements Vert.x `ReadStream<Buffer>` and `WriteStream<Buffer>` for bidirectional
    and unidirectional QUIC streams (`handler`/`pause`/`resume`/`fetch`/`endHandler`,
    `write`/`end`/`writeQueueFull`/`drainHandler`, `pipeTo(...)`, plus `reset(long)`) backed by
    end-to-end QUIC stream and connection flow control.
  - `DataChannel.sendDatagram(byte[])` and `DataChannelListener.onDatagram(...)` carry unreliable
    low-latency datagrams bounded by `getMaxDatagramSize()`.
- **Pluggable signaling SPI & compact CBOR wire format:** Decouples signaling behind
  `SignalingChannel` using a compact integer-keyed CBOR schema (`SignalCodec`, 13-byte IPv4 /
  25-byte IPv6 packed candidates) designed to fit well inside the 808-byte Boson DHT encrypted
  value ceiling and remain wire-compatible with `Boson.Rust`.
- **Reference DHT signaling adapter:** `DhtSignalingChannel` uses `Node.storeValue` and
  `Node.subscribeValue` over directional DH-derived Ed25519 slot keypairs with automatic cumulative
  candidate snapshot coalescing.
- **Boson TURN REST integration:** `BosonIceServerProvider` fetches fresh per-session STUN/TURN
  credentials from a Boson super node's `GET /v1/credentials` endpoint using self-issued device
  CWT tokens (`userId` + `deviceIdentity`), retries once on HTTP 401 clock skew via the response
  `Date` header, and pins self-signed TLS certificates to `turnServicePeerId` via
  `HybridTrustManager`.
- **Deterministic glare resolution & clean teardown:** Simultaneous offers between two peers
  converge transparently to a single connected `DataChannel`, and graceful close flushes QUIC
  `CONNECTION_CLOSE` plus TURN `Lifetime = 0` DELETE before releasing sockets and native handles.

## Core Types

| Type | Role |
|---|---|
| `DataChannelManager` | Coordinates outbound `openChannel(...)`, incoming offers, and simultaneous-open glare resolution |
| `DataChannel` | Active QUIC-over-ICE peer session (`whenReady`, `whenClosed`, `openStream`, `openUnidirectionalStream`, `sendDatagram`, `close`) |
| `DataStream` | Bidirectional or unidirectional QUIC stream implementing Vert.x `ReadStream<Buffer>` & `WriteStream<Buffer>` (plus `reset`) |
| `DataChannelListener` | Event-loop callbacks (`onStateChanged`, `onStream`, `onDatagram`, `onClosed`) |
| `DataChannelConfig` | Immutable channel settings (ALPN, timeouts, keepalive, flow-control windows, identity binding, ICE options) |
| `SignalingChannel` | Pluggable signaling SPI (`send`, `onMessage`) |
| `DhtSignalingChannel` | Reference `SignalingChannel` backed by Boson DHT encrypted mutable values and subscriptions |
| `SignalMessage`, `SignalCandidate`, `SignalCodec` | Compact integer-keyed CBOR signaling wire DTOs and codec |
| `IceServer`, `IceServerProvider`, `BosonIceServerProvider` | STUN/TURN server descriptors and Boson TURN REST ICE server provider |
| `ChannelCertificate` | Ephemeral ECDSA P-256 certificate, SHA-256 fingerprint, and Ed25519 identity binding verification |
| `ChannelState`, `ChannelException` | Lifecycle state enum and structured error codes |

## Dependency

Published under `io.bosonnetwork:boson-datachannel` (Java 17+, Android API 33+).

`boson-datachannel` depends only on the API artifacts of `boson-quiche` and `boson-ice`. Applications
must include the matching native runtime artifacts for their target platform.

**Maven (desktop JVM)**

```xml
<dependency>
    <groupId>io.bosonnetwork</groupId>
    <artifactId>boson-datachannel</artifactId>
    <version>3.2.2-SNAPSHOT</version>
</dependency>

<!-- Add the native classifiers matching your target OS/architecture:
     macos-aarch64, linux-x86_64, linux-aarch64, windows-x86_64, windows-aarch64 -->
<dependency>
    <groupId>io.bosonnetwork</groupId>
    <artifactId>boson-quiche-native</artifactId>
    <version>0.30.1.2-SNAPSHOT</version>
    <classifier>linux-x86_64</classifier>
    <scope>runtime</scope>
</dependency>
<dependency>
    <groupId>io.bosonnetwork</groupId>
    <artifactId>boson-ice-native</artifactId>
    <version>0.4.3.1-SNAPSHOT</version>
    <classifier>linux-x86_64</classifier>
    <scope>runtime</scope>
</dependency>
```

**Gradle (Android API 33+)**

```kotlin
implementation("io.bosonnetwork:boson-datachannel:3.2.2-SNAPSHOT")
runtimeOnly("io.bosonnetwork:boson-quiche-android:0.30.1.2-SNAPSHOT")
runtimeOnly("io.bosonnetwork:boson-ice-android:0.4.3.1-SNAPSHOT")
```

## Usage

### 1. Wire signaling and TURN credentials

```java
// DHT-backed signaling (or provide your own SignalingChannel implementation)
DhtSignalingChannel signaling = new DhtSignalingChannel(node);
signaling.subscribePeer(remotePeerId);

// Fresh per-session TURN credentials from a Boson TURN service
// (or configure via DataChannelManager.builder(...).iceServer(turnServicePeerId, turnServiceUrl))
BosonIceServerProvider turn = BosonIceServerProvider.builder(vertx)
        .userId(userId)
        .deviceIdentity(deviceIdentity)
        .turnServicePeerId(turnServicePeerId)
        .turnServiceUrl("https://node.example.com/turn")
        .build();
```

### 2. Create a `DataChannelManager` and open a channel

```java
DataChannelConfig config = DataChannelConfig.builder()
        .requireIdentityBinding(true)
        .build();

DataChannelManager manager = DataChannelManager.builder(vertx, signaling)
        .userId(userId)
        .deviceIdentity(deviceIdentity)
        .iceServerProvider(turn)
        .config(config)
        .incomingHandler((fromPeerId, offer) -> new DataChannelListener() {
            @Override
            public void onStream(DataChannel ch, DataStream stream) {
                // Echo incoming stream back to the peer with full Vert.x backpressure
                stream.pipeTo(stream);
            }

            @Override
            public void onDatagram(DataChannel ch, byte[] datagram) {
                ch.sendDatagram(datagram);
            }
        })
        .build();

DataChannel channel = manager.openChannel(remotePeerId, new DataChannelListener() {
    @Override
    public void onDatagram(DataChannel ch, byte[] datagram) {
        // Handle incoming unreliable datagram
    }

    @Override
    public void onClosed(DataChannel ch, Throwable cause) {
        // Channel reached CLOSED or FAILED
    }
}).join();
```

### 3. Exchange streams and datagrams

```java
// Reliable bidirectional stream (Vert.x ReadStream<Buffer> & WriteStream<Buffer>)
DataStream stream = channel.openStream().join();
stream.handler(buf -> {
    // Handle incoming Buffer chunks
}).endHandler(v -> {
    // Peer sent QUIC FIN
});
stream.end(Buffer.buffer("hello"));

// Pipe directly to/from a Vert.x NetSocket for a bidirectional P2P tunnel
socket.pipeTo(stream);
stream.pipeTo(socket);

// Unreliable low-latency datagram
channel.sendDatagram("ping".getBytes(StandardCharsets.UTF_8)).join();

// Graceful shutdown (QUIC CONNECTION_CLOSE + TURN Lifetime=0 DELETE)
channel.close(0L, "done").join();
```

## Protocol Notes

- **Role assignment:** Offerer acts as ICE Controlling and QUIC Server (`Connection.accept`);
  Answerer acts as ICE Controlled and QUIC Client (`Connection.connect`).
- **Virtual QUIC path:** `DataChannel` presents a stable virtual 4-tuple to `BosonQuiche` so ICE
  candidate-pair switching underneath does not disturb QUIC path state.
- **MTU and keepalive:** Outgoing QUIC UDP payloads default to 1200 bytes (`discoverPmtu(false)`)
  for safe headroom over TURN framing and cellular paths. Periodic QUIC ACK-eliciting keepalives
  (default 15 seconds) keep NAT pinholes and TURN bindings alive.
- **Loopback host candidates:** Per RFC 8445 Section 5.1.1.1, `rice-proto` excludes loopback
  addresses (`127.0.0.1` / `::1`) during host candidate gathering; bind a non-loopback local
  interface address or configure a TURN server.

## Testing

From the parent `Boson/` reactor (with `boson-quiche` and `boson-ice` snapshots installed locally):

```sh
mvn -pl clients/data-channel -am verify -Dgpg.skip=true
```

Surefire runs with `-Xcheck:jni` enabled and covers:

- Compact CBOR signaling round-trips, binary candidate packing, and DHT 808-byte budget trimming (`SignalCodecTest`)
- TURN REST credential fetching, self-issued CWT bearer auth, 401 clock-skew retry, `HybridTrustManager` pinning, URI parsing, and no-cache behavior (`BosonIceServerProviderTest`)
- Ephemeral ECDSA P-256 certificate generation and Boson Ed25519 identity binding verification (`ChannelCertificateTest`)
- End-to-end QUIC-over-ICE bidirectional/unidirectional streams, 2 MiB tight-window flow-control backpressure, `NetSocket <-> DataStream` full-duplex `pipeTo` tunneling, QUIC datagrams and `DATAGRAM_TOO_LARGE`, `VERIFY_FINGERPRINT` tamper rejection, Ed25519 identity binding pass/fail, simultaneous-open glare convergence, and live relay-only TURN-UDP data transfer + `Lifetime = 0` DELETE (`DataChannelIntegrationTest`)

## License

This project is licensed under the [MIT License](LICENSE).
