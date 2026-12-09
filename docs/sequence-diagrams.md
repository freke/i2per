# Sequence diagrams

Mermaid sequence diagrams for the i2per (and the i2pd 2.61.0 reference)
connection lifecycle: peer session establishment, UPnP/NAT traversal, and
boot through the first tunnel. i2per and i2pd share the I2P wire protocol, so
the transport handshakes are identical; the differences are in the control
plane (peer manager, tunnel pool ticks, UPnP service).

## 1. Connection phase - peer session establishment (NTCP2)

```mermaid
sequenceDiagram
    autonumber
    participant A as Alice
    participant B as Bob
    A->>B: TCP connect to Bob published host port
    A->>B: Noise msg 1 ephemeral X25519 es static X25519 ss
    B->>A: Noise msg 2 ephemeral X25519 ee se
    A->>B: Noise msg 3 static X25519 se plus m3p2 RouterInfo block
    Note over B: parse and validate Alice RouterInfo
    Note over A,B: data phase begins frame keys k_ab k_ba derived
    A->>B: NTCP2 data frame DateTime block keepalive
    A->>B: NTCP2 data frame I2NP DatabaseStore own RouterInfo reply token
    B->>A: DeliveryStatus reply token when token not 0
    Note over A: peer marked connected queued sends flushed
    Note over B: inbound session registered Alice RI learned into NetDb
```

### SSU2 (when preferred and the remote publishes SSU2)

```mermaid
sequenceDiagram
    autonumber
    participant A as Alice
    participant B as Bob
    A->>B: SSU2 SessionRequest intro key ephemeral
    B->>A: SSU2 SessionCreated ephemeral static
    A->>B: SSU2 SessionConfirmed static RouterInfo ACK
    Note over A,B: data phase I2NP messages carried in SSU2 data blocks
    A->>B: SSU2 data DatabaseStore own RouterInfo
```

## 2. UPnP / NAT traversal

### i2per (`i2p_upnp_srv`, off by default, hot-switchable)

```mermaid
sequenceDiagram
    autonumber
    participant R as Router
    participant G as Gateway
    participant P as PeerManager
    R->>G: SSDP M-SEARCH multicast 239.255.255.250 1900 for IGD v1 v2 rootdevice ssdp all
    G->>R: SSDP response with Location URL
    R->>G: HTTP GET device description Location
    G->>R: XML device description controlURL for WANIP WANPPPConnection
    R->>G: SOAP AddPortMapping TCP listen port internal IP
    G->>R: 200 OK
    R->>G: SOAP AddPortMapping UDP SSU2 port internal IP
    G->>R: 200 OK
    R->>G: SOAP GetExternalIPAddress
    G->>R: NewExternalIPAddress
    R->>P: apply_upnp_external_ip external IP
    P->>P: rebuild RouterInfo over external IP unless published_host pinned
    P->>P: republish RouterInfo to closest floodfills
    Note over R: renew tick every 20 min re-runs AddPortMapping and GetExternalIPAddress
```

### i2pd (built-in UPnP, enabled via config)

```mermaid
sequenceDiagram
    autonumber
    participant R as i2pdRouter
    participant G as Gateway
    R->>G: SSDP discovery and device description fetch
    G->>R: control URL
    R->>G: SOAP AddPortMapping TCP and UDP listen ports
    G->>R: OK
    R->>G: SOAP GetExternalIPAddress
    G->>R: external IP
    R->>R: update published RouterInfo address host and port unless host pinned
    R->>R: republish RouterInfo to NetDb
```

## 3. Connection phase until the first tunnel is created

### i2per

```mermaid
sequenceDiagram
    autonumber
    participant Boot as Boot
    participant PM as PeerManager
    participant NetDb as NetDb
    participant TM as TunnelManager
    participant RemotePeer as RemotePeer
    Boot->>Boot: load config, start supervisor tree
    Boot->>NetDb: start empty store
    Boot->>Boot: reseed worker fetches SU3 over HTTPS if enabled
    Boot->>NetDb: learn_ri each RouterInfo from bundle
    Boot->>PM: discover bounded floodfill discovery
    Boot->>PM: publish_floodfills
    PM->>PM: discovery kick exploratory lookups to at most 4 floodfills or seeds
    PM->>RemotePeer: NTCP2 or SSU2 handshake connection phase
    RemotePeer->>PM: handshake complete RouterInfo exchanged
    PM->>NetDb: store remote RouterInfo queue pending sends
    NetDb->>PM: DatabaseSearchReply and DatabaseStore populate NetDb
    Note over TM: pool tick tops up pools
    TM->>RemotePeer: build_inbound STB type 25 hop1 to hop2 to hop3
    RemotePeer-->>TM: OTBRM type 26 back via reply path
    TM->>TM: activate inbound tunnel
    TM->>RemotePeer: build_outbound STB using active inbound as reply path
    RemotePeer-->>TM: OTBRM back
    TM->>TM: activate outbound tunnel
    Note over TM: first tunnel inbound and outbound active
```

### i2pd

```mermaid
sequenceDiagram
    autonumber
    participant Boot as i2pdBoot
    participant NetDb as NetDb
    participant TM as TunnelManager
    participant RemotePeer as RemotePeer
    Boot->>Boot: load config, bind NTCP2/SSU2 listeners
    Boot->>Boot: fetch reseed bundle HTTPS if enabled
    Boot->>NetDb: store RouterInfos
    Boot->>NetDb: bootstrap peer selection
    Boot->>RemotePeer: NTCP2/SSU2 handshake
    RemotePeer->>Boot: handshake complete
    NetDb->>NetDb: populate from DatabaseStore/SearchReply
    Note over TM: tunnel pool or configured tunnels
    TM->>RemotePeer: tunnel build request ShortTunnelBuild type 25
    RemotePeer-->>TM: tunnel build reply OTBRM type 26
    TM->>TM: activate first tunnel
    Note over TM: first tunnel active LeaseSet published when configured
```

## Notes

- i2per's first tunnel only appears when `tunnel_pool` is configured (or an
  explicit `build_outbound/0` / `build_inbound/0` is issued); otherwise the
  tunnel manager stays idle until a client or lookup demands one.
- i2pd builds tunnels from its `tunnels.conf` / pool configuration; the wire
  sequence (STB type 25 -> OTBRM type 26) is identical.
- UPnP is off by default in i2per and opt-in in i2pd; an explicit
  `published_host` always wins over a discovered external address in both.
