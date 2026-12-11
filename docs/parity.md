# Parity with i2pd: the frozen 0.1.0 target

This file pins "parity with i2pd" to a dated snapshot so the target cannot
move silently. 0.1.0 is full functionality measured against what i2pd can do
**today**; new crypto, messages or protocol appearing in a later i2pd release
are not in scope and do not change 0.1.0. See `3M0RBXX` for the decision and
`8AA3BVK` for the map that records it.

## Snapshot

- **i2pd version:** 2.61.0
- **Date taken:** 2026-10-07
- **i2per release at snapshot:** 0.10.0 (old numbering; see the release-numbering
  note in `CHANGELOG.md`)
- **Source of the capability list:** i2pd 2.61.0 release notes plus the
  capabilities exercised by `scripts/interop_i2pd.sh` and
  `docs/protocol.md`.
- **Previous snapshot:** none — 2.61.0 is the baseline for 0.1.0. Per the header,
  capabilities appearing in a later i2pd release do not change 0.1.0 unless
  explicitly absorbed (see "0.1.0 material").

Rows are one verdict, not prose: **done** (implemented and exercised),
**partial** (implemented partially / bounded / off by default), or **absent**
(not implemented).

## Capabilities

| Capability | Verdict | Notes |
|---|---|---|
| NTCP2 transport (incl. data phase) | done | `apps/i2per` NTCP2; see `docs/protocol.md`; tests: `i2p_ntcp2_tests`, `i2p_ntcp2_conn_SUITE`, `i2p_ntcp2_vectors_SUITE` |
| NTCP1 (legacy) | absent | excluded by maintainer decision |
| SSU2 transport (handshake + data phase) | done | session establishment verified in interop; data phase replayed hermetically from committed i2pd vectors; tests: `i2p_ssu2_tests`, `i2p_ssu2_handshake_SUITE`, `i2p_ssu2_e2e_SUITE`, `i2p_ssu2_vectors_SUITE` |
| SSU2 path migration | absent | excluded; blocks 18/19 stay keepalive-echo |
| SSU2 congestion control / RTT | done | window-based congestion control and RTT estimation (`RC68AGE`); tests: `i2p_ssu2_cc_SUITE`, `i2p_ssu2_cc_tests` |
| SSU1 (legacy) | absent | excluded by maintainer decision |
| ECIES encryption / garlic | done | LeaseSet2, garlic clove handling; tests: `i2p_ecies_tests`, `i2p_garlic_tests` |
| ElGamal / AES legacy crypto | absent | excluded by maintainer decision |
| Static-key (NTCP1) crypto | absent | legacy, excluded |
| Tunnel creation v0.1 (ECIES) | done | 3-hop outbound and inbound; tests: `i2p_tunnel_tests`, `i2p_tunnel_srv_SUITE` |
| Tunnel build v2 (variable tunnels) | done | hop cap raised to 7 (i2pd parity, `NUM_HOPS`/`MAX_HOPS`); default build stays 3 hops; tests: `i2p_tunnel_srv_SUITE` (`one_hop_inbound_build_activates`, `demand_builds_demanded_inbound_length`, `demand_builds_demanded_outbound_length`, `publish_without_options_prefers_default_length`), `i2p_sam_SUITE` (`session_create_length_clamp`) |
| Transit tunnel participation | partial | available, bounded; off by default (no config: transit_max_tunnels defaults to 0); shipped profile enables a small bound (transit_max_tunnels 10, transit_bandwidth_kbps 64); 0 disables; tests: `i2p_tunnel_srv_SUITE` |
| Inbound gateway role | done | tests: `i2p_tunnel_srv_SUITE` |
| Outbound gateway role | done | client send runs in caller process (ADR 0003) |
| Streaming protocol | partial | fixed window of 8 unacknowledged packets, immediate ACKs, double-NACK fast retransmit and 1 s retransmission rounds; no RTT/window congestion control (i2pd has both; kept partial by decision in `4JD1RTV`); field accessors read through and written around (#C252TF7); tests: `i2p_streaming_tests`, `i2p_stream_tests`, `i2p_stream_conn_SUITE` (`send_window_stays_fixed_after_ack` pins the fixed-window bound) |
| NetDb (lookup / store) | done | RI and LeaseSet lookups; tests: `i2p_netdb_tests`, `i2p_lookup_srv_SUITE` |
| Floodfill participation | partial | available, off by default (floodfill env: true/false/auto; auto uses capacity_ok gate: bandwidth class O+ and published NTCP2); tests: `i2p_floodfill_tests`, `i2p_floodfill_SUITE` |
| LeaseSet v2 | done | tests: `i2p_leaset_tests` |
| LeaseSet v1 | partial | receive, store and serve (store type 1); publishing not supported (X25519 + Ed25519 forces LeaseSet2); tests: `i2p_leaset_v1_smoke_tests`, `i2p_netdb_v1_tests`, `i2p_lookup_srv_SUITE` |
| Encrypted / Meta LeaseSets | partial | type 5 (EncryptedLeaseSet) and type 7 (MetaLeaseSet) stored and served verbatim, capacity- and age-bounded by a fixed 24 h insertion ceiling (`?RAW_LS_MAX_AGE_SEC` in `i2p_netdb`); no lease-validity expiry is decoded (the record's published/expires fields are not parsed), so the ceiling is the expiry; type 7 is not re-broadcast even when the store asks to be flooded; publishing not supported; tests: store/find and the 64 KiB cap for both types, the 24 h ceiling and capacity eviction (`i2p_netdb_raw_tests`), type-5 re-broadcast control vs type-7 non-rebroadcast (`i2p_tunnel_srv_SUITE`), serve path for both types (`i2p_lookup_srv_SUITE`) |
| SAM v3 | done | modules: `i2p_sam_listener`, `i2p_sam_session`, `i2p_sam_parse`, `i2p_sam_forward`, `i2p_sam_api`, `i2p_sam_sup`; tests: `i2p_sam_SUITE`, `i2p_sam_api_SUITE`, `i2p_sam_datagram_SUITE`, `i2p_sam_tests`, `i2p_sam_api_tests` |
| I2CP | absent | excluded by maintainer decision |
| Datagram2 | done | codec (`encode2`/`decode2`, signature over target hash) + options Mapping (flag bit 4) + offline signatures (flag bit 5, checked against the destination's own signing key) + bounded per-destination replay window + SAM `STYLE=DATAGRAM2` / `DATAGRAM2 SEND` with `DATAGRAM2 RECEIVED`; tests: `i2p_datagram_tests`, `i2p_datagram_replay_tests`, `i2p_sam_datagram_SUITE` |
| Addressbook (subscribe) | done | tests: `i2p_addressbook_SUITE`, `i2p_addressbook_subs_tests` |
| Addressbook (publish) | partial | `i2p_addressbook_pub` dumps the merged book to the configured hosts_file (i2pd addressbook.hostsfile parity), atomic tmp+rename rewrite, counters/events; serve via operator eepsite/server tunnel; tests: `i2p_addressbook_pub_tests` (dump-not-append, old file intact on a failed write or rename, publish and failure counters/events) |
| Post-quantum (ML-KEM) NTCP2/SSU2 | absent | i2pd 2.59+ offers ML-KEM handshakes in both transports; new crypto, out of scope per header; i2per rejects the ML-KEM probe bit in NTCP2 msg1 |
| Charlie / introducer role | done | in-session RelayResponse and out-of-session HolePunch (type 11), rate-limited and endpoint-checked (`A740VAB`); tests: `i2p_relay_tests`, `i2p_ssu2_relay_SUITE` |
| Automatic NetDb-driven Charlie selection | done | SSU2 + peer_test + public address candidates; uniform random; one Charlie per cycle; per-Alice 60s rate limit; code-2 reject on failure; tests: `i2p_ssu2_peertest_SUITE` |
| Peer testing | done | measured reachability ladder; a `reachable` test also discovers the external SSU2 endpoint from message 7's Address block and republishes it when no `published_host` is pinned (`7ZVJ155`); ordinary established SSU2 Data packets (i2pd path probes) are a second, corroborated discovery source (`CEAGAC5`); tests: `i2p_peertest_tests`, `i2p_ssu2_peertest_SUITE`, `i2p_ssu2_reachability_SUITE` |
| Measured reachability | done | see `CD7ZBVH`; tests: `i2p_ssu2_reachability_SUITE` |
| TUN interface | partial (separate app) | `i2per_tun` companion app (ADR 0001), shape (a) flow translator (SAM STREAM + RAW/DATAGRAM helpers); the packet data path is out of 0.1.0 scope - it writes raw stream payload into the packet-oriented TUN device (no TCP termination / IP synthesis; see `T57SS4F`); tests: `i2per_tun_*_tests` |
| SOCKS / HTTP proxy / BOB / I2PControl | partial (separate app) | SOCKS and HTTP proxy implemented and shipped as `i2per_proxy`; BOB protocol and I2PControl not implemented (I2PControl is 3.x work, see `TZFYB9R`); tests: `i2per_proxy_*_tests` |
| In-built status monitor | partial (separate app) | `i2per_status` is a read-only HTTP view of a running router, deliberately not started with the router and not in the release artifact (`rebar.config` prod release); held fields rendered (peers/tunnels/netdb/config/SAM), derived rates and reachability ladder; absent: graceful shutdown, non-SAM service rows, peer-test error reasons; tests: `i2per_status_SUITE`, `i2per_status_service_SUITE` and the `i2per_status_*` eunit modules |
| UPnP / NAT traversal service | partial | core module `i2p_upnp_srv`, started under `i2p_optional_sup` when enabled (off by default, hot-switchable); SSDP discovery, SOAP port mapping with renewal, `GetExternalIPAddress` discovery, and automatic rebuild/republish of the RouterInfo over the gateway's external address (NTCP2 and SSU2) unless app env `i2per` -> `published_host` pins one; `i2p_upnp_srv_tests` covers the switch, status and failure surface and drives the SSDP/SOAP wire path hermetically against a fake SSDP responder and SOAP gateway (discovery, Add and renew mappings, GetExternalIPAddress, DeletePortMapping on shutdown, external-address hand-off to `i2p_peer`; the rebuild/republish half is in `i2p_peer_tests`), while a run against a real gateway remains manual; tests: `i2p_upnp_srv_tests`, `i2p_identity_tests`, `i2p_peer_tests` |
| Reseed / SU3 bootstrap | done | fresh-boot NetDb bootstrap from a signed SU3 file: HTTPS fetch (`i2p_reseed`), SU3 container decode/verify against the trust anchor (`i2p_su3`), boot worker (`i2p_reseed_srv`); tests: `i2p_su3_tests`, `i2p_reseed_srv_SUITE` |
| Datagram1 | done | repliable datagram codec `i2p_datagram:encode/3` / `decode/1`, Ed25519 signature over sender destination and payload; tests: `i2p_datagram_tests` |
| Tunnel testing probes (DeliveryStatus) | done | `i2p_tunnel_srv` sends one DeliveryStatus through each active outbound tunnel per interval (0.9.68), with timeout and backoff accounting; tests: `i2p_tunnel_srv_SUITE` (`tunnel_test_timeout_marks_tunnel_failed`, `tunnel_test_receipt_erases_outstanding_test`, `tunnel_test_within_timeout_resends_and_records_identity`) |
| I2NP message codec | done | `i2p_i2np`: short and standard headers, DatabaseStore/Lookup/SearchReply, DeliveryStatus, garlic, tunnel data/gateway, ShortTunnelBuild, OTBRM; tests: `i2p_i2np_tests` |
| Exploratory tunnel pools | done | optional short-hop NetDb lookup pool (`tunnel_pool.exploratory`, `exploratory_hops`; off without the key), kept at size per direction, preferred for lookups and reply paths; tests: `i2p_tunnel_srv_exploratory_SUITE`, `i2p_lookup_srv_SUITE` (`exploratory_pool_used_for_lookup`), `i2p_config_srv_tests` |
| RouterInfo / key-certificate verification | done | `i2p_router_info` parses and verifies the Ed25519 signature (rejecting bad signatures, unreachable/non-published addresses, netid mismatch, missing router.version); `i2p_keys` parses identity certificates (KEY and NULL, unknown types rejected); tests: `i2p_router_info_tests`, `i2p_keys_tests` |

## Post-0.1.0: i2pd 2.61 capabilities excluded from 0.1.0

These capabilities exist in the frozen i2pd 2.61.0 target but are not part of
0.1.0. Each is recorded with its current verdict and the reason, so the
exclusion is explicit rather than silent. The work to close them is tracked in
`TZFYB9R`, except where a row names a more specific ticket. Verdicts mean the
same as above: **done**, **partial** (bounded, or only part of the capability),
or **absent**.

| Capability | Verdict | Reason |
|---|---|---|
| SSU2 post-quantum (ML-KEM) handshake v3/v4 | absent | no ML-KEM handshake in SSU2; new crypto, out of scope for 0.1.0 (`TZFYB9R`; the NTCP2 side is `XGZ21KV`) |
| Offline signing keys (LeaseSet2 flag `0x0001`, streaming `OFFLINE_SIGNATURE`) | absent | both are rejected on decode (`i2p_leaset`, `i2p_streaming`); Datagram2 offline signatures are supported |
| Blinded / encrypted LeaseSet client use | partial | type 5 is stored and served verbatim; blinding and decryption are not implemented and the blinded flag `0x04` is rejected |
| UDP tunnels (udpclient / udpserver) | absent | server tunnels publish TCP services only; SAM datagram covers client-side apps |
| Transport proxies (`ntcp2.proxy`, `ssu2.proxy`) | absent | no proxy option in either transport |
| IPv6 dual-stack | partial | the SSU2 listener opens a v4/v6 socket pair and the address policy handles both families, but only one address is published and hostname resolution is IPv4-only (`inet:getaddrs(..., inet)`); NTCP2 binds a single listen address |
| Shared local destination | absent | each SAM session owns its destination |
| Router family / trust / hidden | absent | no operator configuration for them; the hidden cap is only used to filter peers during tunnel selection |
| NTP time sync | absent | time comes from the OS; uptime is monotonic |
| Yggdrasil meshnet transport | absent | not implemented |
| BOB / I2PControl | absent | not implemented (see the proxy row above) |
| Torrents client service | absent | not implemented |
| Websocks | absent | not implemented |
| HTTP proxy extras (outproxy, address helper, persistent keys, shared destination, tunnel length/quantity tuning) | partial | SOCKS and HTTP relays exist in `i2per_proxy`; the extras are not implemented |

## 0.1.0 material explicitly listed

None as of 0.10.0 (old numbering): operator console shipped as a companion app; `i2per_tun` ships as a companion app but its packet data path is out of 0.1.0 scope (flow translator writes raw stream payload to a packet-oriented device; no TCP termination / IP synthesis - see `T57SS4F`); LeaseSet v1 / EncryptedLeaseSet / MetaLeaseSet partials are bounded by design (publishing not supported) and tracked in their rows above; BOB / I2PControl and the TUN packet data path are out of 0.1.0 scope.

## Freshness

A goal with no recorded date leaks. This file is refreshed whenever i2pd
publishes a release that changes the capability surface; the maintainer opens a
follow-up ticket at that point so the refresh is scheduled rather than hoped for.

## Recapturing the committed vectors

`apps/i2per/test/fixtures/i2pd_ssu2_data_phase.term` holds SSU2 data-phase
datagrams captured from i2pd 2.61.0 — the version this capture covers for the
2.61.0 snapshot above — and
`apps/i2per/test/fixtures/i2pd_ntcp2_handshake.term` holds an NTCP2 XK handshake
and the data phase that followed it. `i2p_ssu2_vectors_SUITE` and
`i2p_ntcp2_vectors_SUITE` replay them in the hermetic gate. The captures are
tied to this snapshot, so they are refreshed on the same cadence as this file:

```sh
I2PD_BIN=/path/to/i2pd just capture-vectors
```

It needs an i2pd binary and no network. Both captures come out of one throwaway
router, so the driver takes SSU2 first and NTCP2 second against the same
instance. Five things about it are not obvious and each cost a capture to find:

- **`reservedrange` must be `false`.** i2pd admits an inbound SSU2 datagram only
  when `!IsInReservedRange(addr)` (`SSU2.cpp:775`), which that flag turns on,
  and its reserved list covers 127/8 and 100.64/10 among others
  (`util.cpp:793`). With the flag left at its default every packet from a
  loopback capture is dropped with "incoming packet received from invalid or
  banned endpoint" and the handshake never starts.
- **`reseed.file`, not `reseed.urls`.** Pointed at a local SU3, i2pd reads it,
  finds every RouterInfo stale, and starts transports immediately. Pointed at
  servers, it retries for `RESEED_GIVEUP_TIMEOUT` (180 s, `Reseed.cpp:26`)
  before giving up. An empty NetDb costs the capture nothing either way: SSU2
  answers a SessionRequest without peers.
- **`ntcp2.published` must be `true`.** The NTCP2 acceptor is created inside a
  loop over the router's own addresses and only for an address where
  `IsPublishedNTCP2()` holds (`NTCP2.cpp:1763`). With `ntcp2.published = false`
  no such address is written, the loop skips every entry, and i2pd binds no
  TCP port at all — the connect that follows fails with `econnrefused` while
  the log looks healthy.
- **Wait on `NTCP2: Start listening v4 TCP port`, and only that line.** i2pd
  also logs `Transports: Accepting incoming connections at port <n>`
  (`Transports.cpp:1608`) for SSU2, and that line appears whether or not NTCP2
  is up. Treating it as evidence of a listener is a false positive that hides
  the case above; the driver greps the acceptor's own line instead.
- **One of our packets is dropped on purpose.** An ACK over a contiguous run of
  packet numbers has an empty range list, and the NACK ranges are the part that
  exercises ACK accounting. The capture swallows one packet so i2pd emits them.

Review the regenerated diff rather than taking it on trust: the ACK accounting
the suite asserts is only meaningful if the capture still contains the loss, and
`a_dropped_packet_stays_a_nack_range` is what fails if a re-capture stopped
producing it.

The SSU2 capture is **not deterministic in packet count**: how many datagrams
i2pd sends before it goes quiet depends on its own timers, so `just
capture-vectors` rewrites `i2pd_ssu2_data_phase.term` with a different number of
packets from run to run. That is fine for a local recapture, but it means the
committed SSU2 fixture must not be regenerated as a side effect of a run where
only the NTCP2 side changed — restore it (`jj restore
apps/i2per/test/fixtures/i2pd_ssu2_data_phase.term`) rather than committing a
noise diff. The NTCP2 fixture's *handshake* bytes are deterministic given the
pinned keys; its `ba_frames` count is subject to the same timer drift.
