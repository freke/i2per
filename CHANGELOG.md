# Changelog

All notable changes to i2per are recorded here. Versions follow the OTP
applications' own `{vsn, ...}`; the release tag is `v` + that version, and
CI refuses a tag that disagrees.

## Release numbering

The numbering changed in December 2026. The schema is now:

| Range | Meaning |
|---|---|
| `0.0.x` | Pre-parity work. The next release is **0.0.10**. |
| `0.1.0` | Functional parity with i2pd: the same things work the same way. |
| `0.2.0`–`0.9.x` | The design phase, once its milestones are defined. |
| `1.0.0` | The first release that is uniquely i2per rather than an i2pd equivalent. |

Entries below this section keep the version they were released under. Those
tags were removed when the schema changed, so `0.10.0` and earlier are history,
not version numbers the current line continues from. Every reference in this
file to the old parity target (`1.0.0`) now reads `0.1.0`; `1.0.0` means only
the first i2per-specific release.

## [Unreleased]

### Changed

- `just live-smoke` with `--live` now runs the shape of a deployed router
  instead of the hermetic self-dial: listeners bind all interfaces, SSU2 is
  enabled and a small tunnel pool is configured, so external-address discovery,
  peer tests and tunnel builds are exercised. The live gate also fails when a
  window of at least two minutes builds no tunnel; peer count alone used to
  report success with zero tunnels (#37KT3WX).

- `router.version` is now `0.9.66` (was `0.9.65`): 0.9.46 (ECIES replies),
  0.9.65 (Prop168 STB bandwidth), 0.9.66 (LS2 service records, Proposal 167)
  and 0.9.68 (tunnel testing) are implemented. Service records live in the LS2
  `properties` Mapping (`i2p_service_record`); operators attach them via the
  `lease_set_options` application env, and SAM `NAMING LOOKUP ... OPTIONS=true`
  returns them. Capabilities continue to be advertised via
  `i2p_router_info:caps_string/3` (bandwidth class, `R`/`U`, floodfill marker).
  (ticket 3QSJ802)

### Added

- Spec-compliance features from ticket WCENW5E: (1) DatabaseLookup now sets
  the ECIESFlag (bit 4, 0.9.46) with enclosed ECIES reply keys and replies to
  ECIES routers with an Existing Session–sealed DatabaseStore/SearchReply —
  the spec's AEAD reply path (`i2p_i2np:db_lookup_ecies/5`,
  `db_lookup_ecies_via_tunnel/6`); the version
  gate is `router.version >= 0.9.46` per the spec's "must only be set when
  sending to routers with version 0.9.46 or higher", and `router.version` is
  now 0.9.46. (2) Tunnel build requests now parse the Prop168 Mapping of
  build options (`i2p_tunnel:parse_build_options/1`) and the hop replies
  include the `b` bandwidth option when the request specified `m` or `r`
  (`i2p_tunnel:apply_build_reply/4`, Prop168 0.9.65); the creator records the
  minimum reported `b` in the outbound tunnel entry. (3) 0.9.68 tunnel
  testing: each established outbound tunnel receives a DeliveryStatus
  through the tunnel every minute; receipts are matched by message ID and
  reported by the endpoint dispatcher, and outstanding tests time out with
  counters (`tunnel_tests_sent`, `tunnel_tests_ok`, `tunnel_test_timeouts`).
  An unanswered test marks its tunnel failed and retires it from the active
  map (`tunnel_failed_outbound_timeout`). Client lookups for types 2-4
  (LS2 options in HostReply) and owner-side LS2 service records are not in
  this pass — see the WCENW5E ticket for the scope decision.

- Tunnel bandwidth parameters, Prop168 (ticket THBTECT — the remaining
  creator side of the "Tunnel bandwidth parameters" feature, API 0.9.65):
  outbound tunnel builds now carry the build-options Mapping on the tunnel's
  gateway record — the creator's capacity probe, `m`/`r` of 0 so the gateway
  replies with its capacity (`b`). The gateway clamps its `b` reply to the
  request's `l` limit ("only to IBGW"), and the creator-side builder
  `i2p_tunnel:build_options/1` enforces the constraint `m <= r <= l` (`r`
  clamped into range, `m > l` an error). The figure is recorded as before —
  the outbound tunnel entry type now includes the `bandwidth` field, filled
  in by the tunnel builder when the build completes.

- A `published_private` smoke profile that publishes the (possibly private) host address with `ntcp2_published=true` and `allow_private_host=true`, mirroring i2pd's LAN behaviour, so an i2per router can receive tunnel build replies on a LAN/VPN instead of being introducer-only (#28JHW04). Selectable via `--profile published_private` in `scripts/live_smoke.escript`.

- A completed SSU2 peer test discovers the router's external SSU2 endpoint from
  Charlie's message-7 Address block and republishes the RouterInfo over the
  observed host and port when neither UPnP nor a pinned `published_host` applies
  (#7ZVJ155). Charlie sends message 7 under Alice's introduction key as the spec
  requires, so a router behind NAT can become reachable without manual
  configuration.

- Established SSU2 Data packets now provide a second external-address discovery
  path: their type-13 Address blocks (i2pd's path probes carry one) are reported
  by the session and forwarded to the peer manager only when two distinct peers
  agree on the endpoint, with a minimum interval between republishes (#CEAGAC5).
  The peer-test path, the `published_host` pin and the live-network publicness
  gate are unchanged.

- Peer-test / Charlie chain observability counters and debug logging so a live
  `no_charlie_report` run can be diagnosed from counter snapshots: candidate pool
  size, dial attempt/success/failure, and message 1-7 chain counters in
  `i2p_counters`, wired through `i2p_peertest_coord` and `i2p_ssu2_conn`
  (#JD5CHPH).

### Fixed

- An SSU2 dial that the responder refused with a zero-token Retry (its
  Termination block carrying the reason; 19 is connection limits) was handed
  to the SessionCreated decoder and died `{protocol_error, created_decode}`:
  a crash report for routine peer behaviour, with the peer's reason thrown
  away. The refusal is now recognised, the park reason carries the peer's
  Termination code, and a real decode failure names the stage it failed at
  (#VG3CAM1).

- Tunnel builds on a firewalled router could never complete: the nearest hop
  (and the OBEP under the direct reply fallback) must hand the build reply to
  us directly, and with no session to us it drops the message, because our
  unpublished RouterInfo advertises no dialable address. The build path now
  asks the peer manager for a session with that hop as the request goes out, so
  the dial runs while the build travels the path. Counted as
  `tunnel_build_reply_peer_requests` (#37KT3WX).

- Ordinary-session SSU2 external-address observations now move only the host
  of the published RouterInfo, never the port. A peer's view of our source port
  is not a listener address; treating it as one republished the RouterInfo with
  a port Charlie cannot dial and destabilised the peer test (#XMTWNYY). The
  peer-test message-7 path still publishes the observed port when a NAT rewrites
  it, and an unchanged host no longer triggers a re-sign.

- Live inbound and outbound tunnel builds timed out every time (12/12 in 300s):
  no client tunnels, no LeaseSet, no SAM. The build STB travelled as a garlic
  clove with `{router, Hash}` delivery inside an already router-directed
  ECIES/Noise-N envelope, and i2pd's ECIES clove handler
  (`GarlicDestination::HandleECIESx25519GarlicClove`) accepts destination,
  local and tunnel delivery only — it logged `Unexpected delivery type` and
  discarded the clove, so the STB never reached the build machinery and no
  reply could ever return. The clove is now LOCAL-delivered (`payload[0] = 0`,
  as i2pd's own `WrapECIESX25519MessageForRouter` writes it), while the router
  hash still names the envelope recipient and the dial target (#S06CRGS).

- A tunnel pool whose inbound builds kept timing out starved the outbound arm
  forever: the outbound tick fell back to building another inbound reply path,
  so no outbound STB was ever sent and no outbound build outcome was recorded.
  After three consecutive timeouts the outbound arm now names our own router with
  `next-tunnel-ID = 0` and delivers the OTBRM directly, restoring outbound
  progress until an inbound reply path works again (#ZA4KMKD).

- SSU2 dial selection now prefers routers with a directly published address
  (NTCP2, or a published SSU2 address) over firewalled routers that can only be
  reached through introducer machinery, and drops routers with no dialable
  address from top-up passes. This reduces SSU2 handshake timeouts on the live
  network by avoiding introducer-backed dials unless no directly dialable peer
  is available (#5QNW2Y1).

- An SSU2 peer test now reports Charlie's observed external endpoint whenever
  message 7 arrives, not only when the test concludes `reachable`, so a router
  behind NAT can learn the public address it must assert before its first
  successful inbound test (#BT0MPG9). The typed peer-test outcome and the
  discovered (or undiscovered) external address are logged at `info`.

- An SSU2 listener bound to a loopback address retried every outbound handshake
  into a kernel `einval` and parked as `{handshake_timeout, session_request}`,
  indistinguishable from a peer that never answered. The send path now counts and
  logs refused datagrams, boot warns when a live router binds SSU2 to loopback,
  and a loopback-bound dial to a non-loopback peer falls back to NTCP2 at once
  with a `{local_address_unroutable, Host}` park reason (#G6VD536).

- NetDb growth lagged i2pd in the same window (75 vs 144 routers): exploration
  now runs every 60 s instead of 120 s, probes 4 floodfills and 4
  non-floodfills per pass instead of 3, returns up to 8 peers per
  DatabaseSearchReply instead of 4, peer top-up now targets 20 managed peers
  (batch 5) instead of 10 (batch 3), and RouterInfos learned from an SSU2
  peer test are stored in the NetDb instead of being used only for the test
  (#QVPGBAY).

- UPnP discovery queried only `InternetGatewayDevice:1`, so gateways that answer
  only `InternetGatewayDevice:2`, `upnp:rootdevice` or `ssdp:all` were missed
  and the router reported `no_gateway` even when a gateway was present; every
  responding location is now tried in turn instead of only the first. Discovery
  failures and the manual `published_host` fallback are documented in the
  service moduledoc (#C2XSEV1).

- The SSU2 peer-test message-4 deadline now measures idle-deferral progress
  instead of reporting while the session is alive: while the in-session
  message 1 is still queued or unacked the deadline extends instead of
  reporting `no_charlie_report` (the SSU2 spec delegates message 1-4 delivery
  to the data-phase ACK and retransmission processes and sets no peer-test
  timeout), and the genuinely-absent conclusion now requires the leg to have
  left the data phase (#P32DAPT).

## [0.10.0] — 2026-11-10

**The hardening release.** 0.10.0 carries the 0.9.0 hardening programme —
parity audit, soak and live smoke, transport modularity, SAM refactor — and
the fixes under Fixed. No wire-format change over 0.8.0, so an 0.8.0
`data_dir` is read unchanged.

### Added

- **Subscription fetcher end to end.** The addressbook subscription fetcher now
  ties inbound stream messages to the streaming connection the fetch is bound to,
  by demux key, so a fetch that completes (Content-Length) while the peer's CLOSE is
  still in flight tears the connection down and lets the next subscription fetch
  without the old connection's traffic reaching the new one (#94XG2E0).

### Fixed

- Addressbook hosts.txt grows without bound because every add appends a line
  (#DPKX73F).
- Client sessions and stream connections leak when their owner dies (#22QEB1A).
- i2p_client_session reports success even when its LeaseSet cannot be
  published (#XNZJQHB).
- SAM create_destination ignores sig_type and every other option (#2CPZVEC).
- Document that EncryptedLeaseSet and MetaLeaseSet expire on an insertion
  ceiling, not on lease validity (#4XKN2ZZ).
- Pending lookups keyed by hash alone let a LeaseSet resolve a RouterInfo
  lookup (#2SEWQ4R).
- SSU2 NetDb-driven Charlie selection docs/parity claim (#S10GRTM).
- Relays hard-close every connection after 5 minutes regardless of activity
  (#DAC8DQT).
- HTTP proxy discards client request headers and supports only GET/HEAD
  (#6EKN0P1).
- HTTP proxy buffers each whole response in memory and never bounds it
  (#KSAXJ91).
- SOCKS5 proxy rejects IPv6 destinations (#XVXHGJS).
- NIF resource destructor closes the fd without deselecting it (#G6C9MCK).
- UPnP documentation now states that it opens a pinhole but does not discover
  or publish the gateway's external address (#A21WPAC).
- Transit has no off switch and is enabled by the shipped profile, contradicting
  README and parity (#JG1F136).
- Without a profile or configuration value for `transit_max_tunnels`, the
  transit limit now defaults to 0 and transit builds are rejected; set a
  positive limit to retain transit participation (the shipped profile sets 10)
  (#JG1F136).
- Malformed or out-of-order tunnel fragments crash the tunnel manager
  (#Z9K8HX7).
- parse_tunnel_data discards the fragment map built by parse_fragments
  (#W88ZB2V).
- i2p_stream_conn can be made to allocate an arbitrary sequence list from a
  peer packet (#SCX0S7G).
- just dialyzer is red: unmatched `{tun_write, ...}` returns in
  i2per_tun_flow (#506FG99).
- i2per_tun held sessions retain every received byte forever (#GJC9NWC).
- TUN data path has no end-to-end test (#B0BGEZJ).
- i2p_admission_SUITE is red: the stream fixture owner exits and takes the
  connection with it (#DMB60CP).

## [0.9.0] — 2026-11-02

**The parity-and-hardening release.** 0.8.0 landed the operator surface; 0.9.0
audits every docs/parity.md verdict against the tree, runs the soak and live
smoke against a real i2pd and records the result, and lands transport
modularity plus the SAM refactor — so transports can be added or removed
without core edits and the SAM TCP listener is a thin translator onto
i2p_sam_api. No wire-format changes over 0.8.0, so an 0.8.0 `data_dir` is
read unchanged.

### Added

- **Transport modularity.** A behaviour + registry for transports, with
  per-transport reachability, ready dispatch and a type union, plus a boot
  matrix across ssu2/ntcp2/both/neither (#Z2DRRT5).
- **SAM refactor.** The SAM TCP listener becomes a thin translator onto
  i2p_sam_api; STREAM ACCEPT and STREAM FORWARD move to their own socket;
  refusal replies use CANT_REACH_PEER MESSAGE= (#EK3AAZK, #CW1GSZ7,
  #TEHF4CA).
- **Hermetic tests.** i2per_proxy and i2per_tun direct-call paths covered;
  core-test harness starts only missing managers and stops only its own
  (#GCG32QC, #S58GQB9).
- **Soak and live smoke.** Run against a real i2pd 2.61.0; all six interop
  cases pass (#8C9B3NJ, #ZVFFADC).

### Changed

- **Parity audit.** Every docs/parity.md verdict re-checked against the tree
  with evidence citations; BOB/I2PControl formally excluded from 0.1.0 scope
  (#4Y3Q67H, #TV31DT0).
- **README claims.** Three claims contradicted by the tree corrected (proxy
  methods, proxy SAM-only, tun listen_host) (#YQBPYTJ).

### Fixed

- UPnP never re-discovers a gateway that moved (#EQV4M98).
- i2p_status_data:lease_set_detail/0 returns entries its own spec forbids
  (#6S6PSGS).
- i2per_tun_ip crashes the TUN device on a malformed header length
  (#NKPA3CJ).
- i2per_tun_dev flows map grows for the life of the process (#DY8SCVT).
- i2per_tun_dev SAM session creation blocks the TUN reader up to 15s per
  new flow (#S84MPBW).
- i2per_tun_sam:naming_lookup accepts injection characters (#SCDVZEW).

## [0.8.0] — 2026-10-25

**The operator-surface release.** 0.7.0 filled in the data plane; 0.8.0 lands
the operator surface around it: TUN and the proxy/console as companion apps
(ADR 0001), UPnP port mapping, transit and floodfill promoted with an `auto`
capacity mode and expiry accounting, and a complete status monitor — so a
router can be run, reached and observed like an i2pd, with the core staying
data-only. No wire-format changes over 0.7.0, so a 0.7.0 `data_dir` is read
unchanged.

### Added

- **i2per_tun.** TUN companion app progressed from fd spike to a working
  flow translator: SAM v3 client (STREAM plus RAW/DATAGRAM helpers), static
  IP -> destination config, per-flow SAM STREAM relay, host-facing TCP
  listener, supervision, packet/byte and per-flow counters, IPv4/TCP/UDP
  parsing, and a hermetic Common Test suite against a mock SAM server
  (#D3750BZ). Shape (a) (flow translator) won over shape (b)
  (point-to-point); UDP datapath via SAM RAW/DATAGRAM lands on the same
  helpers. Companion apps now talk to the core over Erlang instead of SAM
  (#E1CHFWF).
- **i2per_proxy.** Operator console and proxy as a companion app: SOCKS and
  HTTP surfaces, SAM/relay helpers, hermetic tests for the direct-call path
  (#MMZB5CG, #E1CHFWF).
- **UPnP / NAT traversal.** `i2p_upnp_srv`, bounded and off by default, with
  SSDP discovery, SOAP port mapping with renewal, hot-switchable (#JAVEQN2).
  Opens the pinhole only: it does not discover the gateway's external address,
  change `ntcp2_published`, or rebuild/republish the RouterInfo, so a
  reachable RouterAddress still requires `host` (and `ntcp2_published`) to be
  set to the external address (#MFNTNEN).
- **Status monitor.** Held fields exposed in `i2p_status_data:view/0` and the
  status page (peers, tunnels, NetDb, config, SAM), with derived rates and
  the reachability ladder (#J6HW8NA, #P872VC7, #M1N7K53).
- **Transit and floodfill.** Floodfill gains an `auto` capacity mode (bandwidth
  class O or higher plus a published NTCP2 address) and transit tunnels gain
  expiry accounting (#Q3WYG3B).

### Changed

- **Companion-app transport.** `i2per_proxy` and `i2per_tun` reach the core
  over the Erlang network instead of SAM (#E1CHFWF).

### Fixed

- **UPnP telemetry.** The four port-mapping counters are declared, so
  discovered/renewed/lost/refused record instead of raising into a swallowed
  `catch`, and the discovery event carries the gateway URL as a binary
  (#R7XQFMP).
- **Proxy listener survives accept errors.** `emfile`, `enfile` and
  `econnaborted` no longer crash `i2per_proxy_listener`, which the supervisor
  could not keep alive on a busy proxy; the listener retries after 100ms and
  keeps accepting (#YBTMCNP).
- **SAM fallback speaks SAM v3.** `i2per_proxy` and `i2per_tun` open the stream
  on a second socket and keep the session socket open, as SAM v3 requires.
  STREAM CONNECT on the session socket is rejected by i2pd as `Socket already in
  use`, and closing that socket to release it ends the session, so the SAM
  fallback could not work against a real bridge. Both apps' mocks now reject the
  one-socket conversation, so the defect cannot pass the gate again (#BCZS65N).
- **The SAM bridge takes a stream's own socket.** `STREAM CONNECT` now arrives
  on a fresh client-to-SAM socket, as SAM v3 and i2pd require: the session
  looks its id up in the registry, opens the stream on the socket's behalf and
  hands the connection over, so the session socket stays in line mode for its
  whole life and one session can carry several streams. A CONNECT on the
  session's own socket is answered `SESSION STATUS RESULT=I2P_ERROR
  MESSAGE="Socket already in use"` and closed, an id no live STREAM session
  owns is `STREAM STATUS RESULT=INVALID_ID` and closed, and a failed connect
  closes its socket too — all matching i2pd. A session now unregisters its id
  on exit and closes the streams it still holds, so a dead session cannot leave
  a stream of its own or a reusable id behind; a stream already paired with a
  local listener is not tracked after the hand-off and can outlive it.
  `STREAM ACCEPT` and `STREAM FORWARD`
  still act on the session socket; both need a socket of their own to match the
  spec and are filed separately (#7CBQQF7).
- **No session leak from a destination-map connect.**
  `i2p_sam_api:stream_connect/3` stops the ephemeral session it creates when the
  connect fails, and that session ends with its last connection instead of
  outliving it (#FZKBZ1H).

## [0.7.0] — 2026-10-22

**The LeaseSet-and-Datagram release.** 0.6.0 automated reachability; 0.7.0
fills in the data plane: the router parses, stores and serves the LeaseSet
family (v1, EncryptedLeaseSet, MetaLeaseSet), publishes its own addressbook,
and implements the Datagram2 codec end to end through SAM with replay
protection. No wire-format changes beyond the LeaseSet family and Datagram2, so
a 0.6.0 `data_dir` is read unchanged.

### Changed

- **LeaseSet family.** The NetDb parses, stores and answers lookups for
  LeaseSet v1 (store type 1), and decodes EncryptedLeaseSet (store type 5) and
  MetaLeaseSet (store type 7) (#VANCF02, #3G0Z06C).
- **Addressbook publication.** i2per publishes its own `hosts.txt` to a
  configured hosts file instead of only subscribing to remote addressbooks
  (#GDEGVQH).
- **Datagram2.** Full codec (flags, options, signature over the target hash)
  with a bounded per-destination replay window, wired through SAM with send kind
  and inbound delivery; optional options mapping and offline signatures
  (#NTWZWTC, #E2QX0HF, #F0KZAJ6, #EF88ASV, #R85EHTA).
- **Logging floor.** Checklist enforcement restored (#NT2GZ7V); the XZTYAVX
  level-gated debug path forward-ported (#7STWF7T); ssu2 cc tests moved to
  Common Test (#XJ62X6Y).
- **CHANGELOG.** Sections reordered newest-first (#H435BMC).

### Fixed

- **CHANGELOG ordering.** 0.5.0 no longer appears above 0.6.0 with
  `Unreleased` wedged between them (#H435BMC).

## [0.6.0] — 2026-10-21

**The reachability-automation release.** 0.5.0 managed throughput; 0.6.0
manages reachability: a router selects its own Charlies from the network
database instead of requiring the operator to supply one, and the tunnel stack
builds variable-length tunnels up to i2pd's 7-hop cap. The NTCP2 XK handshake
joins the hermetic gate. No wire-format or configuration-key changes, so a
0.5.0 `data_dir` is read unchanged.

### Changed

- **Automatic NetDb-driven Charlie selection.** Bob (the introducer) now
  selects a Charlie from the NetDb on an inbound PeerTest message 1 instead of
  requiring the operator to supply one: SSU2 address with the `B` peer-test
  capability and a published host/port, uniform random, one Charlie per cycle,
  per-Alice 60s rate limit, and the deterministic "no Charlie available" reject
  (code 2) on any failure. The manual `dial_charlie/3` path remains for tests
  and operators (#6TGF083).
- **Tunnel build v2 (variable tunnels).** The maximum tunnel hop count is
  raised from 3 to 7 (i2pd parity) across the tunnel stack; the default build
  stays 3 hops (#K62PQHJ).
- **NTCP2 vectors in the hermetic gate.** The NTCP2 XK handshake is now captured
  from a real i2pd alongside the existing SSU2 data phase, and
  `i2p_ntcp2_vectors_SUITE` replays it on every push with no i2pd and no
  network: our msg1 and msg3 re-encode to the captured bytes, i2pd's msg2 opens
  under the reconstructed handshake state, and the data-phase frames that follow
  decrypt under keys derived from it (#7B96TT8).
- **Test layering.** Three system tests that sat in the eunit layer now run in
  Common Test (#ZN4GA6B).

### Fixed

- **NTCP2 keepalive frame length.** The capture sender advanced the SipHash
  state once before handing it to `encrypt_frame/4`, which advances it again, so
  the frame length went on the wire masked against one digest too many and a
  peer would have dropped the frame. The sender now makes the same single call
  the production path does; `the_keepalive_re_encodes_to_the_captured_bytes` is
  the replay case that would catch a regression (#7B96TT8).

## [0.5.0] — 2026-10-19

**The performance release.** 0.4.0 hardened the dial and hot path; 0.5.0 adds
throughput management: SSU2 estimates RTT and runs window-based congestion
control instead of a fixed resend timer. No wire-format or configuration-key
changes, so a 0.4.0 `data_dir` is read unchanged.

### Changed

- **SSU2 congestion control and RTT.** SSU2 now estimates RTT and runs
  window-based congestion control, so a router manages its own throughput
  instead of relying on a fixed resend timer (#RC68AGE).
- **Hermetic protocol gate.** The SSU2 data phase is captured from a real i2pd
  and committed, then replayed on every push (#3TC871W).
- **Observability.** `i2p_status_data:view/0` now reports aggregate SSU2 RTT
  and congestion window (view version 5), and the status page surfaces them
  (#3HWTDQV).
- **Scope.** 0.5.0 anchors on RC68AGE alone; NetDb-driven Charlie selection
  is deferred to 0.6.0 unless it lands small (#01T1WWE). The i2pd interop
  suite stays a local diagnostic, not a required CI gate (#HD80K76).

### Fixed

- **Send queue fairness.** A full SSU2 send queue now drops its oldest queued
  packet (rather than the newest) and announces/logs the drop instead of
  discarding silently (#7NRF872).
- **Status page coverage.** The four SSU2 rows are tested and the `n/a`
  metric list updated with them (#DQ40YW8).
- **Documentation truth.** `config/sys.config` no longer claims the hot
  transport flip is an unbuilt ticket, and `docs/parity.md` marks the
  streaming protocol done (#EAZB4CS).
- **Cleanup.** Dead `rtt`/`rtt_ms`/`srtt`/`cwnd` accessors, an unused
  listener registration path, and two orphaned test helpers are removed
  (#WDJ7NV1).
- **Test reliability.** The NTCP2 70k-frame flood hang guard is widened
  (#SM1MJN0).

## [0.4.0] — 2026-10-18

**The hardening release.** 0.3.0 added protocol surface; 0.4.0 pays for it:
every dial is bounded, the SSU2 hot path is cheaper, and the dead weight is
gone. No wire-format or configuration-key changes, so a 0.3.0 `data_dir` is
read unchanged.

### Changed

- **Dial convergence and routing.** The three dial parks (transit, peer-test,
  tunnel-build) are each bounded by a single derived number rather than a
  configuration knob (#SV6S264). The dial transport preference can now be
  flipped at runtime without disturbing in-flight dials or established
  connections; only the boot-time availability half stays boot-only (#0JJ375C).
  The two coordinators' supervision shape and enable key are settled (#33KNKEC).
  `connect_via_introducer/5` gained coverage, and the three defects it found
  (requester leg wiring, Charlie's granted token, RouterInfo retention on the
  redirect) are fixed (#98GAVQK). The re-flood is gated on a nonzero
  DatabaseStore reply token in `i2p_peer` as well as in both references and
  `docs/protocol.md` (#EPQVQA7). Bob now rejects a SessionRequest whose token
  it has not granted, answering with a Retry that grants a fresh one, so a
  granted relay token actually authorises the dial (#BFKFGY0). A token'd
  DatabaseStore is answered with a DeliveryStatus carrying the reply token
  instead of the store's own message id (#9TN7XF2).
- **Hot path cost.** Dirty-scheduler crypto flags are shipped (#VXRH456).
  Per-datagram syscall and log allocation in the SSU2 hot path is removed
  (#XZTYAVX). An SSU2 session no longer retains a RouterInfo it is not using
  (#ER0J6KM). Undecryptable garlic stops scanning destinations at the first
  open instead of paying a full ECIES open per candidate (#YN2RZNN). The
  floodfill lookup walks a floodfill-only index instead of scanning and
  sorting the whole store (#13EY2MQ).
- **Simplification.** The unused Noise XX ratchet and ElG2 surface is removed
  (#SHX43XC). `i2p_sam_proxy` no longer ships as a documented feature
  (#EK2KTKP). `i2p_streaming`'s field accessors are read through and written
  around, closing parity's "streaming protocol: partial" row (#C252TF7).
- **Test gate.** The eunit layer's shared-state cases are isolated, so
  `counters_are_unique_test` and `add_is_a_no_op_while_the_owner_is_absent_test`
  can no longer be order-dependent (#PJZZFKR).
- **Doc truth.** `docs/parity.md` no longer bills the Charlie hole punch as
  0.1.0 material; 0.3.0 shipped it (#SMD2V01).

### Fixed

- RouterRequestStatus (I2NP type 20) is confirmed absent from i2pd, Java I2P
  and the I2NP spec; the slot it vacated is taken by #EPQVQA7 (#GF37P50,
  no code change).

## [0.3.0] — 2026-10-13

**The Charlie role is implemented.** `i2p_relay_coord` now answers a RelayIntro
on the tagged session as Charlie: it verifies Alice's RelayRequest signature
with the router signing key her own forwarded RouterInfo publishes, checks her
asserted endpoint for being punchable, and on accept signs a RelayResponse with
its own key and answers twice — in-session to the introducer, and again inside
the out-of-session HolePunch (type 11) sent straight to her asserted endpoint.
A refusal is answered in-session only, with no punch, and carries Charlie's own
reject code (70 Alice unknown, 67 signature failure, 65 endpoint not punchable,
66 the punch budget is spent).

Two bounds the reference implementations do not have: the punch is rate-limited
by a per-session token bucket (a burst of 4, then one per second), and the
endpoint predicate refuses loopback, private, link-local literals and privileged
ports. Neither i2pd nor i2p-java rate-limits a punch this way.

Supporting changes: `m:i2p_addr_policy` is the one predicate for "is this
address on the public internet", shared by the boot validation (which had its
own copy) and the punch gate. `m:i2p_peer` forwards a RouterInfo to both
coordinators, which is the one shape that is not exclusively owned — the
peer-test coordinator needs it for a message 1 and the relay coordinator for a
RelayIntro.

### Fixed

**A review of the Charlie role found several interop and cleanup defects before
the release.** Charlie's RelayResponse is now signed over the introducer's hash
rather than this router's own hash, which is the hash Alice signed against.
The out-of-session HolePunch now carries a usable endpoint: IPv4 addresses stay
4 bytes, IPv6 addresses stay 16 bytes, and the punch path stops converting
through a string form that could never be parsed. The address policy also
rejects IPv4-mapped and IPv4-compatible IPv6 literals instead of treating the
surrounding zeros as a public address.

A session that dies by monitor `DOWN` now runs the same coordinator cleanup and
relay-tag removal as a session that closes with an explicit SSU2 termination,
so dead introducers no longer accumulate in the coordinator's session table.
The identity rebuild and SSU2 introducer swap recompute the measured capability
caps instead of carrying the previous verdict into a new RouterInfo. An
`unknown` peer-test result no longer resets a promotion streak, and repeated
promotion or demotion transitions no longer re-fire the same coarse change.

The SSU2 listener no longer crashes when a peer-asserted endpoint cannot be
sent to. The bus registry row is written before the forwarder is attached, and
the forwarder demonitors its collector on termination. The release profile now
builds the `0.3.0` relx release.

### Added

**Every bus-carried fact now has a record that outlives the bus.** ADR 0002 has
said since acceptance that a fact on the event bus may also be written to the log
"except at a level that is off by default", and the tree delivered that clause
nowhere: seven facts were announced and not recorded anywhere else. Each of the
seven now writes a `debug` line beside its `notify/1` site — ten sites, because
`lookup_failed` and `leaseset_publish_failed` are each announced from more than
one place — carrying the key, the reason and whatever else the announcement did.

This is what makes the bus's bound survivable. A bound that kills the manager
destroys the bus's copy of every fact it was carrying, and with no second copy a
fact is lost at exactly the moment somebody goes looking for the reason. The
level is the control rather than a gate: `debug` is off under the shipped
`notice` default, so `lookup_failed` on a router that cannot reach the network
is still not a line per lookup.

`i2p_log_checklist_tests` pins both directions, and neither was checkable before:
every `bus` row has such a record, and no `log` row has one — a shadow under a
fact already recorded at a level an operator sees is the duplication ADR 0002
exists to prevent, and nothing switches it off for whoever is reading `debug`
afterwards.

ADR 0002 also now states its one real overlap explicitly, which it had left to be
guessed at: `unhandled_ssu2_block_peer` is on both instruments above `debug`,
because `i2per_status` is never started by the router and the log is therefore the
only instrument that exists for a subscriber-less node. That is the opposite
arrangement from the seven bus rows — log-first rather than bus-first — which is
why the check pins the asymmetry rather than a general rule. Whether it should
collapse to bus-only stays open on #HPH59JN.

### Added

**The far side of the bus is now readable.** A subscriber on another node that
falls behind grows without limit, and nothing on this router could see it: there
was no cap to set and, as it turned out, no reading either.
`m:i2p_events:sample_far_backlog/0` reads every remote subscriber's queue depth
and answers with the deepest. It is a read, not a published figure — the core
does not hand data to a stats process it does not control — so with nobody asking,
it costs the router nothing.

The far side cannot be bounded, and that is now measured rather than assumed
(#RWTMGJ9, OTP 28.5): `process_info/2` against a remote pid raises `badarg` for
every item, the distribution exposes no queue depth through `system_info`,
`statistics`, `port_info` or `memory`, and `{async_dist, false}` does not supply
one — under a 300,000-event flood against a collector that never drains, the far
mailbox took **all 300,000** while a non-`async_dist` relay never parked. The
runtime applies no back-pressure to a process that is not consuming. Bounding it
would mean credit/ack flow control, which changes the delivery contract for every
subscriber; reported is what shipped.

The registry the reading walks is the bus's own state, written where the handler
is added and removed, so it cannot drift from what the bus is carrying. It is
pruned when a collector is found gone, which is the only thing that keeps it from
growing across status-service restarts — `m:i2per_status_state` never unsubscribes.

### Fixed

**Six `gen_event` callbacks in `m:i2p_events` were exported, documented and never
executed.** The manager was started with the bare `{local, ?MODULE}` form, which
`gen_event:start_link/2` does not read as a `{Module, Args}` pair, so `gen_event`
substituted its own module and the manager ran its callbacks. Measured: such a
manager reports `current_function = {gen_event, fetch_msg, 6}`, and an `init/1`
that prints is never entered. There is no form on this OTP that both registers the
name and names a callback module — `{Mod, Args}`, `{local, Name, Mod}`,
`{global, Name, Mod}` and `{via, Mod, Name, Args}` each exit `badarg` — so the
registry lives with the sampler instead, which is a process the module does start.

`manager_callbacks_test` had asserted all six by direct call, under a comment
giving the wrong reason for their being unreachable. A case that calls a function
directly passes whether or not anything calls it, which is how dead callbacks read
as covered. **All six are now deleted, and so is the case** — together with the
`-behaviour(gen_event)` declaration, which asserted the same arrangement and which
dialyzer read as one. `m:i2p_events` is a publisher and a registry owner, not a
manager, and the module says so with the measurement rather than with six functions
that cannot run.

Two further measurements settled it rather than the taste of it. `gen_event`'s own
`init_it/6` still takes the manager's module and arguments and discards both
(`init_it(Starter, Parent, Name0, _Mod, _Args, Options)`), so the manager-module
concept is vestigial upstream rather than merely unexposed from `start_link/2`. And
`gen_event:call/3,4` dispatch to a named **handler**, never to the manager module, so
`handle_call/2`'s `{error, unsupported}` was a reply to a question no caller could
ask.

**The backlog sampler survived a bus restart and was started a second time.**
`start_link/0` runs in the supervisor, so its `spawn_link` linked the sampler to
the supervisor — not to the bus — and every restart both kept the old sampler
alive and started another. Two loops wrote the same gauge every 5s, one of them
publishing a depth for a manager pid that no longer existed, which `depth/0`
answers as `0`: a restarted bus reported "no backlog" from a process watching
nothing. The sampler now monitors the manager and exits with it, and a restart
stops any predecessor synchronously before creating the registry.

**`ets:new(Name, Opts)` without `named_table` produces a table that is unreachable
by name.** Measured on OTP 28.5: `ets:info(Name, size)` answers `undefined` and
`named_table` is `false`, while `ets:info(Tid, name)` cheerfully reports the atom.
The table works, holds rows, and cannot be reached by the name every other
function uses — a silent failure that reads as an empty registry.

### Fixed

**A dead subscriber's forwarder stays on the bus forever.** `i2p_events_forward`
sent each event to the collector and returned `{ok, State}` — and a send to a
dead pid is not an error, so a collector that died raised nothing. `gen_event`
removes a handler for a delete, a stop or a crash, and none of the three fired:
every subscriber restart left one more forwarder attached, and every event was
dispatched to all of them. Measured: five attach-and-die cycles left six
handlers, and one dead forwarder cost 8,951 µs across 20,000 announcements,
linear in the dead count.

The forwarder now takes itself off. It monitors its collector from `init/1` —
inside the manager, so the `'DOWN'` is owned there — and returns
`remove_handler`, which is `gen_event`'s own silent self-removal. The `'DOWN'`
reaches it because \`gen_event:fetch_msg/6\` receives with a catch-all and
\`gen_event:handle_msg/3\` hands every unrecognised message to every handler's
`handle_info/2`, so a monitor a handler made is a message the handler is
handed. That was worth measuring rather than assuming: the natural reading is
that a stray message accumulates in the manager's mailbox, and it does not.

**Every way a collector can go is covered**, on OTP 28.5 / ERTS 16.4.0.6: the
process killed locally, the process killed on another node, and the far node
stopped outright — which is the deployment that leaks in production, since
`i2per_status_state` runs on its own node and never unsubscribes. In every case
the handler is gone and the bus still answers.

**It is done inside the manager, and that is the point.** The obvious
alternatives — a watcher process per subscription, or the subsampler reaping —
both remove the handler with `gen_event:delete_handler/3`, which is an rpc with
no timeout and so stops working precisely when the bus is wedged, which is when
a pile-up matters. A handler removing itself needs no rpc and cannot be blocked
by one.

**The subscriber registry now drops the dead pid too**, which it did not: the
row outlived the handler, and `i2per_status_state` restarting on its own node
grew it once per restart. The subsampler — the process that already owns that
table, and already exists to hold bus state no `gen_event` call can reach — takes
a monitor per registered row and drops it when the pid goes. A monitor rather
than an liveness probe, because the alternative for a *remote* pid is the `erpc`
round trip the far-side sweep already makes, once per subscriber per tick,
forever. Two processes, one fact: the manager answers "should the bus keep
calling this pid", the subsampler answers "is it still listed".

**A failed NTCP2 handshake reported `{error, normal}` instead of why it failed.**
The connection process announces `{connect_failed, PeerHash, {handshake, Reason}}`
to its owner and then exits `normal` — normally, because an unreachable peer is a
dial outcome and a crash report per candidate would bury bounded discovery's log.
But `f:i2p_ntcp2_conn:connect/3` reports its result from the monitor's `DOWN`,
and an `exit(normal)` carries `normal`: the exit reason of a process that ended
cleanly, which says nothing about a handshake. The reason was being delivered and
then thrown away — it sat unread in the caller's own mailbox.

`f:await_connection/2` now reads that announcement before the `DOWN` it precedes
(the same process sends it and then exits, and signals from one process to
another are ordered), so `f:connect/3` returns the handshake's own reason:
`{error, {handshake, {connect_failed, econnrefused}}}` for a dead port rather
than `{error, normal}`. A caller that passed a different `owner` is not the
announcement's recipient and still learns only that the connection ended — that
is the documented remainder of the contract, and the pid that was told why is
the pid that asked for the dial.

## [0.2.1] — 2026-10-07

**A patch release, because the defect was a silent one.**

0.2.0 shipped and was correct in behaviour except for one thing an operator
could not see: a reseed could quietly put fewer RouterInfos into the NetDb
than the bundle it had just fetched and verified, and nothing said so. There
are no other changes on this tag.

### Fixed

- **A reseed could silently take fewer RouterInfos out of a bundle than the
  bundle held.** The entry-name filter asked `filename:extension/1`, which
  reads `/` as a directory separator, so an entry whose name put one before
  the `.dat` suffix reported no extension and the RouterInfo behind it was
  dropped — with nothing logged, leaving a NetDb a router short and a
  reseed that reported success. A RouterInfo was lost about once in 128
  reseeds and was the cause of a red release gate about one run in seventeen
  (#Q6NKB9P). The suffix is now matched off the end of the name, and an
  entry the reseed client still cannot take is recorded as the new
  `reseed_routerinfo_skipped` log fact instead of vanishing.

### Upgrading

The wire formats, the configuration keys, the read API's key set and the
artifact's layout are all unchanged from 0.2.0, so an upgrade is the new
tarball and nothing else. A `data_dir` written by 0.2.0 is read by 0.2.1
unchanged. See the README's [upgrade
note](https://github.com/freke/i2per/blob/main/README.md#known-issues-and-limitations):
path migration is still not supported, so upgrading means installing a new
tarball.

## [0.2.0] — 2026-10-07

Promotes `v0.2.0-rc1` (tag since removed with the old numbering) unchanged in
behaviour: the tag carried the same tree plus this version bump and
the 0.2.0 documentation pass. The change list below is the release's; the
release candidate is the same release before the version was final.

## [0.2.0-rc1] — 2026-10-07

**Operable: a release an operator who did not write it can run, and see.**

### Added

- **Versioned public read API over the event bus.** `i2p_counters` holds the
  counters and node uptime; the read API serves them under
  `i2p_status_data:view/0`, including a `bus_backlog` gauge sampled with
  `process_info/2` so a wedged bus is observable from outside the bus.
- **The telemetry contract.** Tunnel build/fail tallies, per-transport
  byte counts (NTCP2 and SSU2), transit relay bytes, and three new events —
  `peer_connect_failed`, `transit_denied`, `leaseset_publish_failed` —
  plus `lookup_failed` carrying the reason an answer did not arrive.
- **A logging floor.** `i2p_log` owns the router's level and hot key; a
  shipped `logger` default in `config/sys.config`; the three boot gaps
  closed; the 3am checklist is a build-time gate (#9ZZRQQN), so a missing
  required fact fails the build rather than the night shift.
- **The status page derives, not stores.** Rates and the tunnel success
  ratio come from differencing counters at read time.
- **CI produces the release.** Tagging `v*` builds the relx tarball and its
  provenance MANIFEST and attaches them to the GitHub release; the
  documentation site is published to GitHub Pages from the same tag, with
  `source_ref` and version taken from the tag being built.

### Fixed

- An SSU2 session's replay window grew without bound (#7GP4A4K).
- One wedged NTCP2 connection could block the peer manager forever (#G4TF5RT).
- The NTCP2 listener, and separately the SAM listener, accepted one
  inbound connection per second (#ZYQ227K, #EP6SRK1).
- The SSU2 listener did per-connection work in the shared socket owner (#YNBT5ZD).
- An NTCP2 session died at frame 65536: the data-phase message counter is
  now 64 bits (#R8WNYK3).
- `i2p_garlic` crashed the tunnel manager on a store type 5 or 7
  `DatabaseStore` (#XNBSG6A); a floodfill re-broadcast a LeaseSet it
  could not parse (#JDQ8E3Q).
- The tunnel path blocked on a NetDb call for every 1028-byte frame (#W46KMT8);
  client sends blocked on the tunnel manager's call (#G9HZK8F); NetDb ran
  signature verification and disk IO inline (#PPW41Y4).
- Admission for the three client-facing connection kinds took a node-wide
  distributed lock (#41D5PFF); streaming had no cap at all (#GS6VKZ8).
- The event bus could be parked by one slow subscriber node — the manager
  now spawns with `{async_dist, true}` — and `notify/1` could crash its
  emitter on a killed manager (#ZYNNQKQ). The backlog is reported, not
  silently grown; the `max_heap_size` bound was removed after measurement
  showed it could not fire for the case it was adopted for (#VH7Z0KJ).
- A stuck dial stranded its peer in `connecting` for the process's life
  (#8V1Z06A); the dial path discarded the SSU2 failure reason, so a park
  was invisible (#1Q4JREN); the read API flattened `connecting` into
  `other` (#X7BP9G1).
- An unhandled SSU2 block was announced once per peer and counted every
  time; the counter now carries the total (#HPH59JN's flood criterion).
- ~30 smaller fixes recorded on the board, from a PropEr generator that set
  its own cost by lottery (#RJPXXGX) to a compat CI job that had never run
  (#60S5R8T).

### Changed

- `just check` runs dialyzer; the docs step fails on warnings rather than
  printing them.
- `i2p_events:subscribe/1` / `unsubscribe/1` are the published entry point;
  nothing outside the core calls `gen_event:*` directly.
- The dial transport preference is three values — no UDP / enable UDP /
  prefer UDP (#75YRPJ7).
- The RouterInfo expiry horizon slides with store size (#RA5PVR1); the
  closest-peer lookup no longer rehashes per comparison (#8YGZFB8); the
  floodfill lookup no longer hashes per candidate, via a day-tagged routing-key
  memo (#8YGZFB8).

### Known issues

- The event bus's far side is unbounded: a subscriber node that does not
  drain its distribution socket grows without limit, and OTP 28 offers no
  expressible cap from the router side (#RWTMGJ9). `bus_backlog` will
  read zero there because the manager never parks.
- Seven bus-carried facts have no log record yet; taking the log to
  production level is deferred (#ADQ3WVM).
