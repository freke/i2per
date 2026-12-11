# i2per

`i2per` is an Erlang/OTP implementation of an I2P router with a SAM v3 client
bridge. This repository contains the 0.0.10 development line. It implements the modern
X25519 and Ed25519 protocol surface, including NTCP2, SSU2, ECIES tunnel
creation, LeaseSet2, the I2P streaming protocol, and bounded tunnel relay
participation.

The project interoperates with I2P routers. It does not bundle code from
`i2pd` or `i2p-java`; the repository's `NOTICE` file records the attribution.

> **Status: 0.0.10 is the next release.** The release page
> (<https://github.com/freke/i2per/releases>) will carry the relx tarball and its
> provenance MANIFEST, built by CI from the tag rather than by a person
> remembering to run `just release`. The documentation site is published from the
> same tag at <https://freke.github.io/i2per/>. `CHANGELOG.md` records what
> changed, including the known issues an operator should know about. See
> [Release numbering](#release-numbering) for what `0.0.10`, `0.1.0` and `1.0.0`
> mean.
>
> 0.0.10 is the hardening release. It carries the 0.9.0 parity-and-hardening
> programme — every docs/parity.md verdict audited against the tree, the soak
> and live smoke run against a real i2pd and the result recorded, transport
> modularity as a behaviour + registry, the SAM TCP listener as a thin
> translator onto i2p_sam_api, hermetic proxy/tun direct-call paths — and adds
> the 0.0.10 fixes: transit participation is off by default and 0 disables it,
> the addressbook subscription fetcher ties inbound stream messages to the
> connection it owns, the HTTP proxy forwards the client's headers and bounds
> its response buffering, the SOCKS5 proxy accepts IPv6, and the tunnel,
> streaming and TUN paths are hardened against malformed input. The logging
> floor and test gate carry forward. No wire-format changes over 0.8.0, so an
> 0.8.0 `data_dir` is read unchanged. The external i2pd interoperability suite
> is a required diagnostic for the release; all six cases pass against i2pd
> 2.61.0.
> See [ADR 0001](https://github.com/freke/i2per/blob/main/docs/adr/0001-data-only-core-with-presentation-apps.md),
> [ADR 0002](https://github.com/freke/i2per/blob/main/docs/adr/0002-the-logging-floor-the-bus-is-the-instrument.md)
> and the [changelog](CHANGELOG.md) for the reasoning.

## Source

```sh
git clone https://github.com/freke/i2per.git
cd i2per
```

## Requirements

The toolchain this tree is built and gated against:

- Erlang/OTP 28 (erts 16.4.0.6)
- `rebar3` 3.27
- `just` 1.58
- `erlfmt` 1.8

`just check` runs `erlfmt`, which is not part of a stock Erlang install, and
`rebar.config` compiles with `warnings_as_errors` — so a different OTP version
can fail on warnings this one does not produce. Use the pinned environment
instead of assembling the toolchain by hand.

**The pinned environment loads itself.** `.envrc` puts it in every shell you open
in this directory, including your editor's, a REPL and anything an agent runs:

```sh
git clone https://github.com/freke/i2per && cd i2per
direnv allow      # once per checkout, and deliberately not automatic
```

That prompt is direnv's, and it is a security boundary rather than a papercut:
running an `.envrc` executes shell code from the checkout, so direnv refuses
until you have read it. Approve it once and every later shell is already
correct.

**Editing `.envrc` asks again.** direnv trusts a specific revision of the file,
not the path, so any change to it re-blocks every open shell — and the symptom is
`rebar3: command not found` in a shell that worked a minute ago. Run `direnv
allow` again after editing it.

For a shell that does not have direnv — a script, or CI:

```sh
devenv shell -- <command>
```

Note the `--`. `devenv shell` without it starts an interactive subshell, which is
why an editor or a REPL opened from inside one still has no toolchain.

## Developer mode

Start an interactive Erlang shell with the `i2per` OTP application already
booted:

```sh
just shell
```

Wait for `===> Booted i2per`, then run these checks at the Erlang prompt:

```erlang
application:ensure_all_started(i2per).
true = is_pid(whereis(i2per_sup)).
%% The version string moves with each release; it is the app's own {vsn, ...}.
{ok, "0.0.10"} = application:get_key(i2per, vsn).
```

The successful results are `{ok,[i2per]}`, `true`, and `ok`. Leave the shell
with `q().`.

This is an offline, in-memory application boot. It does not set `data_dir` or
`seeds`, so the persistent peer and tunnel services are not started. Use the
packaged release section below when you need a full router process.

## Running a persistent router in the shell

`just shell` boots `i2per` offline. To turn that same shell into a running
router with a persistent identity, a SAM v3 bridge and the tunnel manager,
stop the offline app and restart it in persistent mode. Run this at the Erlang
prompt:

```erlang
application:stop(i2per).
application:set_env(i2per, data_dir, "./data").
application:set_env(i2per, seeds, []).
application:set_env(i2per, host, <<"127.0.0.1">>).
application:set_env(i2per, port, 9150).
application:set_env(i2per, allow_private_host, true).
application:set_env(i2per, live_network, false).
application:set_env(i2per, sam_port, 7656).
application:ensure_all_started(i2per).
```

The `started as:` line then reports `listen=127.0.0.1:9150 sam_port=7656`
and the identity is written under `./data`. Subsequent boots reuse it. To join
the live network later, set `live_network = true`, configure reseed (see the
Configuration section), and restart.

The same settings can be put in an `i2per.conf` in the working directory
instead of typed at the prompt; `i2per_app` applies it on boot and a malformed
file aborts startup rather than being ignored.

## Connecting clients

The router exposes a SAM v3 bridge on TCP `127.0.0.1:7656` whenever it boots
in persistent mode (above). That port is the single entry point for
non-Erlang clients: point a SAM client, or the bundled companion apps, at it.

Quick check that the bridge is listening:

```sh
nc -vz 127.0.0.1 7656
```

SAM session limits and the port come from `i2per.conf` / app env:
`sam_port` (default 7656), `max_sam_sessions` (default 32). A SAM
`STREAM CREATE`/`CONNECT` opens one session per concurrent client flow, so
the bridge's capacity is the router's ceiling for external clients.

## Build and verify

From the repository root — where the pinned environment is already on `PATH`:

```sh
just smoke-test   # the push tier: lint, unit tests, most of the CT suites
just test         # everything: lint, docs, all eunit, all CT, coverage
just check        # the release gate: `just test` plus dialyzer
just proper       # the property tests alone (also inside `just test`)
just dialyzer     # static analysis alone (also inside `just check`)
just live-smoke   # boot a throwaway router and print its network observables
just doc          # regenerate the local ExDoc site in doc/
```

### The three test layers

The tree separates tests by *what is under test*, and the recipes are named
after that:

| recipe | runs | when |
| --- | --- | --- |
| `just proper` | the property modules, over generated inputs | `main`, and on request |
| `just smoke-test` | lint, every unit module, every CT suite but the slow two | **every push** |
| `just test` | lint, docs, dialyzer, every eunit module, every CT suite | `main` |

Case totals are not written down here on purpose: `rebar3` prints the number of
tests each run executed, and a figure kept in prose is a second copy of it that
no run checks.

Measured at **91s** for `just smoke-test` and **205s** for `just test` on a
developer machine. The smoke tier is under five minutes on a GitHub runner.

**What the smoke tier skips, and why.** Two CT suites:
`i2p_peer_transport_SUITE` (protocol-mandated connect timeouts) and
`i2p_ssu2_e2e_SUITE` (22,000 real datagrams through a live session). Together
they are more than the whole five-minute budget, for failures that are about
waiting rather than behaviour. `just test` runs both.

**Why properties are not in the smoke tier**, given they take 0.23s: a property
test finds its counterexample from a *random* input, so a failure on a push is a
bug report that arrives before anyone can reproduce it — and re-rolling the seed
is the tempting response to a red that keeps flickering.

The tier boundaries are derived from the tree by `scripts/ct-suites.sh` (CT) and
`scripts/eunit-modules.sh` (eunit/PropEr), so a new suite is in tomorrow's smoke
run by default rather than by an edit someone has to remember.

`just check` is the release gate: `erlfmt`, the generated docs, dialyzer, and
every test. It is an alias for `just test` plus `just dialyzer`, and dialyzer is
run before the tests because it reads source and does not depend on which suites
ran — so a type error fails the gate in ~49s rather than after the ~4 minutes of
eunit and CT. Dialyzer is separately runnable because the `compat` CI job invokes
it on its own. `doc/` is generated output and is not committed. The repository
test suite is part of the release quality process.

## Run the packaged release

To install a published release, download the tarball and its `.manifest` from
the [release page](https://github.com/freke/i2per/releases), then check the
recorded hash against the artifact:

```sh
tar xzf i2per-<vsn>-<rev>.tar.gz
grep '^sha256:' i2per-<vsn>-<rev>.tar.gz.manifest
sha256sum i2per-<vsn>-<rev>.tar.gz
cd i2per-<vsn>-<rev> && bin/i2per foreground
```

The manifest also records the source commit, the source tree hash, the OTP it
was built against, and the build date, so a deployment can say exactly which
build it is running.

To build one locally:

```sh
just release
```

The build writes a relx tarball and a provenance manifest to `dist/`. The release
script refuses a dirty working copy unless
`I2PER_ALLOW_DIRTY_RELEASE=1` is set for a diagnostic build. When the local
Erlang runtime is linked against Nix, the script builds inside a Debian 13
container so the bundled ERTS and NIFs match the target system.

After extracting the tarball, start the router from that directory with its
shipped defaults:

```sh
bin/i2per foreground
```

The default profile stores router state under `./data`, keeps Erlang
distribution local and disabled, and listens for I2P traffic on loopback. It
does not enable reseeding or live network participation. A deployment that
needs operator RPC must provide its own node name, cookie, and distribution
settings.

## Configuration

The router reads `i2per.conf` from the working directory. Set the
application setting `i2per.config_file` to use another path. A second file,
`tunnels.conf`, declares server tunnels. Unknown keys, unknown sections, and
duplicate entries stop boot rather than being silently ignored.

Example `i2per.conf`:

```ini
host = 127.0.0.1
listen_host = 127.0.0.1
port = 9150
live_network = false
ntcp2_published = false
transit_max_tunnels = 10
transit_bandwidth_kbps = 64
tunnel_build_rate = 1
max_ntcp2_connections = 64
max_sam_sessions = 32
max_ssu2_sessions = 32
max_stream_connections = 128

[tunnel_pool]
outbound = 3
inbound = 3

[reseed]
enabled = false
min_routers = 50
```

### UDP transport

How this router uses UDP (SSU2) is one application-environment key, not an
`i2per.conf` entry, and it is not settable through `i2p_config_srv`:

```erlang
%% sys.config, or: application:set_env(i2per, ssu2, prefer_udp).
{ssu2, no_udp}.
```

| value | serves UDP | dials UDP first |
|---|---|---|
| `no_udp` (default) | no | no |
| `enable_udp` | yes | no |
| `prefer_udp` | yes | yes |

Serving UDP and preferring it are separate choices, so `enable_udp` binds the
listener and publishes the address in the RouterInfo while outbound dials still
go to NTCP2 first. The fourth combination — serve nothing, dial UDP — is not
offered, since there would be no address to dial.

**Availability is boot-time; the dial preference is hot.** The listener is bound
and the RouterInfo address published from the value read at start, so serving
UDP (whether this router publishes an SSU2 address at all) is fixed for the
life of the process and a restart is the only way to change it. The *dial*
preference -- which transport this router reaches for first -- is not: it can be
flipped at runtime with `i2p_config_srv:set(ssu2_preferred, true | false)`
without disturbing in-flight dials or established connections, and the new value
is what `f:i2p_identity:ssu2_preferred/0` reports and what the status view
shows. The running boot-time setting is on the boot's `config in force` line.
Choosing `prefer_udp` on a UDP-blocked network therefore no longer needs a
reboot to undo, but the availability half still does, so it is worth deciding
deliberately. The configuration value read at boot is rejected if it is not one
of the three, rather than falling back to the default.

**The published `host` must be an address the socket can source.** The SSU2
listener binds the host this router publishes in its RouterInfo, and the kernel
will not let a socket bound to `127.0.0.1` send to a non-loopback peer — it
refuses with `einval` before the datagram reaches the wire. A live router
configured that way records `ssu2_listener_unroutable` at boot, each refused
send is counted in `ssu2_send_errors` and named by `ssu2_send_failed`, and an
outbound SSU2 dial to a non-loopback peer falls back to NTCP2 at once with an
`ssu2_dial_parked` reason of `{local_address_unroutable, Host}` rather than
retrying into the wall for the whole handshake budget. Loopback-to-loopback
dials remain allowed, since that is a local test bed rather than a misconfigured
router.

The deprecated boolean `ssu2_enabled` is still read when `ssu2` is unset, and
means what it always meant: `true` is `prefer_udp`, `false` is `no_udp`. Setting
both is not a contradiction the router resolves by guessing — `ssu2` wins.

Addressbook subscriptions are configured through `sys.config` or the
application environment, not the INI file. Each entry names an I2P host and
its destination:

```erlang
application:set_env(i2per, addressbook, #{
    subscriptions => [
        #{host => <<"stats.i2p">>, dest_b64 => <<"DESTINATION_BASE64">>}
    ]
}).
```

Values already present in `sys.config` or the application environment take
precedence over values in `i2per.conf`. In particular, edit the release's
`releases/<vsn>/sys.config` to change the shipped `./data` directory (the
directory is named after the release, so it carries the version — `0.0.10` for
this release). A
persistent boot requires `data_dir` and `seeds` in the application environment.
The release profile sets `live_network = false` and `ntcp2_published = false`;
changing either value is an explicit operator decision.

For live participation, configure trusted reseed sources, set
`live_network = true`, choose `listen_host` deliberately, and keep
`ntcp2_published = false` until the advertised address and firewall have been
verified. Enabling live network access can cause the router to contact remote
I2P services and make its identity visible to them.

### Server tunnels

`tunnels.conf` uses one section per local service:

```ini
[eepsite]
type = server
host = 127.0.0.1
port = 8081
```

Each service gets persistent destination keys under
`<data_dir>/<name>.keys`. The section name identifies the server tunnel. SAM
`STREAM FORWARD` is a separate client mechanism configured by destination and
local host/port, not by this section name.

### Runtime configuration

`i2p_config_srv` exposes validated configuration to a connected operator
node:

```erlang
i2p_config_srv:get(transit_max_tunnels).
i2p_config_srv:get_all().
i2p_config_srv:set(transit_bandwidth_kbps, 512).
i2p_config_srv:set(host, <<"10.0.0.9">>).
```

Most runtime keys apply immediately. `transit_bandwidth_kbps` and
`tunnel_build_rate` are read when the tunnel manager starts, so restart that
service before relying on their new values. Listener and identity changes
answer `{ok, pending_restart}` and take effect after the relevant service
restarts. The service never writes configuration files. Persist accepted values
in the active configuration source before restarting; packaged-release values
already present in `sys.config` must be changed there.

### Events

Router state changes are announced on the `i2p_events` `gen_event` manager.
Events include peer connection changes, tunnel builds and failures, LeaseSet
publication, SAM session lifecycle, configuration changes, and SSU2 reachability
results. `i2p_events:subscribe/1` is the published entry point — a local or a
remote collector attaches the same way, and nothing outside the core calls
`gen_event:*` directly:

```erlang
ok = i2p_events:subscribe(self()).
receive
    {event, Event} -> Event
end.
```

Delivery is best-effort and never propagates a delivery failure to the
emitter. The backlog depth behind a wedged handler is published as the
`bus_backlog` gauge in the read API; a depth that does not fall is what
identifies the fault.

## Status service

`i2per_status` is a separate OTP application and is never started by the
router. It is included in the repository but not in the production relx
artifact. From a node connected to the router node, start it explicitly:

```erlang
application:set_env(i2per_status, router_node, 'i2per@host').
application:set_env(i2per_status, port, 7662).
application:ensure_all_started(i2per_status).
```

On the router's own node (the common developer case, where distribution may be
off) the `router_node` defaults to `node()`, so the whole start is:

```erlang
application:set_env(i2per_status, port, 7662).
application:set_env(i2per_status, listen_host, {127, 0, 0, 1}).
application:ensure_all_started(i2per_status).
```

Then open `http://127.0.0.1:7662/`. Stop it with
`application:stop(i2per_status)`. Because it is a Tier 1 (location-transparent)
application, the same calls work on a remote node wired to the router over
Erlang distribution — set `router_node` to the router's node name and run the
status app there instead.

It serves `GET /` and `GET /status.json`. It uses the router event bus for
realtime updates and polls the router when the event connection is unavailable.
The listener defaults to loopback; set `listen_host` explicitly before exposing
it beyond the local machine.

`i2per_status` settings:

| Setting | Default | What it does |
| --- | --- | --- |
| `router_node` | this node | the router's node, reached over Erlang distribution |
| `port` | `7662` | the HTTP listen port |
| `listen_host` | loopback | the HTTP listen address; set it before exposing the page beyond this machine |
| `poll_ms` | `5000` | how often the router is polled when the event connection is unavailable. It is the window the derived rates and ratios are differenced over, so it sets their resolution. Shorten it for hermetic tests or a denser soak series. |

## Sub-agents (proxy, TUN)

The companion applications are Tier 1 (location-transparent) OTP applications:
they are not started by the router and are started and stopped independently,
on the router's node or any connected node. Start them from the same shell after
the router (and, for the proxy, after its SAM bridge is up).

HTTP/SOCKS proxy (`i2per_proxy`), which reaches the router over SAM on TCP:

```erlang
application:set_env(i2per_proxy, sam_host, <<"127.0.0.1">>).
application:set_env(i2per_proxy, sam_port, 7656).
application:set_env(i2per_proxy, http_port, 4444).
application:set_env(i2per_proxy, socks_port, 4447).
application:set_env(i2per_proxy, listen_host, <<"127.0.0.1">>).
application:ensure_all_started(i2per_proxy).
```

It then serves an HTTP proxy on `127.0.0.1:4444` and a SOCKS5 proxy on
`127.0.0.1:4447`:

```sh
curl -x http://127.0.0.1:4444 http://example.i2p/
```

Configuration keys (`i2per_proxy` app env): `listen_host`, `socks_port`,
`http_port`, `sam_host`, `sam_port`, `router_node` (for Erlang-call mode),
`relay_idle_timeout_ms`, `max_http_response_bytes`. They are read at start; to
apply a change, set the env and restart the application
(`application:stop(i2per_proxy)`, `application:start(i2per_proxy)`).

TUN companion (`i2per_tun`) follows the same shape — set its app env and
`application:ensure_all_started(i2per_tun)`; see `apps/i2per_tun/README.md`
for its keys. The status application above is the natural place an operator
looks first; from that same node any of these can be started, stopped and
reconfigured with the same `application:set_env/3` + `ensure_all_started/1`
calls, which is what makes them "sub-agents" rather than fixed parts of the
router.

## Interoperability and live checks

The normal `just check` gate is hermetic, but it is not self-referential: some
of what it checks is replayed from a real i2pd. `apps/i2per/test/fixtures/
i2pd_ssu2_data_phase.term` holds SSU2 data-phase datagrams — a real peer's ACK
blocks, its RouterInfo, its I2NP messages — together with the session keys that
make them readable, and `i2p_ssu2_vectors_SUITE` replays them with no i2pd and
no network. `apps/i2per/test/fixtures/i2pd_ntcp2_handshake.term` holds an NTCP2
XK handshake and the data phase that followed it — our msg1 and msg3 re-encode
to the captured bytes and i2pd's msg2 and data frames open under the keys the
replay derives — and `i2p_ntcp2_vectors_SUITE` replays that the same way. To
recapture both against a different i2pd:

```sh
I2PD_BIN=/path/to/i2pd just capture-vectors
```

The capture needs an i2pd binary and nothing else: it boots a throwaway router
with an empty NetDb, records one SSU2 session and one NTCP2 session against it,
and rewrites both fixtures. It is run by hand, on purpose, for the same reason
the interop suite below is — a fixture regenerated on every push would be a
fixture nobody reads.

To run the explicit interop suite against a real i2pd instance:

```sh
I2PD_BIN=/path/to/i2pd scripts/interop_i2pd.sh
```

This starts a local i2pd, runs the NTCP2 and SSU2 interoperability cases, and
removes the temporary instances. It contacts an external service and is never
part of the normal gate. `just live-smoke` is an offline self-check. Use
`just live-smoke flags="--live"` only when joining the real I2P network is
intended: it binds the router's listeners, enables SSU2, configures a small
tunnel pool, and fails when no tunnel was built in a window of two minutes or
more.

## Release limitations

The 0.0.10 release does not implement NTCP1, SSU1, I2CP, the legacy
ElGamal/AES crypto formats, or the post-quantum (ML-KEM) handshakes i2pd 2.59+
offers in NTCP2 and SSU2. SSU2 path migration is outside this release.
Floodfill and transit participation are available as bounded features, and
transit gains an `auto` capacity mode plus expiry accounting; transit is off
by default and enabled with a small bound in the shipped profile. Automatic NetDb-driven Charlie
selection is implemented, and the tunnel build accepts up to 7 hops. LeaseSet
v1, EncryptedLeaseSet and MetaLeaseSet are implemented, Datagram2 (Proposal
163) is implemented with replay protection, and addressbook publication is
implemented. The `i2per_tun` companion app ships (ADR 0001) but its packet data path is
out of 0.1.0 scope (T57SS4F); the operator console ships as `i2per_proxy`
(ADR 0001); UPnP/NAT traversal ships as
`i2p_upnp_srv`, off by default and hot-switchable, opening the pinhole only
(it does not publish a reachable RouterAddress by itself). In-place relup upgrades
are not supported; upgrading means installing a new tarball. 0.0.10 keeps the
0.8.0 wire format and adds the parity audit, transport modularity, SAM
refactor, interop fixes and the 0.0.10 hardening; a `data_dir` written by
0.8.0 is read unchanged.

`CHANGELOG.md` lists the known issues for this release: the event bus's far
side is unbounded if a subscriber node stops draining (OTP 28 offers no cap
from the router side).

The 0.1.0 target is frozen in [`docs/parity.md`](docs/parity.md), which pins a
dated i2pd capability snapshot so "parity with i2pd" cannot drift as i2pd moves.

## Release numbering

| Range | Meaning |
|---|---|
| `0.0.x` | Pre-parity work. The next release is **0.0.10**. |
| `0.1.0` | Functional parity with i2pd: the same things work the same way. |
| `0.2.0`–`0.9.x` | The design phase, once its milestones are defined. |
| `1.0.0` | The first release that is uniquely i2per rather than an i2pd equivalent. |

Versions before `0.0.10` were released under the old scheme and keep the number
they shipped with in `CHANGELOG.md`; their tags were removed when the schema
changed.

## Documentation

- The published documentation site for the current release is
  <https://freke.github.io/i2per/>, built and published by CI from the release
  tag. `just doc` regenerates it locally into `doc/`.
- [Changelog](CHANGELOG.md) records what changed in each release, with ticket
  references and the known issues.
- [Protocol reference](docs/protocol.md) documents the wire formats implemented
  by this release.
- [Documentation standards](docs/documentation.md) defines the EEP-48 and
  ExDoc requirements for source changes.
- ADRs under `docs/adr/` record the decisions this release line rests on.

## License

i2per is available under the BSD 3-Clause License. The repository's `LICENSE`
and `NOTICE` files contain the license terms and i2pd interoperability
attribution.
