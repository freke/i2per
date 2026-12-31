-module(i2p_peer).

-moduledoc """
The peer connection manager: owns the node's connections — NTCP2 and, when the
router operator enables it, SSU2 — both dialed (outbound) and accepted
(inbound, from the boot listeners) — sends and answers I2NP NetDb messages,
populates the local NetDb, and forwards non-DB I2NP messages (garlic, tunnel
data, tunnel gateway, OTBRM) to the tunnel manager (`m:i2p_tunnel_srv`).

This module owns the router's peer connections and NetDb-facing I2NP traffic.
It is a `gen_server` registered locally as `i2p_peer`, a `permanent` child of
`m:i2per_sup`. Each connection is one transport session process spawned under
the matching supervisor (`m:i2p_ntcp2_conn` under `m:i2p_ntcp2_sup`,
`m:i2p_ssu2_conn` under `m:i2p_ssu2_sup`); the peer manager monitors them and
handles their ready, frame, and data messages.

## Transport selection

Outbound dials run in a spawned process and prefer SSU2: when app env `i2per`
-> `ssu2` is `prefer_udp` (`f:i2p_identity:ssu2_preferred/0`), the local SSU2
listener is up, and the remote publishes a usable SSU2 address, the manager
attempts the SSU2 handshake there. The handshake blocks until it succeeds or
fails; on failure (SessionCreated timeout, protocol error, or an attempt at a
dead SSU2 port) the dial falls back to NTCP2 without retrying SSU2. Under
`enable_udp` — serve UDP, dial NTCP2 first — no dial attempts SSU2 at all, even
though the listener is bound. When SSU2 is not preferred (not served, not
preferred, no listener, or the remote is NTCP2-only) the dial goes straight to
NTCP2. The live transport is surfaced per peer by `f:status/0`.

**A dial cannot strand a peer.** The dial is spawned unlinked, so a raise on that
path cannot take the manager down — every send the router makes goes through this
process — but unlinked is not unobserved. `f:start_dial/3` monitors the dial and
arms a deadline on it (`f:dial_deadline_ms/0`), so a peer at `connecting` has two
ways out that do not depend on the dial behaving: its monitor `DOWN`, and the
deadline. Both release the peer through `f:handle_connect_failed/3`, the same
path every other terminal dial message takes, and both count `dials_escaped`.

Inbound sessions arrive from the boot listener as `bob`-role connections. The
ready message carries the dialer's RouterInfo: when the connection's pid does
not match any peer under our own outbound bookkeeping, the manager registers
it as an inbound session (one live session per peer hash — a newer session
replaces the older), learns the dialer's RouterInfo into the NetDb, announces
our own RouterInfo back, and routes its frames like an outbound session. When
no outbound connection is live, `f:send_when_ready/2` messages travel over the
inbound session instead of being queued.

A connection dies on its own (bad peer, closed socket) and the manager only
ever observes that death via a monitor; it then waits out an exponential
backoff before retrying (outbound connections only). Recovery and
reconnection live here, above the connections, never inside them.

The manager connects to seeds, performs exploratory
`m:i2p_i2np:db_lookup/4` round-trips, fills the NetDb from
DatabaseSearchReply and DatabaseStore messages, answers inbound RouterInfo
and LeaseSet2 lookups, sends DeliveryStatus acknowledgements when requested,
and publishes its RouterInfo to the closest floodfills
(`f:publish_floodfills/0`). Every peer connection receives the local
RouterInfo. The periodic refresh timer (`?REFRESH_INTERVAL_SECONDS`) re-signs
and republishes it to the three closest floodfills.

At boot the manager fires a one-shot, bounded floodfill-discovery kick (a
short delay after `init`, `?FLOODFILL_DISCOVERY_KICK_MS` default, overridable
via app env `i2per` -> `floodfill_discovery_delay_ms`). It selects at most
four eligible floodfills and sends exploratory lookups toward them; when the
NetDb has no eligible floodfill yet it falls back to at most four dialable
known seeds. The reseed worker calls `f:discover/0` after its RouterInfos have
traversed the manager, so the same bounded discovery runs after a successful
fresh-client reseed instead of relying on a boot-time race. Incoming
RouterInfos are remembered but are not dialed automatically; this prevents a
75-router reseed bundle from turning into 75 outbound sessions.

Inbound garlic (type 11), tunnel data (type 18), tunnel gateway (type 19), and
OTBRM (type 26) messages are forwarded to `m:i2p_tunnel_srv` when that service
is registered. This routes tunnel build and relay operations through the
current supervisor tree.

## Usage

```erlang
%% Start with the local identity and a seed RouterInfo list. The persistent
%% boot supplies the identity from disk; callers can construct one explicitly.
{ok, _} = i2p_peer:start_link(LocalKeys, SeedRouterInfos),

%% Kick off an exploratory discovery toward one seed.
i2p_peer:lookup(SeedHash, exploratory),

%% Ask a specific peer for its RouterInfo or LeaseSet.
i2p_peer:lookup(PeerHash, routerinfo),
i2p_peer:lookup(PeerHash, leaseset),

%% Ensure our RouterInfo is sent to a peer.
i2p_peer:publish(PeerHash),

%% Publish our RouterInfo to the 3 closest eligible floodfills, asking each
%% for a DeliveryStatus acknowledgement.
i2p_peer:publish_floodfills(),

%% Shut the manager down.
i2p_peer:stop().
```
""".

-behaviour(gen_server).

-export([
    start_link/2,
    learn_ri/1,
    discover/0,
    topup/0,
    explore/0,
    tunnel_lookup_reply/2,
    reply_via_outbound/3,
    lookup/2,
    publish/1,
    publish_floodfills/0,
    apply_upnp_external_ip/1,
    apply_external_address/2,
    advertise_introducers/1,
    relay_introducers/0,
    send_when_ready/2,
    status/0,
    connected_peers/0,
    dialed/0,
    router_hash/0,
    register_pending_reply/2,
    register_lookup_reply/1,
    deliver_lookup_reply/1,
    db_lookup_reply_unwrap/2,
    handle_db_lookup_reply/4,
    stop/0
]).
-export([init/1, handle_call/3, handle_cast/2, handle_info/2]).

-export_type([
    local_keys/0,
    store_outcome/0,
    store_not_stored_reason/0,
    ssu2_park_reason/0
]).

-define(HANDSHAKE_TIMEOUT, 15000).
%% Headroom on top of the dial's own legs, for a handshake that is retransmitting
%% rather than stalled. One NTCP2 budget's worth, so a peer that is merely slow
%% is retried rather than declared lost.
-define(DIAL_DEADLINE_MARGIN_MS, 15000).
%% How long a peer may sit in `connecting` before the manager stops waiting for
%% its dial to report. Overridable via app env `i2per` -> `dial_deadline_ms`,
%% which is also how the CT case exercises a bound this long without waiting for
%% it. The default is derived rather than written down: see `f:dial_deadline_ms/0`.
-define(MAX_BACKOFF_SECONDS, 300).
-define(REFRESH_INTERVAL_SECONDS, 300).
%% How often the bounded structures are swept: `pending_sends` entries past
%% their age, and `peers` entries with no connection and no monitor.
%%
%% **One timer for both, not one each.** A sweep is O(size of the structure) and
%% neither structure grows past its cap, so two timers would buy nothing but a
%% second thing to cancel. It rides the same cadence as the RouterInfo refresh
%% because both are housekeeping rather than work.
-define(SWEEP_INTERVAL_SECONDS, 300).
%% Frames queued for one peer. At the shipped `transit_bandwidth_kbps = 64` with
%% one token per 1028-byte frame this is roughly eight seconds of admitted
%% traffic.
%%
%% **Sized against the reconnection window, not against memory.** A peer in
%% `backoff` retries on a doubling backoff up to `?MAX_BACKOFF_SECONDS`, so a
%% queue that survives about that long loses nothing a peer would have wanted.
%% 64 comfortably exceeds the first few backoff steps while bounding the worst
%% case to roughly 64 KB per peer rather than nothing at all.
-define(MAX_PENDING_SENDS_PER_PEER, 64).
%% How long a queued frame is worth keeping. A relay frame belongs to a tunnel,
%% and a tunnel that has been waiting five minutes is gone, so the frame is
%% worthless to whoever receives it. **This is what reclaims the permanent-stall
%% case** -- a depth cap alone converts unbounded growth into a bounded amount
%% retained for ever, once per peer the router ever learned.
-define(PENDING_SEND_MAX_AGE_MS, 300000).
%% RouterInfos remembered as dialable. Each entry holds a whole RouterInfo, so
%% this is the largest of the three bounded structures per entry.
%%
%% **Well above the number of peers the router will ever hold.** `max_ntcp2_connections`
%% is 64 and `max_ssu2_sessions` is 32, so 500 is several times what can be live
%% at once, which leaves room for backoff entries and for seeds. The cap exists
%% to stop a router that is being fed distinct RouterInfos from retaining them
%% all for the life of the process, not to ration anything it needs.
-define(MAX_KNOWN, 500).
%% Peers retained in `peers`. Generous relative to the connection caps, because
%% a peer in `backoff` is still worth keeping until it has been unreachable
%% longer than the backoff ceiling.
-define(MAX_PEERS, 256).
%% Boot kick delay: after the peer manager comes up (and any reseed pass
%% lands), fire an exploratory lookup at idle seeds so real floodfills enter
%% the NetDb on their own instead of waiting for the first publish cycle.
%% Overridable via app env `i2per` -> `floodfill_discovery_delay_ms` (0 in
%% tests to run it synchronously after init).
-define(FLOODFILL_DISCOVERY_KICK_MS, 1500).

%% Periodic, rate-limited top-up of managed peers from the NetDb. The boot
%% kick dials only the three closest floodfills; this dials a few more routers
%% per interval until a small target peer count is reached, so a router
%% restarted against a populated NetDb grows its peer set instead of sitting
%% at three. App env `peer_topup_delay_ms` / `peer_topup_interval_ms`
%% override.
-define(PEER_TOPUP_BATCH, 5).
-define(PEER_TOPUP_TARGET, 20).
-define(PEER_TOPUP_INTERVAL_MS, 1000).
%% Periodic NetDb exploration: re-run the boot floodfill discovery on an
%% interval so a long-running router keeps queuing exploratory RouterInfo
%% lookups instead of sitting at its reseed bundle. App env
%% `peer_exploration_delay_ms` / `peer_exploration_interval_ms` override.
-define(PEER_EXPLORATION_DELAY_MS, 2000).
-define(PEER_EXPLORATION_INTERVAL_MS, 60000).
-define(DISCOVERY_FLOODFILL_COUNT, 4).
-define(DISCOVERY_NON_FLOODFILL_COUNT, 4).
%% The periodic re-test interval of the peer-test policy: every newly
%% established SSU2 session is tested on connect, and this timer draws a fresh
%% Bob from connected peers between connects — on-connect alone is
%% structurally blind to a rebinding NAT changing our reachability with no new
%% connection. App env `peertest_interval_ms` overrides.
-define(PEERTEST_INTERVAL_MS, 900000).

%% The 0.9.46 pending-ECIES-reply table: how long a reply tag stays valid,
%% and the cap on the table. A reply that never arrives is dropped on the
%% next registration; the cap drops the oldest entries when lookups outpace
%% replies under a flaky path.
-define(ECIES_REPLY_TTL_MS, 60_000).
-define(ECIES_REPLY_MAX, 128).

-doc """
The router's local identity keys, shared between the managers. Carried by the
peer manager from boot; `ri` is the current RouterInfo (re-signed on the
refresh cycle), `hash` its NetDb key, `iv` the NTCP2 header IV and `sign_seed`
the Ed25519 seed used to re-sign RouterInfos.
""".
-type local_keys() :: #{
    static_priv := i2p_crypto:x25519_private_key(),
    static_pub := i2p_crypto:x25519_public_key(),
    hash := i2p_crypto:hash(),
    iv := i2p_crypto:aes_iv(),
    port => inet:port_number(),
    sign_seed := i2p_crypto:ed25519_seed(),
    sign_pub => i2p_crypto:ed25519_public_key(),
    ri := i2p_router_info:router_info(),
    intro_key => binary(),
    %% The originally published SSU2 address, kept for restoring reachable
    %% publication after a firewalled (introducer) swap.
    ssu2_addr => i2p_router_info:router_address(),
    %% Whether the SSU2 address is published in dialable form. Defaults to
    %% `true` for legacy callers and rebuilt (discovered) addresses.
    ssu2_published => boolean(),
    %% Introducers used for the non-published SSU2 address form.
    ssu2_introducers => [i2p_router_info:introducer()],
    %% The host used only for the caps family of a non-published SSU2
    %% address (the boot bind / published host). It is never published as an
    %% option of that address; it selects `4` vs `6` in `caps`.
    ssu2_family_host => binary()
}.

-doc """
Start the peer manager with our identity and seed RouterInfos.

Input: `Local` — `t:local_keys/0`; `Seeds` — parsed RouterInfos to bootstrap
from.
Output: `{ok, Pid}` once the manager process is up (connections are started
lazily on the first `f:lookup/2` / `f:publish/1`).
""".
-spec start_link(local_keys(), [i2p_router_info:router_info()]) ->
    {ok, pid()} | {error, term()}.
start_link(Local, Seeds) ->
    gen_server:start_link({local, ?MODULE}, ?MODULE, [Local, Seeds], []).

-doc """
Send a NetDb DatabaseLookup toward a peer.

Input: `PeerHash` — the peer to ask (and, unless `exploratory`, the key to
search for); `LookupType` — `any | leaseset | routerinfo | exploratory`.
Output: `ok` — the request is queued until the connection is ready.
""".
-spec lookup(i2p_crypto:hash(), any | leaseset | routerinfo | exploratory) -> ok.
lookup(PeerHash, LookupType) ->
    gen_server:cast(?MODULE, {lookup, PeerHash, LookupType}).

-doc """
Ensure our RouterInfo is announced to a peer.

Input: `PeerHash` — the peer to connect to (announcement happens on connect).
Output: `ok` — the connection is (re)established; the RouterInfo is sent when
it becomes ready.
""".
-spec publish(i2p_crypto:hash()) -> ok.
publish(PeerHash) ->
    gen_server:cast(?MODULE, {publish, PeerHash}).

-doc """
Publish our RouterInfo to the three closest eligible floodfills in the NetDb.

Each floodfill receives our RouterInfo in a DatabaseStore with a nonzero reply
token and a direct reply target back to us, so it acknowledges with a
DeliveryStatus. Floodfills that are not connected yet get connected first; the
announcement is sent when their connection becomes ready. Non-floodfill peers
never receive a reply-token store from this call.

Output: `ok` — the work is queued.
""".
-spec publish_floodfills() -> ok.
publish_floodfills() ->
    gen_server:cast(?MODULE, publish_floodfills).

-doc """
Apply an externally discovered public address (from UPnP) to the running
router's published RouterInfo, when the operator has not pinned one
explicitly. Rebuilds and republishes the RouterInfo so a NATed router becomes
reachable without a manual `published_host` (#JNJ3AB6).
""".
-spec apply_upnp_external_ip(binary() | string()) -> ok.
apply_upnp_external_ip(Host) when is_list(Host) ->
    apply_upnp_external_ip(list_to_binary(Host));
apply_upnp_external_ip(Host) when is_binary(Host) ->
    case published_host_pinned() of
        true ->
            %% Operator pinned a published host: do not override.
            ok;
        false ->
            gen_server:cast(?MODULE, {apply_upnp_external_ip, Host}),
            ok
    end.

-doc """
Apply the endpoint a Charlie reported for this router in an SSU2 peer test.

This is the discovery path that needs neither UPnP nor an operator-pinned
`published_host` (#7ZVJ155). The address comes from message 7's Address block:
Charlie's view of where our message 6 arrived from, which is the externally
mapped IP and port. Rebuilding publishes both, because a NAT may rewrite the
port as well as the address, and publishing only the IP advertises an endpoint
no peer can dial.

Nothing is applied while `published_host` is pinned — an explicit operator
choice always wins over discovery — and a reported endpoint that is not public
is refused while `live_network` is true, so a peer test run over a private or
loopback path cannot poison a live RouterInfo.

Input: the observed IP, 4 or 16 bytes in network order; the observed port, or
`undefined` when the source only knows the host (an ordinary-session Address
block, where a peer's view of our source port is not a listener address and
must not churn the published port, #XMTWNYY). Output: `ok` — the rebuild and
re-announce are queued.
""".
-spec apply_external_address(binary(), undefined | 1..65535) -> ok.
apply_external_address(IpBin, Port) when
    is_binary(IpBin),
    (Port =:= undefined orelse (is_integer(Port) andalso Port >= 1 andalso Port =< 65535))
->
    case published_host_pinned() of
        true ->
            logger:info("SSU2 external address not applied: published_host is pinned"),
            ok;
        false ->
            gen_server:cast(?MODULE, {apply_external_address, IpBin, Port}),
            ok
    end.

published_host_pinned() ->
    case application:get_env(i2per, published_host) of
        {ok, H} when is_binary(H), H =/= <<>> -> true;
        _ -> false
    end.

-doc """
Publish this router as firewalled: swap its published SSU2 address for a
non-published introducer address and re-announce, or restore the published
address when `Introducers` is empty.

Input: `Introducers` — up to three `t:i2p_router_info:introducer/0` entries the
router relies on.
Output: `ok` — the swap and re-announce are queued.
""".
-spec advertise_introducers([i2p_router_info:introducer()]) -> ok.
advertise_introducers(Introducers) ->
    gen_server:cast(?MODULE, {advertise_introducers, Introducers}).

-doc """
The introducers this router can rely on, for a firewalled-mode address swap.

Input: none. Output: up to three `t:i2p_router_info:introducer/0` entries drawn
from the relay tags peers have issued to us on live SSU2 sessions — each an
introducer's router hash and the tag we hold with it. Empty until the relay
machinery issues tags; a swap without introducers would publish an address
nobody can reach us through, so the caller holds off on an empty answer.
""".
-spec relay_introducers() -> [i2p_router_info:introducer()].
relay_introducers() ->
    gen_server:call(?MODULE, relay_introducers).

-doc """
Inspect the peer manager.

Input: none.
Output: a map of peer hash to `#{status => connecting | connected | backoff,
attempts => non_neg_integer(), transport => ntcp2 | ssu2, last_attempt =>
integer()}` — the status of each connection, how many consecutive connect
attempts it has made, which transport it is on or attempting, and when the
current attempt began.

`transport` is **the attempt, not the entry's creation-time default**. A peer
whose SSU2 dial is parked reports `ssu2`, and only reports `ntcp2` once the
fallback has actually begun, because the dialing process announces each attempt
to this process as it makes it (see `f:attempt_announced/2`).

`last_attempt` is the unix-seconds instant the current attempt began, and it is
what separates a parked dial from a fresh one: `connecting` at `attempts = 0`
is what a healthy dial looks like five milliseconds in, so the age of this field
— not the attempt count — is what says a dial has been stuck.
""".
-spec status() ->
    #{
        i2p_crypto:hash() => #{
            status := connecting | connected | backoff,
            attempts := non_neg_integer(),
            transport := ntcp2 | ssu2,
            last_attempt := integer()
        }
    }.
status() ->
    gen_server:call(?MODULE, status).

-doc """
Return the hashes of peers with a live session.

Both outbound sessions (`connected` peers) and inbound sessions count: either
direction is a working two-way path, and hop selection wants the first hop on
a path that already exists rather than one it has to dial cold. Answers `[]`
when the peer manager is not running, so callers need no guard of their own.
""".
-spec connected_peers() -> [i2p_crypto:hash()].
connected_peers() ->
    case whereis(?MODULE) of
        undefined -> [];
        %% Short timeout: the tunnel manager calls this while building hops,
        %% and this process may itself be waiting on the tunnel manager. The
        %% preference is best-effort, so a timeout just answers [].
        _ -> gen_server:call(?MODULE, connected_peers, 500)
    end.

-doc """
Our own router identity hash.

Output: the 32-byte SHA-256 hash of this router's RouterInfo identity — the
value other peers use to address us.
""".
-spec router_hash() -> i2p_crypto:hash().
router_hash() ->
    gen_server:call(?MODULE, router_hash).

-doc """
Send an I2NP message to a peer, connecting first if needed.

Input: `PeerHash` — the target peer; `Msg` — a `t:i2p_i2np:i2np_message/0`
to send. If the peer is already connected the message is sent immediately;
otherwise it is queued and sent once the connection becomes ready.

Output: `ok` — the message is queued or sent; errors are not returned because
the send happens asynchronously when the connection opens.
""".
-spec send_when_ready(i2p_crypto:hash(), i2p_i2np:i2np_message()) -> ok.
send_when_ready(PeerHash, Msg) ->
    gen_server:cast(?MODULE, {send_when_ready, PeerHash, Msg}).

-doc """
Learn a RouterInfo from an out-of-band source.

Input: `RI` — the decoded RouterInfo.
Output: `ok` — the info is stored into the NetDb and kept as a connection
candidate; duplicates are ignored. Unlike the DatabaseStore path this does
not dial the peer: a fresh router must not connect to its whole reseed batch
at once.
""".
-spec learn_ri(i2p_router_info:router_info()) -> ok.
learn_ri(RI) ->
    gen_server:cast(?MODULE, {learn_ri, RI}).

-doc """
Start bounded discovery from the current NetDb.

Input: none. Output: `ok`. The peer manager chooses at most four eligible
floodfills and queues exploratory lookups. If the NetDb has no eligible
floodfill yet, it tries up to four known seed routers.
""".
-spec discover() -> ok.
discover() ->
    gen_server:cast(?MODULE, discover).

-doc "Run one rate-limited peer top-up pass from the current NetDb.".
-spec topup() -> ok.
topup() ->
    gen_server:cast(?MODULE, topup).

-doc "Run one NetDb exploration pass: re-run floodfill discovery.".
-spec explore() -> ok.
explore() ->
    gen_server:cast(?MODULE, explore_netdb).

-doc "Stop the peer manager gracefully.".
-spec stop() -> ok.
stop() ->
    gen_server:cast(?MODULE, stop).

-doc """
Number of peers currently dialed into us (live inbound sessions).

Input: none. Output: the count of distinct peer hashes with an open inbound
session accepted by the boot listeners. Sessions are tracked per peer hash
(`stop_replaced_inbound/3` keeps one live session per hash), so this is the
number of distinct dialers we are currently serving.
""".
-spec dialed() -> non_neg_integer().
dialed() ->
    gen_server:call(?MODULE, dialed).

init([Local, Seeds]) ->
    SeedConfigs = [#{ri => RI, hash => i2p_router_info:hash(RI)} || RI <- Seeds],
    lists:foreach(
        fun(#{hash := Hash}) -> i2p_peer_rep:protect(Hash) end,
        SeedConfigs
    ),
    RefreshRef = erlang:send_after(?REFRESH_INTERVAL_SECONDS * 1000, self(), refresh_routerinfo),
    KickRef = erlang:send_after(discovery_kick_ms(), self(), kick_floodfill_discovery),
    TopupRef = erlang:send_after(topup_delay_ms(), self(), peer_topup),
    ExplorationRef = erlang:send_after(exploration_delay_ms(), self(), explore_netdb),
    State0 = #{
        local => Local,
        known => maps:from_list([{maps:get(hash, C), C} || C <- SeedConfigs]),
        %% The operator's seed order, kept apart from `known` because it is
        %% meaning, not data. `f:discovery_candidates/1` dials the *first* three
        %% dialable seeds, so a map keyed by hash would silently discard which
        %% seeds the operator ranked highest. This list is the ranking; it is
        %% bounded by the seed count and never grows.
        seed_order => [maps:get(hash, C) || C <- SeedConfigs],
        peers => #{},
        inbound => #{},
        pending => #{},
        pending_sends => #{},
        pending_ecies_replies => #{},
        our_hash => i2p_router_info:hash(maps:get(ri, Local)),
        refresh_ref => RefreshRef,
        discovery_kick_ref => KickRef,
        topup_ref => TopupRef,
        exploration_ref => ExplorationRef,
        %% The peer-test policy's periodic re-test: armed at boot like the
        %% sweep and refresh timers, drawing a fresh Bob from connected SSU2
        %% peers each time it fires.
        peertest_ref => erlang:send_after(peertest_interval_ms(), self(), peertest),
        %% Relay tags peers have issued to us on live SSU2 sessions — the
        %% introducers a firewalled-mode address swap is built from. Tags are
        %% ours to track even when no coordinator is enabled: the block is on
        %% this process's dispatch either way.
        relay_tags => #{},
        sweep_ref => erlang:send_after(?SWEEP_INTERVAL_SECONDS * 1000, self(), sweep)
    },
    State1 = hydrate_known(State0),
    {ok, State1}.

handle_call(router_hash, _From, State) ->
    Local = maps:get(local, State),
    {reply, maps:get(hash, Local), State};
handle_call(status, _From, State) ->
    #{peers := Peers} = State,
    Summary = maps:map(
        fun(_Hash, PeerState) ->
            #{
                status => maps:get(status, PeerState),
                attempts => maps:get(attempts, PeerState),
                transport => maps:get(transport, PeerState, ntcp2),
                last_attempt => maps:get(last_attempt, PeerState)
            }
        end,
        Peers
    ),
    {reply, Summary, State};
handle_call(dialed, _From, State) ->
    {reply, map_size(maps:get(inbound, State, #{})), State};
handle_call(connected_peers, _From, State) ->
    #{peers := Peers} = State,
    Outbound = maps:keys(
        maps:filter(fun(_Hash, #{status := Status}) -> Status =:= connected end, Peers)
    ),
    Inbound = [Hash || {_ConnPid, {Hash, _, _}} <- maps:to_list(maps:get(inbound, State, #{}))],
    {reply, lists:usort(Outbound ++ Inbound), State};
handle_call(relay_introducers, _From, State) ->
    {reply, relay_introducers(maps:get(relay_tags, State, #{})), State};
handle_call(_Request, _From, State) ->
    {reply, ok, State}.

handle_cast({lookup, PeerHash, LookupType}, State) ->
    case peer_status(PeerHash, State) of
        connected ->
            {ok, PeerState} = peer_state(PeerHash, State),
            ConnPid = maps:get(conn, PeerState),
            Transport = maps:get(transport, PeerState, ntcp2),
            {ok, State1} =
                send_db_lookup(
                    ConnPid, Transport, maps:get(our_hash, State), PeerHash, LookupType, State
                ),
            {noreply, State1};
        _ ->
            State1 = enqueue_lookup(PeerHash, LookupType, State),
            {noreply, maybe_connect(PeerHash, State1)}
    end;
handle_cast({publish, PeerHash}, State) ->
    {noreply, maybe_connect(PeerHash, State)};
handle_cast(publish_floodfills, State) ->
    {noreply, floodfill_publish(State)};
handle_cast({apply_upnp_external_ip, Host}, State) ->
    {noreply, publish_external_address(Host, undefined, State)};
handle_cast({apply_external_address, IpBin, Port}, State) ->
    {noreply, apply_observed_address(IpBin, Port, State)};
handle_cast({advertise_introducers, Introducers}, State) ->
    Local = i2p_identity:set_ssu2_introducers(maps:get(local, State), Introducers),
    {noreply, floodfill_publish(State#{local := Local})};
handle_cast({register_lookup_reply, Keys}, State) ->
    {noreply, register_pending_reply(Keys, State)};
handle_cast({lookup_reply_garlic, GarlicBody}, State) ->
    {noreply, handle_tunnel_lookup_reply(GarlicBody, State)};
handle_cast({send_when_ready, PeerHash, Msg}, State) ->
    case peer_status(PeerHash, State) of
        connected ->
            {ok, PeerState} = peer_state(PeerHash, State),
            ConnPid = maps:get(conn, PeerState),
            Transport = maps:get(transport, PeerState, ntcp2),
            send_i2np(ConnPid, Transport, Msg),
            {noreply, State};
        _ ->
            %% Prefer a live inbound session to queueing and dialing a peer
            %% that already reached us.
            case inbound_conn(PeerHash, State) of
                {ok, ConnPid, Transport} ->
                    send_i2np(ConnPid, Transport, Msg),
                    {noreply, State};
                error ->
                    State1 = enqueue_send(PeerHash, Msg, State),
                    {noreply, maybe_connect(PeerHash, State1)}
            end
    end;
handle_cast(stop, State) ->
    #{peers := Peers} = State,
    _ = cancel_timer(maps:find(refresh_ref, State)),
    _ = cancel_timer(maps:find(discovery_kick_ref, State)),
    _ = cancel_timer(maps:find(topup_ref, State)),
    _ = cancel_timer(maps:find(exploration_ref, State)),
    _ = cancel_timer(maps:find(peertest_ref, State)),
    _ = cancel_timer(maps:find(sweep_ref, State)),
    lists:foreach(
        fun({_Hash, PeerState}) ->
            _ = stop_dial(PeerState),
            case maps:get(conn, PeerState, undefined) of
                undefined -> ok;
                Conn -> stop_conn(Conn)
            end
        end,
        maps:to_list(Peers)
    ),
    lists:foreach(
        fun({ConnPid, _}) -> stop_conn(ConnPid) end,
        maps:to_list(maps:get(inbound, State, #{}))
    ),
    {stop, normal, State};
handle_cast({learn_ri, RI}, State) ->
    {noreply, learn_ri(RI, State)};
handle_cast(discover, State) ->
    {noreply, peer_topup(kick_floodfill_discovery(State))};
handle_cast(topup, State) ->
    {noreply, peer_topup(State)};
handle_cast(explore_netdb, State) ->
    {noreply, explore_netdb(State)};
handle_cast(_Msg, State) ->
    {noreply, State}.

handle_info({conn_started, PeerHash, ConnPid, Transport}, State) ->
    {noreply, handle_conn_started(PeerHash, ConnPid, Transport, State)};
%% A dial told us which transport it is attempting. Sent by the dialing process
%% before it blocks, so a peer parked in an SSU2 handshake reports `ssu2` rather
%% than the `ntcp2` its entry was seeded with. See `f:attempt_announced/2` for
%% why the dialing process is the one that has to say so.
handle_info({dial_attempt, PeerHash, Transport}, State) ->
    {noreply, handle_dial_attempt(PeerHash, Transport, State)};
%% A connect failure with a reason, and one without. The second shape is what a
%% failure before the connection process exists can only say: `ntcp2_connect/4`
%% reports a supervisor refusal with nothing more to go on, and inventing a reason
%% for it would be worse than admitting there is not one.
handle_info({connect_failed, PeerHash, Reason}, State) ->
    {noreply, handle_connect_failed(PeerHash, Reason, State)};
handle_info({connect_failed, PeerHash}, State) ->
    {noreply, handle_connect_failed(PeerHash, unknown, State)};
handle_info({ntcp2_ready, ConnPid, RemoteRI}, State) ->
    case find_conn_peer(ConnPid, State) of
        {_PeerHash, _PeerState} ->
            {noreply, handle_conn_ready(ConnPid, ntcp2, State)};
        not_found ->
            {noreply, handle_inbound_ready(ConnPid, RemoteRI, ntcp2, State)}
    end;
handle_info({ssu2_ready, ConnPid, _Keys, RemoteRI}, State) ->
    case find_conn_peer(ConnPid, State) of
        {_PeerHash, _PeerState} ->
            {noreply, handle_ssu2_ready(ConnPid, State)};
        not_found when RemoteRI =/= undefined ->
            {noreply, handle_inbound_ready(ConnPid, RemoteRI, ssu2, State)};
        not_found ->
            {noreply, handle_ssu2_unregistered_inbound(ConnPid, State)}
    end;
handle_info({ssu2_data, ConnPid, Blocks}, State) ->
    {noreply, handle_ssu2_data(ConnPid, Blocks, State)};
handle_info({ssu2_closed, ConnPid, _Reason}, State) ->
    {noreply, handle_conn_down_by_pid(ConnPid, State)};
handle_info({ntcp2_frame, ConnPid, Payload}, State) ->
    {noreply, handle_frame(ConnPid, Payload, State)};
%% A monitored process died. Which one is not in the message — the same `DOWN`
%% arrives for a connection and for an outbound dial, and a monitor ref is what
%% tells them apart — so it is resolved here, once. The dial table is checked
%% first because the two kinds can never share a ref, and because a dial's `DOWN`
%% is the only one that can arrive while its peer is still `connecting`.
handle_info({'DOWN', MonRef, process, _Pid, Reason}, State) ->
    {noreply, handle_down(MonRef, Reason, State)};
handle_info({timeout, TimerRef, {dial_expired, PeerHash}}, State) ->
    {noreply, handle_dial_expired(PeerHash, TimerRef, State)};
handle_info({retry_peer, PeerHash}, State) ->
    {noreply, maybe_connect(PeerHash, State)};
handle_info(refresh_routerinfo, State) ->
    State1 = floodfill_publish(State),
    RefreshRef = erlang:send_after(?REFRESH_INTERVAL_SECONDS * 1000, self(), refresh_routerinfo),
    {noreply, State1#{refresh_ref := RefreshRef}};
handle_info(kick_floodfill_discovery, State) ->
    {noreply, kick_floodfill_discovery(State)};
handle_info(peer_topup, State) ->
    Interval = topup_interval_ms(),
    State1 =
        case Interval of
            0 -> peer_topup_loop(State);
            _ -> peer_topup(State)
        end,
    case Interval of
        0 ->
            {noreply, State1#{topup_ref := undefined}};
        _ ->
            Ref = erlang:send_after(Interval, self(), peer_topup),
            {noreply, State1#{topup_ref := Ref}}
    end;
handle_info(explore_netdb, State) ->
    Interval = exploration_interval_ms(),
    State1 = explore_netdb(State),
    case Interval of
        0 ->
            {noreply, State1#{exploration_ref := undefined}};
        _ ->
            Ref = erlang:send_after(Interval, self(), explore_netdb),
            {noreply, State1#{exploration_ref := Ref}}
    end;
handle_info(sweep, State) ->
    State1 = sweep(State),
    Ref = erlang:send_after(?SWEEP_INTERVAL_SECONDS * 1000, self(), sweep),
    {noreply, State1#{sweep_ref := Ref}};
handle_info(peertest, State) ->
    {noreply, periodic_peertest(State)};
handle_info(_Msg, State) ->
    {noreply, State}.

%% Sweep the two structures that accumulate. Neither grows past its cap, so this
%% is bounded work, and it is the only thing that reclaims either of them.
%%
%% **`pending_sends` is aged, `peers` is evicted.** Different questions:
%% a queued frame is stale after `?PENDING_SEND_MAX_AGE_MS` because the tunnel
%% it belongs to is gone, whereas a peer entry is stale when it has no
%% connection and no monitor -- it is not being dialled, nothing is holding it,
%% and the backoff that would have retried it has run out.
sweep(State) ->
    NowMs = erlang:system_time(millisecond),
    {Pending1, Expired} = sweep_pending_sends(maps:get(pending_sends, State), NowMs, #{}, 0),
    ok = count_expired(Expired),
    State#{
        pending_sends := Pending1,
        peers => sweep_peers(maps:get(peers, State))
    }.

count_expired(0) -> ok;
count_expired(N) -> i2p_counters:add(pending_sends_expired, N).

sweep_pending_sends(Pending, NowMs, Kept, Expired) ->
    maps:fold(
        fun(PeerHash, Msgs, {Acc, N}) ->
            {KeptMsgs, Stale} = fresh_sends(Msgs, NowMs, []),
            Next =
                case KeptMsgs of
                    [] -> Acc;
                    _ -> maps:put(PeerHash, KeptMsgs, Acc)
                end,
            {Next, N + length(Stale)}
        end,
        {Kept, Expired},
        Pending
    ).

%% Split a peer's queue into the entries still worth sending and the ones past
%% their age.
%%
%% Returns `{Kept, Stale}`, both in queue order.
%%
%% **Walks from the head, keeping the fresh prefix and discarding the rest.**
%% `enqueue_send/3` prepends, so the head is the newest and the tail is the
%% oldest -- which means the entries that aged out are the tail, and a walk that
%% dropped from the head would keep precisely the frames that had waited longest.
%% It stops at the first expired entry rather than filtering, so a queue whose
%% timestamps are out of order is left whole instead of being half-swept on a
%% false reading.
fresh_sends(Msgs, NowMs, Acc) ->
    case Msgs of
        [{at, Ts, _} = M | Rest] when NowMs - Ts =< ?PENDING_SEND_MAX_AGE_MS ->
            fresh_sends(Rest, NowMs, [M | Acc]);
        [] ->
            {lists:reverse(Acc), []};
        _ ->
            {lists:reverse(Acc), Msgs}
    end.

%% Drop peers nothing is holding: no live connection, no monitor, and not
%% mid-dial. Those are the entries `put_peer/3` added and nothing has reclaimed.
%%
%% **`connecting` is never evicted.** A peer in `connecting` has a dial in flight
%% from `maybe_connect_status/3`; evicting it would leave that dial to complete
%% into a `peers` entry that is gone, and `handle_conn_started/4` answers
%% `error` for an unknown peer by stopping the connection. So an in-flight dial
%% would be torn down by its own successful handshake.
%%
%% **The rule stands and its reason has not changed**, but the state it protects
%% is no longer permanent: `f:start_dial/3` gives every dial a monitor and a
%% deadline, so a `connecting` peer reaches `backoff` on its own. That is what
%% makes not evicting here a choice about the in-flight dial rather than the only
%% escape — and it has to stay a choice, because eviction is still the one thing
%% that breaks the case above.
%%
%% `?MAX_PEERS` is a backstop rather than the primary mechanism: a peer in
%% `backoff` keeps being retried, so it is only ever unreachable-but-retained,
%% and the count is expected to sit well below the cap. It exists so a router
%% being fed distinct peers cannot grow this map without limit either.
sweep_peers(Peers) when map_size(Peers) =< ?MAX_PEERS ->
    Peers;
sweep_peers(Peers) ->
    Idle = maps:filter(fun(_Hash, Peer) -> idle_peer(Peer) end, Peers),
    case map_size(Idle) of
        0 ->
            %% Every peer is connected, monitored or mid-dial. Nothing is
            %% reclaimable, and the cap is not a licence to drop a live
            %% connection -- so the map is left to exceed the cap and to report
            %% honestly in `status/0` rather than to be truncated here.
            Peers;
        IdleCount ->
            %% Drop at least enough to get back under the cap, and if the idle
            %% peers cannot cover it, all of them. Which peers go is the lowest
            %% hash order, because there is no recency to consult: a peer entry
            %% carries no timestamp, and adding one would mean a write on the
            %% dial path for a bound that is not expected to bite.
            Over = map_size(Peers) - ?MAX_PEERS,
            Evicted = lists:sublist(lists:sort(maps:keys(Idle)), max(Over, IdleCount)),
            ok = count_evicted(length(Evicted)),
            maps:without(Evicted, Peers)
    end.

count_evicted(0) -> ok;
count_evicted(N) -> i2p_counters:add(peers_evicted, N).

idle_peer(Peer) ->
    maps:get(conn, Peer, undefined) =:= undefined andalso
        maps:get(mon, Peer, undefined) =:= undefined andalso
        maps:get(status, Peer, none) =/= connecting.

%%%%%%%%% %%% Internal %%%%%%%

%% Record the transport a dial has committed to, leaving the rest of the entry
%% alone.
%%
%% The `error` clause is the same shape as `f:handle_conn_started/4`'s, and for
%% the same reason: the dialing process is an unlinked spawn, so a message from
%% one is input from outside this process even though it is not a socket. It is
%% in practice unreachable — the entry is written before the spawn returns, and
%% an attempt is only announced once per dial — but the failure mode for being
%% wrong about that is a crash in the process every send path runs through, so
%% it degrades to ignoring the announcement instead. Losing one transport report
%% is a smaller fault than losing the peer manager.
handle_dial_attempt(PeerHash, Transport, State) ->
    case peer_state(PeerHash, State) of
        {ok, PeerState} ->
            put_peer(PeerHash, PeerState#{transport := Transport}, State);
        error ->
            State
    end.

handle_conn_started(PeerHash, ConnPid, Transport, State) ->
    case peer_state(PeerHash, State) of
        {ok, PeerState} ->
            MonRef = erlang:monitor(process, ConnPid),
            Updated = PeerState#{conn := ConnPid, mon := MonRef, transport := Transport},
            put_peer(PeerHash, Updated, State);
        error ->
            stop_conn(ConnPid),
            State
    end.

%% An SSU2 outbound (Alice) session reported `{ssu2_ready, ...}`: the
%% handshake completed, so mark the peer connected and flush queued work — the
%% SSU2 analogue of `f:handle_conn_ready/3` (which stays NTCP2-only because
%% only NTCP2's ready message carries the remote RouterInfo used to learn an
%% inbound peer).
handle_ssu2_ready(ConnPid, State) ->
    case find_conn_peer(ConnPid, State) of
        {PeerHash, PeerState} ->
            Updated = PeerState#{status := connected, attempts := 0, backoff := 0},
            State1 = put_peer(PeerHash, Updated, State),
            i2p_events:notify({peer_connected, PeerHash}),
            i2p_peer_rep:connected(PeerHash),
            State2 = send_pending(ConnPid, ssu2, PeerHash, State1),
            State3 = send_pending_sends(ConnPid, ssu2, PeerHash, State2),
            Local = maps:get(local, State3),
            State4 =
                case maps:get(ff_publish, PeerState, false) of
                    true ->
                        State3b = clear_ff_publish(PeerHash, State3),
                        send_our_router_info(ConnPid, ssu2, Local, floodfill),
                        State3b;
                    false ->
                        send_our_router_info(ConnPid, ssu2, Local, plain),
                        State3
                end,
            maybe_initiate_peertest(ssu2, ConnPid, PeerHash, State4);
        not_found ->
            stop_conn(ConnPid),
            State
    end.

%% Route inbound SSU2 Data blocks through the same I2NP handling as NTCP2
%% frames. The SSU2 session delivers whole I2NP messages (already reassembled
%% from fragments) as `{i2np, Type, MsgId, ShortExp, Body}`; NTCP2 delivers raw
%% framing blocks `#{type := 3, data := Data}`. Rebuild the 9-byte short-header
%% wire for each so `handle_frame/3` treats both transports identically.
%%
%% The non-I2NP blocks are split, not discarded: the introducer-relay shapes
%% belong to `m:i2p_relay_coord` and the peer-test and RouterInfo shapes to
%% `m:i2p_peertest_coord`, and when the operator has enabled them the blocks
%% are forwarded there — cast, so a wedged or dead coordinator cannot delay
%% this process, which is the one every send path runs through. Disabled (the
%% default), nothing is forwarded and every non-I2NP shape is unhandled, which
%% is the state `i2p_peer_block_flood_tests` pins.
handle_ssu2_data(ConnPid, Blocks, State) ->
    {Messages, Rest0} = lists:partition(fun is_i2np_block/1, Blocks),
    {State1, Rest} = store_relay_tags(ConnPid, Rest0, State),
    Framed = [
        #{type => 3, data => <<Type:8, MsgId:32, ShortExp:32, Body/binary>>}
     || {i2np, Type, MsgId, ShortExp, Body} <- Messages
    ],
    State2 = lists:foldl(
        fun(Block, AccState) -> handle_block(ConnPid, ssu2, Block, AccState) end,
        State1,
        Framed
    ),
    Unhandled = forward_coord_blocks(ConnPid, Rest, State2),
    note_unhandled_ssu2_blocks(ConnPid, Unhandled, State2).

is_i2np_block({i2np, _, _, _, _}) -> true;
is_i2np_block(_) -> false.

%% Record the relay tags a peer issued to us, keyed by tag with the peer's
%% router hash, so a firewalled-mode address swap can name them as its
%% introducers. Tags are stored whether or not a coordinator is enabled — the
%% tag is ours on either path — and storing one removes the block from the
%% stream the caller counts and announces: the tag is claimed here, not an
%% anomaly. A block whose owner this process cannot name stays in the stream —
%% a tag it cannot attribute is exactly what the unhandled announce is for.
store_relay_tags(ConnPid, Blocks, State) ->
    case conn_peer_hash(ConnPid, State) of
        {Hash, _PeerState} ->
            {Tags, Rest} = lists:partition(fun is_relay_tag_block/1, Blocks),
            TagMap = store_tags(Hash, Tags, maps:get(relay_tags, State, #{})),
            case Tags of
                [] ->
                    ok;
                _ ->
                    maybe_advertise_introducers(TagMap)
            end,
            {State#{relay_tags => TagMap}, Rest};
        not_found ->
            {State, Blocks}
    end.

is_relay_tag_block({relay_tag, _}) -> true;
is_relay_tag_block(_) -> false.

store_tags(_Hash, [], TagMap) ->
    TagMap;
store_tags(Hash, [{relay_tag, Tag} | Rest], TagMap) ->
    store_tags(Hash, Rest, TagMap#{Tag => Hash}).

%% Drop every tag a peer issued us — called when one of its sessions dies, so
%% the introducer list stops naming a peer that cannot relay.
drop_relay_tags(Hash, State) ->
    TagMap = maps:get(relay_tags, State, #{}),
    Affected = lists:any(fun({_Tag, H}) -> H =:= Hash end, maps:to_list(TagMap)),
    NewTagMap = maps:filter(fun(_Tag, H) -> H =/= Hash end, TagMap),
    State1 = State#{relay_tags => NewTagMap},
    %% A peer that issued us tags going away can leave the firewalled-mode
    %% address naming a dead introducer. Re-advertise the surviving set (or
    %% hold off when none remain) so the published form tracks liveness.
    case Affected of
        true ->
            maybe_advertise_introducers(NewTagMap);
        false ->
            ok
    end,
    State1.

%% The introducers a firewalled-mode address swap is built from: the relay tags
%% peers have issued us, as up to three `t:i2p_router_info:introducer/0`
%% entries. No expiry is carried in the block, so none is asserted here.
relay_introducers(TagMap) ->
    [
        #{hash => Hash, tag => Tag}
     || {Tag, Hash} <- lists:sublist(maps:to_list(TagMap), 3)
    ].

maybe_advertise_introducers(TagMap) ->
    case application:get_env(i2per, measured_reachability) of
        {ok, firewalled} ->
            case whereis(i2p_peer) of
                undefined ->
                    ok;
                _Peer ->
                    Introducers = relay_introducers(TagMap),
                    case Introducers of
                        [] ->
                            ok;
                        _ ->
                            advertise_introducers(Introducers),
                            ok
                    end
            end;
        _ ->
            ok
    end.

%% ----------------------------------------------------------------------
%% Peer-test policy

%% The policy, applied at the point a session becomes ready: on every newly
%% established SSU2 session, run a test round as Alice through that peer (the
%% fresh Bob), so the router measures whether a Charlie can reach it at its
%% asserted endpoint — unsolicited inbound, which is what makes being selected
%% as a Charlie worth anything. `allow_private_host` is the short-circuit: the
%% operator asserted inbound is impossible, so no test runs and the verdict
%% stays pinned. NTCP2 sessions carry no peer-test block, so theirs are not
%% tested here.
maybe_initiate_peertest(ssu2, ConnPid, PeerHash, State) ->
    %% `allow_private_host` no longer short-circuits peer testing: it means
    %% "bind to a private address", not "inbound is impossible" (#JNJ3AB6).
    case asserted_endpoint(State) of
        {ok, {Port, Ip}} ->
            i2p_ssu2_conn:initiate_peertest(ConnPid, PeerHash, Port, Ip),
            announce_test_started(Ip),
            State;
        error ->
            logger:info("SSU2 peer test not initiated: no published SSU2 address"),
            State
    end;
maybe_initiate_peertest(_Transport, _ConnPid, _PeerHash, State) ->
    State.

%% The endpoint the test asserts reachable: our published SSU2 address — the
%% address the network was told, which is what a Charlie dials. Read from the
%% stored published address rather than the current RouterInfo, so the periodic
%% re-test measures the real address even while a firewalled-mode swap has
%% replaced the published one with the non-published form (no host/port).
asserted_endpoint(State) ->
    Local = maps:get(local, State, #{}),
    case maps:get(ssu2_addr, Local, undefined) of
        undefined ->
            error;
        Addr ->
            Options = maps:get(options, Addr, #{}),
            Host = maps:get(<<"host">>, Options, undefined),
            Port = maps:get(<<"port">>, Options, undefined),
            case {Host, Port} of
                {undefined, _} -> error;
                {_, undefined} -> error;
                _ -> parse_asserted(Host, Port)
            end
    end.

parse_asserted(Host, PortStr) ->
    case inet:parse_address(binary_to_list(Host)) of
        {ok, Ip} -> {ok, {binary_to_integer(PortStr), i2p_ssu2_conn:ip_bin(Ip)}};
        {error, _} -> error
    end.

%% %%%%% Externally discovered addresses %%%%% %%%

%% A peer reported where it saw our traffic arrive. Validate the observation
%% before it can reach the published RouterInfo: the bytes must be one of the two
%% address families, a supplied port must be one a listener can sit on (an
%% ordinary-session observation supplies only the host, as `undefined`), and on
%% the live network the address must be public. A private or loopback observation
%% is useful only in a test bed, where `live_network` is false.
apply_observed_address(IpBin, Port, State) when
    is_binary(IpBin),
    (Port =:= undefined orelse (is_integer(Port) andalso Port >= 1024 andalso Port =< 65535))
->
    case byte_size(IpBin) of
        4 -> publish_observed_address(ip_tuple(IpBin), Port, State);
        16 -> publish_observed_address(ip_tuple(IpBin), Port, State);
        _ -> State
    end;
apply_observed_address(_IpBin, _Port, State) ->
    State.

publish_observed_address(Ip, Port, State) ->
    case live_network() andalso not i2p_addr_policy:public(Ip) of
        true ->
            logger:info("SSU2 external address refused: private address on live network"),
            State;
        false ->
            publish_external_address(iolist_to_binary(inet:ntoa(Ip)), Port, State)
    end.

%% Rebuild the RouterInfo over an externally learned host (and, for a peer-test
%% observation, port) and re-announce it. An address already published is not a
%% change: rebuilding would only churn the signature and the NetDb entry.
%%
%% The no-local-keys case is a manager still booting with no RouterInfo yet;
%% the discovery is dropped rather than crashing the boot.
publish_external_address(Host, Port, State) when is_binary(Host), Host =/= <<>> ->
    case maps:get(local, State, undefined) of
        undefined ->
            State;
        Local ->
            case endpoint_unchanged(Host, Port, Local) of
                true ->
                    State;
                false ->
                    Ssu2Port =
                        case Port of
                            undefined ->
                                case maps:get(ssu2_addr, Local, undefined) of
                                    #{options := #{<<"port">> := P}} when is_integer(P) -> P;
                                    _ -> maps:get(port, Local, undefined)
                                end;
                            _ ->
                                Port
                        end,
                    logger:info(
                        "external address published: host=~s ntcp2_port=~p ssu2_port=~p",
                        [Host, maps:get(port, Local, undefined), Ssu2Port]
                    ),
                    NewLocal = i2p_identity:rebuild_with_published_address(Local, Host, Port),
                    floodfill_publish(State#{local := NewLocal})
            end
    end;
publish_external_address(_Host, _Port, State) ->
    State.

%% `Port = undefined` means "keep the published port": UPnP moves the host and
%% maps the same port through, and must not undo a port learned from a peer
%% test. In that case the endpoint is unchanged when the host alone matches.
endpoint_unchanged(Host, Port, Local) ->
    case maps:get(ssu2_addr, Local, undefined) of
        #{options := Options} ->
            same_host(maps:get(<<"host">>, Options, undefined), Host) andalso
                same_port(maps:get(<<"port">>, Options, undefined), Port);
        _ ->
            false
    end.

same_host(Current, Host) when is_binary(Current) ->
    Current =:= Host orelse
        case inet:parse_address(binary_to_list(Current)) of
            {ok, Ip} -> iolist_to_binary(inet:ntoa(Ip)) =:= Host;
            _ -> false
        end;
same_host(_Current, _Host) ->
    false.

same_port(_Current, undefined) ->
    true;
same_port(Current, Port) when is_binary(Current) ->
    case string:to_integer(binary_to_list(Current)) of
        {N, []} -> N =:= Port;
        _ -> false
    end;
same_port(Current, Port) when is_integer(Current) ->
    Current =:= Port;
same_port(_Current, _Port) ->
    false.

live_network() ->
    application:get_env(i2per, live_network) =:= {ok, true}.

%% Tell the reachability manager a test went in flight, so the family's rung
%% reads `testing` until the result lands. Announce-shaped: an absent manager
%% is a skip rather than a raise.
announce_test_started(Ip) ->
    AddrType =
        case byte_size(i2p_ssu2_conn:ip_bin(ip_tuple(Ip))) of
            4 -> ipv4;
            _ -> ipv6
        end,
    i2p_ssu2_reachability:test_started(AddrType).

ip_tuple(Ip) when byte_size(Ip) =:= 4 ->
    <<A, B, C, D>> = Ip,
    {A, B, C, D};
ip_tuple(Ip) when byte_size(Ip) =:= 16 ->
    <<A:16, B:16, C:16, D:16, E:16, F:16, G:16, H:16>> = Ip,
    {A, B, C, D, E, F, G, H}.

%% The periodic re-test: re-arm first (a skipped round must not stop the
%% policy), then draw a fresh Bob and run the round through it. The same
%% short-circuit as the on-connect trigger.
periodic_peertest(State) ->
    State1 = arm_peertest(State),
    case {draw_fresh_bob(State1), asserted_endpoint(State1)} of
        {undefined, _} ->
            State1;
        {_, error} ->
            logger:info("SSU2 peer test not initiated: no published SSU2 address"),
            State1;
        {{ConnPid, PeerHash}, {ok, {Port, Ip}}} ->
            i2p_ssu2_conn:initiate_peertest(ConnPid, PeerHash, Port, Ip),
            announce_test_started(Ip),
            State1
    end.

arm_peertest(State) ->
    _ = cancel_timer(maps:find(peertest_ref, State)),
    State#{peertest_ref => erlang:send_after(peertest_interval_ms(), self(), peertest)}.

%% A fresh Bob for a re-test: drawn from the connected SSU2 peers, so no single
%% peer's answer becomes a global conclusion. No connected SSU2 peer, no test —
%% there is nobody to relay it.
draw_fresh_bob(State) ->
    Outbound = [
        {maps:get(conn, PeerState), Hash}
     || {Hash, PeerState} <- maps:to_list(maps:get(peers, State, #{})),
        maps:get(transport, PeerState, ntcp2) =:= ssu2,
        maps:get(status, PeerState) =:= connected
    ],
    Inbound = [
        {ConnPid, Hash}
     || {ConnPid, {Hash, _, ssu2}} <- maps:to_list(maps:get(inbound, State, #{}))
    ],
    Candidates = Outbound ++ Inbound,
    case Candidates of
        [] -> undefined;
        _ -> lists:nth(rand:uniform(length(Candidates)), Candidates)
    end.

peertest_interval_ms() ->
    application:get_env(i2per, peertest_interval_ms, ?PEERTEST_INTERVAL_MS).

%% Split the non-I2NP shapes by the coordinator that routes them and forward
%% each set; the shapes no enabled coordinator claims come back as the
%% unhandled remainder, in their original order, which the caller counts and
%% announces. Disabled (the default), nothing is forwarded and every non-I2NP
%% shape is unhandled — the state `i2p_peer_block_flood_tests` pins.
%% Forwarding is cast-shaped, so a wedged or dead coordinator cannot delay this
%% process, which is the one every send path runs through.
forward_coord_blocks(ConnPid, Blocks, _State) ->
    RelayOn = i2p_relay_coord:enabled(),
    PtOn = i2p_peertest_coord:enabled(),
    Classified = [{owners(B, RelayOn, PtOn), B} || B <- Blocks],
    send_coord_blocks(i2p_relay_coord, relay, ConnPid, Classified),
    send_coord_blocks(i2p_peertest_coord, peertest, ConnPid, Classified),
    [B || {[], B} <- Classified].

%% One coordinator's set out of the classified blocks. An empty set is no send.
send_coord_blocks(Name, Owner, ConnPid, Classified) ->
    case [B || {Owners, B} <- Classified, lists:member(Owner, Owners)] of
        [] -> ok;
        Blocks -> send_coord(Name, {ssu2_data, ConnPid, Blocks})
    end,
    ok.

%% Which coordinators a non-I2NP block belongs to: a list, because most shapes
%% are exclusively owned and the RouterInfo is not. A block whose every owner is
%% disabled is unhandled here, and it keeps its position in the unhandled
%% stream.
%%
%% **The RouterInfo is claimed by both coordinators**, which is the one shape
%% that is not exclusively owned. `m:i2p_peertest_coord` needs it to learn
%% Alice's hash for a message 1, and `m:i2p_relay_coord` needs it to verify her
%% signature for a RelayIntro — the same forwarded Alice, read for two different
%% halves of the same traversal. Claiming it once would leave one of the two
%% coordinators unable to verify anything it is asked to verify, and the failure
%% would look like a peer misbehaving rather than like a forward that never
%% arrived.
owners(B, RelayOn, PtOn) ->
    lists:append([
        claimed(is_relay_block(B), relay, RelayOn),
        claimed(is_peertest_coord_block(B), peertest, PtOn)
    ]).

%% One coordinator's claim on one block, resolved against its enabled flag.
claimed(false, _Owner, _Enabled) -> [];
claimed(_Claimed, _Owner, false) -> [];
claimed(_Claimed, Owner, true) -> [Owner].

%% Deliver one message to a coordinator. Resolved by name per use, and an
%% absent name is a skip rather than a raise: the enabled key and the running
%% process can disagree for the moment a hot set is in flight, and a send to an
%% unregistered name would kill this process — the one every send path in the
%% router runs through.
send_coord(Name, Msg) ->
    case whereis(Name) of
        undefined ->
            ok;
        Pid ->
            Pid ! Msg,
            ok
    end.

%% The shapes `m:i2p_relay_coord` routes: the five relay blocks, plus the
%% RouterInfo that carries the relay requester's identity.
%%
%% **The RouterInfo is claimed by both coordinators**, which is the one shape
%% that is not exclusively owned. `m:i2p_peertest_coord` needs it for a message
%% 1 and `m:i2p_relay_coord` needs it for a RelayIntro, and both are the same
%% forwarded Alice. Claiming it once would leave one of the two coordinators
%% unable to verify anything it is asked to verify, and the failure would look
%% like a peer misbehaving.
is_relay_block(relay_tag_request) -> true;
is_relay_block({relay_tag, _}) -> true;
is_relay_block({relay_request, _, _, _, _, _, _, _, _}) -> true;
is_relay_block({relay_response, _, _, _, _, _, _, _, _, _}) -> true;
is_relay_block({relay_intro, _, _, _, _, _, _, _, _, _}) -> true;
is_relay_block({router_info, _, _}) -> true;
is_relay_block(_) -> false.

%% The shapes `m:i2p_peertest_coord` routes: the in-session peer-test blocks
%% and the RouterInfo blocks that carry Alice's hash.
is_peertest_coord_block({peertest, _, _, _, _, _, _, _, _, _, _}) -> true;
is_peertest_coord_block({router_info, _, _}) -> true;
is_peertest_coord_block(_) -> false.

%% Count and announce the shapes no coordinator claimed — as one announce per
%% peer and kind, with every block still counted. See
%% `f:note_unhandled_ssu2_block/3`.
note_unhandled_ssu2_blocks(ConnPid, Blocks, State) ->
    lists:foldl(
        fun(Block, AccState) -> note_unhandled_ssu2_block(ConnPid, Block, AccState) end,
        State,
        Blocks
    ).

%% A non-I2NP SSU2 block reached the peer manager, which has no handler for it.
%% Every shape `m:i2p_ssu2_conn` forwards is meaningful to somebody: the
%% introducer-relay blocks (7/8/9 and the 15/16 tag exchange) and the peer-test
%% blocks (1-4) belong to `m:i2p_relay_coord` and `m:i2p_peertest_coord`, and
%% the RouterInfo and path-challenge blocks are forwarded so the owner can
%% observe an introduction or liveness exchange. Nothing consumes them here, so
%% they are named and counted rather than discarded: silently losing exactly the
%% blocks those coordinators need is how a future implementation ends up looking
%% broken for a reason that lives in this module.
%%
%% **Both instruments fire once per peer and kind, and the counter fires always.**
%%
%% The warning was already deduplicated, because "a peer that floods us with these
%% must not turn the log into the flood it is causing". The event used to be emitted
%% per *block*, on the reasoning that "a counter wants the total" -- and it was right
%% about the want and wrong about the instrument. The total now lives in
%% `m:i2p_counters:ssu2_blocks_unhandled`, charged on every block, so the announce rate
%% is free to be what it was always supposed to be: a notice.
%%
%% **Why that is not merely tidiness.** A wedged `gen_event` handler parks the manager,
%% and every event queued behind it waits in the manager's mailbox, undelivered,
%% for as long as the handler stays wedged. The announce rate *is* the backlog rate.
%% Leaving one emit per block meant the most likely way to wedge a handler -- a peer
%% flooding blocks the router does not handle -- was also the fastest way to fill the
%% queue behind it, from the peer manager, which is the process every send path in
%% the router goes through. See #HPH59JN.
%%
%% The key is the same one the log uses, `{Identity, Name}`, so the two instruments
%% describe the same occurrences and the dedup set bounds both. Keeping the log line
%% as well as the event is a deliberate overlap rather than an oversight: the log is
%% the record that exists when nothing is attached, and `i2per_status` is never
%% started by the router. See #HPH59JN for the two-instrument question this leaves
%% open.
note_unhandled_ssu2_block(ConnPid, Block, State) ->
    Name = ssu2_block_name(Block),
    ok = i2p_counters:add(ssu2_blocks_unhandled, 1),
    Identity =
        case find_conn_peer(ConnPid, State) of
            {Hash, _PeerState} -> {peer, base64:encode(Hash)};
            not_found -> unknown
        end,
    Key = {Identity, Name},
    Seen = maps:get(unhandled_ssu2_blocks, State, #{}),
    case maps:is_key(Key, Seen) of
        true ->
            State;
        false ->
            maybe_notify_unhandled_ssu2_block(Block, Name, Identity),
            State#{unhandled_ssu2_blocks => Seen#{Key => true}}
    end.

%% Log and announce an unhandled SSU2 block unless it is expected to be
%% unhandled in the current configuration. Coordinator-owned relay/peer-test
%% shapes are forwarded only when their coordinator is enabled; when disabled
%% they are intentionally unclaimed, and warning once per peer/kind during join
%% is noise rather than a signal. The counter still increments on every block.
maybe_notify_unhandled_ssu2_block(Block, Name, Identity) ->
    case expected_unhandled_ssu2_block(Block) of
        true ->
            ok;
        false ->
            i2p_events:notify({ssu2_block_unhandled, Name}),
            i2p_log:emit(
                unhandled_ssu2_block_peer, "unhandled ssu2 ~0p block from ~0p", [Name, Identity]
            )
    end.

expected_unhandled_ssu2_block(Block) ->
    RelayOwned = is_relay_block(Block),
    PtOwned = is_peertest_coord_block(Block),
    (RelayOwned andalso not i2p_relay_coord:enabled()) orelse
        (PtOwned andalso not i2p_peertest_coord:enabled()).

%% The first element is the block's own name for every shape the SSU2 codec
%% produces, so this classifies without repeating `f:i2p_ssu2_conn:block_kind/1`
%% and cannot drift from it.
ssu2_block_name(Block) when is_tuple(Block) -> element(1, Block);
ssu2_block_name(Block) -> Block.

%% Tear down a connection whose session process died or closed, keyed by pid
%% rather than by monitor ref (SSU2 sessions close with `{ssu2_closed, ...}`
%% before any DOWN arrives).
handle_conn_down_by_pid(ConnPid, State) ->
    forward_coord_closed(ConnPid, State),
    case find_conn_peer(ConnPid, State) of
        {PeerHash, _PeerState} ->
            i2p_events:notify({peer_disconnected, PeerHash}),
            %% The tags this peer issued us rode on the session that just died,
            %% and an introducer without a live session cannot relay, so they
            %% are stale the moment the session is gone.
            State0 = drop_relay_tags(PeerHash, State),
            {State1, _Backoff} = enter_backoff(PeerHash, State0),
            State1;
        not_found ->
            case inbound_conn_by_pid(ConnPid, State) of
                {ok, Hash} ->
                    i2p_events:notify({peer_disconnected, Hash}),
                    State0 = drop_relay_tags(Hash, State),
                    Inbound = maps:remove(ConnPid, maps:get(inbound, State0, #{})),
                    State0#{inbound := Inbound};
                error ->
                    State
            end
    end.

%% A session died. The coordinators route between sessions, so a death is
%% announced to both when they are enabled — the relay coordinator forgets the
%% requester's RouterInfo row and the tagged/requester slots, the peer-test
%% coordinator clears the routing slots the session held. A session neither
%% knows is a no-op there.
forward_coord_closed(ConnPid, _State) ->
    case i2p_relay_coord:enabled() orelse i2p_peertest_coord:enabled() of
        true ->
            send_coord(i2p_relay_coord, {ssu2_closed, ConnPid, closed}),
            send_coord(i2p_peertest_coord, {ssu2_closed, ConnPid, closed}),
            ok;
        false ->
            ok
    end.

%% handle_connect_failed/3 — a connect attempt did not become a connection.
%%
%% The event is announced here, at the one point a connect failure and the backoff
%% it causes are the same decision, and it carries the resulting interval. The
%% interval is the point: a peer being retried in a tight loop and a peer the
%% router has effectively given up on differ only in that number, and without it
%% the two look identical from outside. Reported as one event rather than two
%% because they cannot disagree — the backoff is computed by the very call this
%% makes, so a separate "failed" and a separate "backing off" could only ever be
%% two views of one value.
handle_connect_failed(PeerHash, Reason, State) ->
    case peer_status(PeerHash, State) of
        connecting ->
            {State1, Backoff} = enter_backoff(PeerHash, State),
            ok = i2p_events:notify({peer_connect_failed, PeerHash, Reason, Backoff}),
            i2p_log:debug(peer_connect_failed, #{
                peer => PeerHash, reason => Reason, backoff => Backoff
            }),
            State1;
        _ ->
            State
    end.

handle_conn_ready(ConnPid, Transport, State) ->
    case find_conn_peer(ConnPid, State) of
        {PeerHash, PeerState} ->
            Updated = PeerState#{
                status := connected, transport := Transport, attempts := 0, backoff := 0
            },
            State1 = put_peer(PeerHash, Updated, State),
            i2p_events:notify({peer_connected, PeerHash}),
            i2p_peer_rep:connected(PeerHash),
            State2 = send_pending(ConnPid, Transport, PeerHash, State1),
            State3 = send_pending_sends(ConnPid, Transport, PeerHash, State2),
            Local = maps:get(local, State3),
            case maps:get(ff_publish, PeerState, false) of
                true ->
                    State4 = clear_ff_publish(PeerHash, State3),
                    send_our_router_info(ConnPid, Transport, Local, floodfill),
                    State4;
                false ->
                    send_our_router_info(ConnPid, Transport, Local, plain),
                    State3
            end;
        not_found ->
            stop_conn(ConnPid),
            State
    end.

%% Which monitored process died is not carried in the `DOWN`. The dial table is
%% consulted first and the connection path below is left otherwise untouched, so
%% the only thing this changes for an existing `DOWN` is one failed lookup on a
%% ref that is not in it.
handle_down(MonRef, Reason, State) ->
    case find_peer_by_dial_mon(MonRef, State) of
        {PeerHash, PeerState} ->
            handle_dial_down(PeerHash, PeerState, Reason, State);
        not_found ->
            handle_conn_down(MonRef, Reason, State)
    end.

handle_conn_down(MonRef, Reason, State) ->
    case find_peer_by_mon(MonRef, State) of
        {PeerHash, PeerState} ->
            i2p_log:debug(peer_disconnected, #{peer => PeerHash, reason => Reason}),
            i2p_events:notify({peer_disconnected, PeerHash}),
            %% A session that dies by monitor `DOWN` (idle timeout, protocol
            %% error, crash) never sends `{ssu2_closed, ...}`, so the
            %% coordinators and relay-tag table are notified here as well —
            %% otherwise they keep stale RouterInfo rows and dead introducers.
            ConnPid = maps:get(conn, PeerState, undefined),
            State0 =
                case ConnPid of
                    undefined ->
                        State;
                    P ->
                        State1 = drop_relay_tags(PeerHash, State),
                        forward_coord_closed(P, State1),
                        State1
                end,
            {State2, _Backoff} = enter_backoff(PeerHash, State0),
            State2;
        not_found ->
            case find_inbound_by_mon(MonRef, State) of
                {ConnPid, Hash} ->
                    i2p_log:debug(peer_disconnected, #{peer => Hash, reason => Reason}),
                    i2p_events:notify({peer_disconnected, Hash}),
                    %% Inbound session death, the same cleanup story.
                    forward_coord_closed(ConnPid, State),
                    State0 = drop_relay_tags(Hash, State),
                    Inbound = maps:remove(ConnPid, maps:get(inbound, State0, #{})),
                    State0#{inbound := Inbound};
                not_found ->
                    State
            end
    end.

%% An accepted (`bob`-role) connection announced itself. Its RemoteRI names the
%% peer. One live inbound session per peer hash; if the same peer dials us
%% again, the newer session replaces the older.
handle_inbound_ready(ConnPid, RemoteRI, Transport, State) ->
    Hash = i2p_router_info:hash(RemoteRI),
    State1 = stop_replaced_inbound(Hash, ConnPid, State),
    MonRef = erlang:monitor(process, ConnPid),
    Inbound = maps:put(ConnPid, {Hash, MonRef, Transport}, maps:get(inbound, State1, #{})),
    State2 = State1#{inbound := Inbound},
    State3 = learn_ri(RemoteRI, State2),
    forward_inbound_ready(ConnPid, RemoteRI, Transport, State3),
    send_our_router_info(ConnPid, Transport, maps:get(local, State3), plain),
    i2p_events:notify({peer_connected, Hash}),
    maybe_initiate_peertest(Transport, ConnPid, Hash, State3).

%% An inbound SSU2 session announced ready. Its RemoteRI is the requester's
%% RouterInfo — what `m:i2p_relay_coord` serves a RelayRequest with — so it is
%% forwarded when the coordinator is enabled, in the same `{ssu2_ready, Pid,
%% Keys, RemoteRI}` shape the standalone shape receives from its own listener.
%% NTCP2 inbound sessions carry no relay role, so theirs are not forwarded.
forward_inbound_ready(ConnPid, RemoteRI, ssu2, _State) ->
    case i2p_relay_coord:enabled() of
        true -> send_coord(i2p_relay_coord, {ssu2_ready, ConnPid, undefined, RemoteRI});
        false -> ok
    end;
forward_inbound_ready(_ConnPid, _RemoteRI, ntcp2, _State) ->
    ok.

stop_replaced_inbound(Hash, NewConnPid, State) ->
    Inbound0 = maps:get(inbound, State, #{}),
    Inbound1 = maps:fold(
        fun
            (ConnPid, {H, _, _}, Acc) when H =:= Hash, ConnPid =/= NewConnPid ->
                _ = stop_conn(ConnPid),
                maps:remove(ConnPid, Acc);
            (_, _, Acc) ->
                Acc
        end,
        Inbound0,
        Inbound0
    ),
    State#{inbound := Inbound1}.

inbound_conn(PeerHash, #{inbound := Inbound}) ->
    case
        [
            {ConnPid, T}
         || {ConnPid, {Hash, _, T}} <- maps:to_list(Inbound), Hash =:= PeerHash
        ]
    of
        [{ConnPid, T} | _] -> {ok, ConnPid, T};
        [] -> error
    end.

find_inbound_by_mon(MonRef, #{inbound := Inbound}) ->
    case
        [
            {ConnPid, Hash}
         || {ConnPid, {Hash, M, _}} <- maps:to_list(Inbound), M =:= MonRef
        ]
    of
        [{ConnPid, Hash} | _] -> {ConnPid, Hash};
        [] -> not_found
    end.

inbound_conn_by_pid(ConnPid, #{inbound := Inbound}) ->
    case maps:find(ConnPid, Inbound) of
        {ok, {Hash, _, _}} -> {ok, Hash};
        error -> error
    end.

%% An SSU2 inbound (bob-role) session that announced ready without a remote
%% RouterInfo yet, or one for a peer we do not track; keep it registered so
%% `{ssu2_data, ...}` frames can still be handled. Unknown-peer inbound SSU2
%% is a no-op because the remote hash is required for routing.
handle_ssu2_unregistered_inbound(ConnPid, State) ->
    case maps:get(inbound, State, #{}) of
        Inbound when map_size(Inbound) =:= 0 ->
            MonRef = erlang:monitor(process, ConnPid),
            State#{inbound := maps:put(ConnPid, {undefined, MonRef, ssu2}, Inbound)};
        _ ->
            State
    end.

%% maybe_connect/2 — the connection state machine: never touch a peer that
%% is connecting or connected, dial fresh peers with a config, and retry
%% backed-off peers once their backoff elapsed. Each status gets its own
%% clause. An explicit `live_network = false` profile permits only the local
%% self-seed, so a persisted NetDb cannot turn an offline boot into a live
%% join.
maybe_connect(PeerHash, State) ->
    case network_allowed(PeerHash, State) of
        false -> State;
        true -> maybe_connect_status(peer_status(PeerHash, State), PeerHash, State)
    end.

network_allowed(PeerHash, State) ->
    case application:get_env(i2per, live_network) of
        {ok, false} -> PeerHash =:= maps:get(our_hash, State);
        _ -> true
    end.

%% maybe_connect_status/3 — one clause per peer status.
maybe_connect_status(none, PeerHash, State) ->
    case find_peer_config(PeerHash, State) of
        undefined ->
            %% NetDb-aware demand dial: a send to a hash we do not yet have a
            %% config for may still name a router the NetDb knows about (e.g. a
            %% tunnel build's first hop). Reuse the same connect_to_hash/2 path
            %% floodfill discovery and publication use, so the RouterInfo is
            %% remembered and the dial starts only when it is dialable. Per-send
            %% and bounded by dialable_ri/1, so a populated NetDb never becomes
            %% a burst of dials. The NetDb service is consulted only when it is
            %% running: a manager exercised without it (the direct-callback unit
            %% tests) keeps the previous "no config, no dial" behaviour.
            case whereis(i2p_netdb_srv) of
                undefined -> State;
                _ -> connect_to_hash(PeerHash, State)
            end;
        PeerConfig ->
            Dial = start_dial(PeerHash, PeerConfig, maps:get(local, State)),
            PeerState = #{
                config => PeerConfig,
                conn => undefined,
                mon => undefined,
                transport => ntcp2,
                backoff => 0,
                attempts => 0,
                last_attempt => erlang:system_time(second),
                status => connecting,
                dial => Dial
            },
            put_peer(PeerHash, PeerState, State)
    end;
maybe_connect_status(connecting, _PeerHash, State) ->
    State;
maybe_connect_status(connected, _PeerHash, State) ->
    State;
maybe_connect_status(backoff, PeerHash, State) ->
    case backoff_elapsed(PeerHash, State) of
        true ->
            {ok, PeerState} = peer_state(PeerHash, State),
            Dial = start_dial(PeerHash, maps:get(config, PeerState), maps:get(local, State)),
            Now = erlang:system_time(second),
            Updated = PeerState#{status := connecting, last_attempt := Now, dial := Dial},
            put_peer(PeerHash, Updated, State);
        false ->
            State
    end.

%% start_dial/3 — run one outbound dial and return the bookkeeping the manager
%% needs to know when it stops.
%%
%% **`spawn_monitor`, not `spawn`.** The dial is unlinked, deliberately: a raise on
%% this path must not take the peer manager with it, since every send the router
%% makes goes through this process. Unlinked is not unobserved, though. The dial
%% reaches the manager by sending — `{dial_attempt, ...}`, then `{conn_started, ...}`
%% or `{connect_failed, ...}` — so a dial that *raises* between those sends says
%% nothing at all, and the two raises this path is one edit away from (`true =
%% is_pid(Manager)` in `f:attempt_announced/2` and in the SSU2 success arm) leave
%% the peer at `connecting` with nothing in flight and no way out. `connecting` is
%% never evicted by `f:sweep_peers/1`, so that is for the life of the process.
%%
%% The monitor is the escape: a `DOWN` resolves to its peer by monitor ref, and a
%% stranded peer is released through the same `f:handle_connect_failed/3` every
%% other terminal dial message uses.
%%
%% **A deadline as well, because a monitor only reports a dial that *ends*.** Every
%% leg of this dial bounds itself — the SSU2 handshake by its retransmit count,
%% the introducer leg by `m:i2p_ssu2_conn`'s redirect wait, NTCP2 by
%% `?HANDSHAKE_TIMEOUT` — so the deadline firing means one of them did not, which
%% is why it is counted (`dials_escaped`) rather than folded into the ordinary
%% connect-failure path with no trace.
%%
%% `f:start_timer/3` rather than `f:send_after/2` because the ref it returns is
%% both the cancellable handle and what the message carries: a timer belonging to
%% a dial that has already been released is then recognisable, and cannot fire
%% against the next dial for the same peer. Cancelling on release would work today
%% and break on the first path added that forgets.
start_dial(PeerHash, PeerConfig, Local) ->
    {DialPid, MonRef} = spawn_monitor(fun() -> init_connect(PeerHash, PeerConfig, Local) end),
    TimerRef = erlang:start_timer(dial_deadline_ms(), self(), {dial_expired, PeerHash}),
    {DialPid, MonRef, TimerRef}.

%% A `DOWN` carrying a dial's monitor ref. Not a connection drop, so it does not
%% reach `f:handle_conn_down/2` — a peer mid-dial has no connection and no
%% connection monitor, and a dial that reported nothing at all is not something
%% that drop path can see.
handle_dial_down(PeerHash, PeerState, Reason, State) ->
    State1 = clear_dial(PeerHash, State),
    case dial_stranded(PeerState) of
        true ->
            ok = i2p_counters:add(dials_escaped, 1),
            handle_connect_failed(
                PeerHash, {dial_died, unwrap_ssu2_exit(Reason)}, State1
            );
        false ->
            State1
    end.

%% `connecting` outlived `f:dial_deadline_ms/0`.
%%
%% The ref is matched first, and it is what makes this safe rather than merely
%% correct in the common case: a peer released early by a failure arms a fresh
%% deadline on its next dial, and without the match this message would end *that*
%% dial at the previous dial's deadline — possibly seconds into a healthy SSU2
%% park, and while it is holding the peer at `connecting` rather than in backoff.
handle_dial_expired(PeerHash, TimerRef, State) ->
    case peer_state(PeerHash, State) of
        {ok, #{dial := {_Pid, _MonRef, TimerRef}} = PeerState} ->
            case dial_stranded(PeerState) of
                true ->
                    ok = i2p_counters:add(dials_escaped, 1),
                    %% Stop the dial as well as the peer. It has already overrun
                    %% the sum of its own legs, and leaving it running means it can
                    %% later hand a connection to a peer now in backoff — which is
                    %% the exact completion-into-a-dead-entry case the "never evict
                    %% a connecting peer" rule exists to prevent, reached from the
                    %% other direction.
                    stop_dial(PeerState),
                    handle_connect_failed(PeerHash, dial_deadline, clear_dial(PeerHash, State));
                false ->
                    State
            end;
        _ ->
            State
    end.

%% The one condition that means "a dial was in flight and has gone". `connecting`
%% on its own is not enough: a peer stays `connecting` after `conn_started` while
%% the NTCP2 handshake runs, and that one is released by the *connection's* own
%% monitor through `f:handle_conn_down/2`. A dial that died after handing over a
%% connection has therefore done its job, and counting it as an escape would put
%% a "crash" on the counter for a dial that connected.
dial_stranded(PeerState) ->
    maps:get(status, PeerState, none) =:= connecting andalso
        maps:get(conn, PeerState, undefined) =:= undefined.

%% Retire a peer's dial bookkeeping. Safe to call twice — the DOWN and the
%% deadline can each arrive for a dial the other already released, and neither
%% may take the peer down over it.
clear_dial(PeerHash, State) ->
    case peer_state(PeerHash, State) of
        {ok, PeerState} ->
            _ = stop_dial(PeerState),
            put_peer(PeerHash, PeerState#{dial => undefined}, State);
        error ->
            State
    end.

%% Cancel the deadline and kill the dial process. Unlinked, so the kill is an
%% ordinary exit signal and the resulting `DOWN` reaches the monitor — which by
%% then resolves to nothing, since the peer no longer carries the ref.
stop_dial(#{dial := undefined}) ->
    ok;
stop_dial(#{dial := {DialPid, _MonRef, TimerRef}}) ->
    _ = erlang:cancel_timer(TimerRef),
    exit(DialPid, kill),
    ok.

dial_mon(undefined) -> undefined;
dial_mon({_Pid, MonRef, _TimerRef}) -> MonRef.

init_connect(PeerHash, #{ri := RemoteRI}, Local) ->
    Owner = whereis(?MODULE),
    case ssu2_connect(PeerHash, RemoteRI, Local) of
        ok ->
            ok;
        {fallback, Reason} ->
            ok = park_reported(PeerHash, Reason),
            ntcp2_connect(PeerHash, RemoteRI, Local, Owner)
    end.

%% The park report, split by whether anything was parked at all. Two clauses
%% rather than a guard inside one, because the two cases are different facts and
%% the split is itself the assertion: `not_attempted` reaches neither the bus nor
%% the counter, so a counter named for parks cannot be moved by a dial that
%% skipped the transport without waiting.
%%
%% Announced from the dialing process rather than by the peer manager, and that
%% is the point rather than an accident: the handshake blocks in this process, so
%% the manager has nothing to report until the dial returns — which, for a dead
%% UDP port, is after the whole stall this ticket exists to make visible.
%% `f:notify/1` discards delivery failures and `f:add/2` is an atomic on shared
%% memory, so both are safe from here and neither can crash a working dial.
park_reported(_PeerHash, not_attempted) ->
    ok;
park_reported(PeerHash, Reason) ->
    NormalReason = unwrap_ssu2_exit(Reason),
    ok = i2p_counters:add(ssu2_dials_parked, 1),
    ok = i2p_events:notify({ssu2_dial_parked, PeerHash, NormalReason}).

%% A handshake timeout used to leave the session process with
%% `{handshake_timeout, Phase}` as its exit reason, which a `temporary`
%% child reports as a crash. It now stops with `{shutdown, {handshake_timeout,
%% Phase}}` so no report is raised; unwrap that here so the peer-facing event
%% and park reason keep their original shape (see #KA909BJ).
%%
%% A Retry that grants no token is the same shape for the same reason: the
%% responder refused the dial, the session leaves quietly, and the reason it
%% carries (its Termination code) is what the park event has to name.
-spec unwrap_ssu2_exit(term()) -> term().
unwrap_ssu2_exit({shutdown, {handshake_timeout, Phase}}) ->
    {handshake_timeout, Phase};
unwrap_ssu2_exit({shutdown, {retry_rejected, Reason}}) ->
    {retry_rejected, Reason};
unwrap_ssu2_exit({shutdown, {peer_fault, Cause}}) ->
    {peer_fault, Cause};
unwrap_ssu2_exit(Reason) ->
    Reason.

%% Tell the manager which transport this dial is about to attempt, before it
%% blocks on the attempt.
%%
%% Announced from the dialing process rather than decided in the manager, because
%% the manager cannot know the answer: the choice between the two transports is
%% made *here*, from `f:i2p_identity:ssu2_preferred/0`, whether the SSU2 listener
%% exists, and what the remote publishes -- none of which the manager re-reads,
%% and the first of which an operator can change.
%%
%% Without it the entry keeps the `ntcp2` it was seeded with when the peer was
%% created, so a peer parked in an SSU2 handshake reports a transport it is not
%% on -- and the park is up to 10s direct, or 60s through an introducer, so the
%% lie is the visible state for the whole of it rather than an instant.
%%
%% Sent before the blocking call and by the same process that later sends
%% `conn_started`, so it reaches the manager first: signal order between one
%% sender and one receiver is guaranteed by the runtime.
attempt_announced(PeerHash, Transport) ->
    Manager = whereis(?MODULE),
    true = is_pid(Manager),
    Manager ! {dial_attempt, PeerHash, Transport},
    ok.

%% Outbound SSU2 dial (Alice role). Bypassed — returning `{fallback,
%% not_attempted}` — unless SSU2 is preferred for dialing, this router's SSU2
%% listener is up, and the remote publishes a usable SSU2 address. **Preferred,
%% not merely served**: under `enable_udp` the listener is bound and the address
%% published, and every dial still goes to NTCP2, because serving UDP and
%% reaching for it first are the two separate terms the glossary names.
%%
%% The blocking handshake runs in this spawned process; on success it hands the session to the peer
%% manager and reports it as connected (as NTCP2 does), and on any failure
%% returns `{fallback, Reason}` naming why, so the caller can fall back to NTCP2
%% and still say what the park was. Return shape is `ok | {fallback,
%% t:ssu2_park_reason/0}`; deliberately unspecced like the rest of this dial path,
%% because a spec here narrows `local_keys/0` into `f:init_connect/3` and then
%% reads as a contract violation on the NTCP2 fallback, which passes the whole
%% local map. The reason vocabulary itself is checked where it is observable --
%% in `t:i2p_events:event/0`, at the `f:notify/1` call site.
ssu2_connect(PeerHash, RemoteRI, Local) ->
    RemoteAddresses = i2p_router_info:ssu2_address_options(RemoteRI),
    case
        lists:member(ssu2, i2p_transport:configured()) andalso
            i2p_identity:ssu2_preferred() andalso
            erlang:whereis(i2p_ssu2_listener) =/= undefined andalso
            RemoteAddresses =/= error
    of
        false ->
            {fallback, not_attempted};
        true ->
            case local_ssu2_dial_routable(Local, RemoteAddresses) of
                ok ->
                    ok = attempt_announced(PeerHash, ssu2),
                    ssu2_connect_ready(PeerHash, RemoteRI, Local);
                {unroutable, Host} ->
                    {fallback, {local_address_unroutable, Host}}
            end
    end.

%% A listener bound to a loopback address can source datagrams to loopback only:
%% the kernel refuses every other destination before the packet reaches the wire.
%% A direct dial would therefore retransmit in silence for the whole handshake
%% budget and exit `{handshake_timeout, session_request}`, which is
%% indistinguishable from a peer that never answered. Refuse it here, before a
%% session is spawned, so the NTCP2 fallback runs and the park reason names the
%% real cause (see #G6VD536).
%%
%% The bind host is the SSU2 address in this router's own RouterInfo -- the same
%% value `m:i2per_sup` started the listener with. A private address is left alone:
%% the kernel can source it, NAT rewrites it, and only loopback is categorically
%% unable to leave the machine.
%%
%% **A loopback-to-loopback dial is allowed.** That is a test bed or a pair of
%% coordinators on one host, not the defect: the kernel sources it happily, and
%% refusing it would break every SSU2 case in this project's own suites. So the
%% remote side is consulted too, and only a remote that is not itself loopback
%% makes the bind host fatal. A firewalled remote counts as not-loopback, because
%% the dial would then leave through a public introducer, which a loopback socket
%% cannot reach either.
local_ssu2_dial_routable(Local, RemoteAddresses) ->
    LocalHost = published_host(maps:get(ri, Local)),
    case loopback_literal(LocalHost) of
        false ->
            ok;
        true ->
            case RemoteAddresses of
                {ok, #{published := true, host := RemoteHost}} ->
                    case loopback_literal(RemoteHost) of
                        true -> ok;
                        false -> {unroutable, LocalHost}
                    end;
                _ ->
                    {unroutable, LocalHost}
            end
    end.

published_host(RI) ->
    case i2p_router_info:ssu2_address_options(RI) of
        {ok, #{host := Host}} -> Host;
        _ -> undefined
    end.

loopback_literal(Host) when is_binary(Host) ->
    loopback_literal(binary_to_list(Host));
loopback_literal(Host) when is_list(Host) ->
    case inet:parse_address(Host) of
        {ok, IP} -> i2p_addr_policy:family(IP) =:= loopback;
        {error, _} -> false
    end;
loopback_literal(_) ->
    false.

ssu2_connect_ready(PeerHash, RemoteRI, Local) ->
    {ok, RemoteOpts} = i2p_router_info:ssu2_address_options(RemoteRI),
    case maps:get(published, RemoteOpts) of
        false ->
            %% Firewalled remote: there is no dialable host/port, only her
            %% introducers. Reach her indirectly through the relay machinery
            %% (relay blocks 7/8 + token redirect); on any failure fall back
            %% to NTCP2 exactly as the direct dial path does, carrying the
            %% reason out with it.
            indirect_ssu2_connect(PeerHash, RemoteRI, RemoteOpts, Local);
        true ->
            %% Published claims a dialable SSU2 address; narrow the full
            %% address-options map down to the concrete remote_opts() the conn
            %% dial requires. Should the published address somehow lack a
            %% concrete host/port, treat the remote as firewalled (route
            %% through her introducers) rather than crash the dial.
            case dialable_remote_opts(RemoteOpts) of
                {ok, DialRemoteOpts} ->
                    direct_ssu2_connect(PeerHash, DialRemoteOpts, Local);
                error ->
                    indirect_ssu2_connect(PeerHash, RemoteRI, RemoteOpts, Local)
            end
    end.

%% Outbound SSU2 dial (Alice role) to a router publishing a dialable SSU2
%% address. The blocking handshake runs in this spawned process; on success it
%% hands the session to the peer manager and reports it as connected (as NTCP2
%% does) and on any failure falls back to NTCP2, carrying the session's own exit
%% reason rather than discarding it.
direct_ssu2_connect(PeerHash, RemoteOpts, Local) ->
    LocalKeys = #{
        static_priv => maps:get(static_priv, Local),
        static_pub => maps:get(static_pub, Local),
        intro_key => maps:get(intro_key, Local),
        sign_seed => maps:get(sign_seed, Local),
        sign_pub => maps:get(sign_pub, Local),
        hash => maps:get(hash, Local),
        ri => maps:get(ri, Local)
    },
    OurRI = maps:get(ri, Local),
    RIBlock = i2p_router_info:to_binary(OurRI),
    Listener = whereis(i2p_ssu2_listener),
    case i2p_ssu2_conn:connect(LocalKeys, RemoteOpts, RIBlock, Listener) of
        {ok, ConnPid, Keys} ->
            Manager = whereis(?MODULE),
            true = is_pid(Manager),
            %% The handshake ran in this spawned process (caller of
            %% `f:i2p_ssu2_conn:connect/5`), which owns the session and is about
            %% to exit. Hand the session to the peer manager so its data
            %% messages (`{ssu2_data, ...}`) reach it, then relay the ready
            %% (echoing what the session already sent to this process) so the
            %% manager can flush pending work and mark the peer connected.
            ok = i2p_ssu2_conn:set_owner(ConnPid, Manager),
            Manager ! {conn_started, PeerHash, ConnPid, ssu2},
            Manager ! {ssu2_ready, ConnPid, Keys, undefined},
            ok;
        {error, Reason} ->
            {fallback, Reason}
    end.

%% Narrow a full firewalled-shaped address-options map (as produced by
%% `f:i2p_router_info:ssu2_address_options/1`, whose host/port are
%% `undefined` for firewalled remotes and which carries `published` /
%% `introducers` bookkeeping on top) down to the concrete dialable
%% `remote_opts()` map the conn dial requires — host/port as concrete
%% values and only the keys its success typing accepts. Returns
%% `{ok, DialableOpts}` when the published SSU2 address is really a
%% concrete host/port, `error` otherwise (firewalled remote).
-spec dialable_remote_opts(map()) -> {ok, i2p_ssu2_conn:remote_opts()} | error.
dialable_remote_opts(RemoteOpts) ->
    Host = maps:get(host, RemoteOpts, undefined),
    Port = maps:get(port, RemoteOpts, undefined),
    case is_binary(Host) andalso is_integer(Port) andalso Port >= 1 andalso Port =< 65535 of
        true ->
            {ok, #{
                host => Host,
                port => Port,
                intro_key => maps:get(intro_key, RemoteOpts),
                peer_test => maps:get(peer_test, RemoteOpts),
                static_key => maps:get(static_key, RemoteOpts),
                pq => maps:get(pq, RemoteOpts, undefined)
            }};
        false ->
            error
    end.

%% Outbound dial to a firewalled remote (no dialable SSU2 address) through one
%% of her introducers: RelayRequest (block 7) in the introducer session, the
%% RelayResponse (block 8) with her endpoint + token, then a redirect dial to
%% her, carrying the token. On success the redirect session is handed to the
%% peer manager exactly like a direct dial's, and the introducer leg (its
%% relay served) is closed. Any failure falls back to NTCP2, naming the reason.
indirect_ssu2_connect(PeerHash, RemoteRI, RemoteOpts, Local) ->
    case pick_introducer(RemoteOpts, RemoteRI, Local) of
        {error, Reason} ->
            {fallback, Reason};
        {ok, BobOpts, Relay} ->
            case dialable_remote_opts(BobOpts) of
                {ok, DialBobOpts} ->
                    LocalKeys = #{
                        static_priv => maps:get(static_priv, Local),
                        static_pub => maps:get(static_pub, Local),
                        intro_key => maps:get(intro_key, Local),
                        sign_seed => maps:get(sign_seed, Local),
                        sign_pub => maps:get(sign_pub, Local),
                        hash => maps:get(hash, Local),
                        ri => maps:get(ri, Local)
                    },
                    OurRI = maps:get(ri, Local),
                    RIBlock = i2p_router_info:to_binary(OurRI),
                    Listener = whereis(i2p_ssu2_listener),
                    case
                        i2p_ssu2_conn:connect_via_introducer(
                            LocalKeys, DialBobOpts, RIBlock, Listener, Relay
                        )
                    of
                        {ok, BobPid, CharliePid, Keys} ->
                            Manager = whereis(?MODULE),
                            true = is_pid(Manager),
                            ok = i2p_ssu2_conn:set_owner(CharliePid, Manager),
                            Manager ! {conn_started, PeerHash, CharliePid, ssu2},
                            Manager ! {ssu2_ready, CharliePid, Keys, undefined},
                            %% The introducer leg already served its purpose: the
                            %% token redirect to Charlie is live, so close it
                            %% gracefully (Bob drops the tagged/relay state).
                            i2p_ssu2_conn:terminate_session(BobPid, 0),
                            ok;
                        {error, Reason} ->
                            {fallback, Reason}
                    end
            end
    end.

%% Pick the first introducer of a firewalled remote whose RouterInfo the NetDb
%% holds and that publishes a dialable SSU2 address; builds the relay material
%% for `f:i2p_ssu2_conn:connect_via_introducer/5` around it.
pick_introducer(Introducers, RemoteRI, Local) when is_map(Introducers) ->
    pick_introducer(maps:get(introducers, Introducers), RemoteRI, Local);
pick_introducer([Intro | Rest], RemoteRI, Local) ->
    case i2p_netdb_srv:find(maps:get(hash, Intro)) of
        {ok, BobRI} ->
            case i2p_router_info:ssu2_address_options(BobRI) of
                {ok, BobOpts} ->
                    case maps:get(published, BobOpts, false) of
                        true ->
                            {OurPort, OurIp} = our_endpoint(Local),
                            Relay =
                                #{
                                    bob_hash => maps:get(hash, Intro),
                                    charlie_hash => i2p_router_info:hash(RemoteRI),
                                    charlie_ri => RemoteRI,
                                    tag => maps:get(tag, Intro),
                                    our_port => OurPort,
                                    our_ip => OurIp,
                                    sign_seed => maps:get(sign_seed, Local)
                                },
                            {ok, BobOpts, Relay};
                        false ->
                            pick_introducer(Rest, RemoteRI, Local)
                    end;
                _ ->
                    pick_introducer(Rest, RemoteRI, Local)
            end;
        not_found ->
            pick_introducer(Rest, RemoteRI, Local)
    end;
pick_introducer([], _RemoteRI, _Local) ->
    {error, no_introducer}.

%% The endpoint we assert reachable in a RelayRequest — what Charlie's
%% HolePunch targets. It is our originally-published SSU2 address (the
%% `ssu2_addr` local-key entry kept by `f:i2p_identity:set_ssu2_introducers/2`);
%% without one we assert no endpoint at all.
our_endpoint(Local) ->
    case maps:get(ssu2_addr, Local, undefined) of
        undefined ->
            {0, <<>>};
        Addr ->
            Opts = maps:get(options, Addr),
            case {maps:get(host, Opts, undefined), maps:get(port, Opts, undefined)} of
                {undefined, _} ->
                    {0, <<>>};
                {_Host, undefined} ->
                    {0, <<>>};
                {Host, Port} ->
                    case inet:parse_address(binary_to_list(Host)) of
                        {ok, IP} ->
                            {Port, iolist_to_binary(tuple_to_list(IP))};
                        _ ->
                            {0, <<>>}
                    end
            end
    end.

ntcp2_connect(PeerHash, RemoteRI, Local, Owner) ->
    case lists:member(ntcp2, i2p_transport:configured()) of
        false ->
            Owner ! {connect_failed, PeerHash, {not_configured, ntcp2}};
        true ->
            %% The fallback announces itself too, and not as a detail: without it a peer
            %% whose SSU2 leg parked would keep reporting `ssu2` for the whole NTCP2 dial
            %% that followed, which is the same lie one transport later.
            ok = attempt_announced(PeerHash, ntcp2),
            Args = #{
                role => alice,
                remote_ri => RemoteRI,
                local => Local,
                owner => Owner,
                handshake_timeout => ?HANDSHAKE_TIMEOUT
            },
            case i2p_ntcp2_sup:start_connection(i2p_ntcp2_sup:conn_child(Args)) of
                {ok, ConnPid} ->
                    Owner ! {conn_started, PeerHash, ConnPid, ntcp2};
                {ok, ConnPid, _} ->
                    Owner ! {conn_started, PeerHash, ConnPid, ntcp2};
                {error, Reason} ->
                    Owner ! {connect_failed, PeerHash, {supervisor, Reason}}
            end
    end.
handle_frame(ConnPid, Payload, State) ->
    case i2p_framing:decode_blocks(Payload) of
        {ok, Blocks} ->
            lists:foldl(
                fun(Block, AccState) -> handle_block(ConnPid, ntcp2, Block, AccState) end,
                State,
                Blocks
            );
        error ->
            stop_conn(ConnPid),
            State
    end.

handle_block(ConnPid, Transport, Block, State) ->
    %% Peer input is untrusted: a block that does not make sense is a
    %% warning and a drop, never a crash in the shared peer manager.
    try
        handle_block_inner(ConnPid, Transport, Block, State)
    catch
        Class:Reason:Stack ->
            logger:warning(
                "dropped inbound I2NP block that did not make sense: transport=~p block=~p ~p:~p~n~p",
                [
                    Transport,
                    maps:get(type, Block, undefined),
                    Class,
                    Reason,
                    lists:sublist(Stack, 3)
                ]
            ),
            State
    end.

handle_block_inner(ConnPid, Transport, #{type := 3, data := Data}, State) ->
    case i2p_i2np:decode(Data) of
        {ok, #{type := 1, body := Body, msg_id := MsgID}} ->
            handle_db_store(ConnPid, MsgID, Body, State);
        {ok, #{type := 2, body := Body}} ->
            handle_db_lookup(ConnPid, Transport, Body, State);
        {ok, #{type := 3, body := Body}} ->
            handle_db_search_reply(ConnPid, Transport, Body, State);
        {ok, #{type := 10}} ->
            State;
        {ok, #{type := 11} = Msg} ->
            handle_db_lookup_reply(ConnPid, Transport, Msg, State);
        {ok, #{type := Type} = Msg} when
            Type =:= 18;
            Type =:= 19;
            Type =:= 25;
            Type =:= 26
        ->
            forward_to_tunnel(ConnPid, Msg, State),
            State;
        {ok, _} ->
            State;
        error ->
            stop_conn(ConnPid),
            State
    end;
handle_block_inner(_ConnPid, _Transport, _Block, State) ->
    State.

-doc """
Why a DatabaseStore was not kept, as carried on the `i2p_events` bus.

`{unsupported_type, Type}` is a store type that decodes but is not implemented
(ELS2 and MetaLeaseSet today). `{refused_with_reason, Outcome}` is the NetDb's
own verdict in its own vocabulary — `older`, `from_future`, `too_old`,
`expired`. A bare `{Reason}` is a decode failure from the NetDb, and
`unparseable_router_info_data` is ours, for a type 0 store whose data field is
not a RouterInfo.

This is the reason vocabulary the telemetry work needs at the store recording
point. It is deliberately not flattened into a single atom: "we do not implement
this type" and "the NetDb thought it was too old" call for different responses,
and a counter that cannot tell them apart cannot answer the question it was
built to answer.
""".
-type store_not_stored_reason() ::
    {unsupported_type, byte()}
    | {refused_with_reason, older | from_future | too_old | expired}
    | {atom()}
    | unparseable_router_info_data.

-doc """
Why the SSU2 leg of an outbound dial was given up on.

**The point of the vocabulary is one bit: did something come back.** A
`{protocol_error, _}` means a datagram arrived and could not be used, which is
*proof that UDP works in that direction*; `{handshake_timeout, _}` and `timeout`
mean silence. Per dial those cannot be told apart from anything else — silence is
over-determined, because our UDP may be blocked, the peer may be down, or a
middlebox may be eating it. Across peers they can: SSU2 timing out for every peer
while NTCP2 succeeds for every peer means the common cause is ours, and that is the
one an operator can act on, since "your UDP is blocked" is a configuration fact
and "peer X is UDP-dead" is not actionable at all. So the reason is kept, and this
is the vocabulary it is kept in.

The inner terms of the session-exit reasons are `m:i2p_ssu2_conn`'s own, verbatim
and untranslated. Re-describing them here would be a second vocabulary for
conditions that module already names, and a second one to keep in step with it.

`not_attempted` is the one reason that is **not a park**: SSU2 was not available to
try, so nothing waited, nothing was slow, and nothing is counted. It is a named
value rather than a bare `fallback` because a dial that skipped the transport and a
dial that was given up on by it are different facts even when neither is reported,
and collapsing them is how the reason came to be discarded in the first place.
See #1Q4JREN.
""".
-type ssu2_park_reason() ::
    not_attempted
    %% The listener is bound to a loopback address, so the kernel would refuse
    %% every datagram to a non-loopback peer with `einval`. The dial is refused
    %% before a session exists, and carries the bind host that cannot be used.
    | {local_address_unroutable, binary()}
    %% `m:i2p_ssu2_conn`'s handshake ran out of retransmits, naming the phase.
    | {handshake_timeout, atom()}
    %% A datagram arrived and could not be used. Proof UDP works that way.
    | {protocol_error, atom()}
    %% A datagram arrived and was a Retry granting no token: the responder
    %% refused the dial. The number is its Termination reason (19 is
    %% connection limits reached), `undefined` when it sent none.
    | {retry_rejected, non_neg_integer() | undefined}
    %% The introducer leg: the introducer refused the relay, its response
    %% signature did not verify, or it refused to admit the session.
    | {relay_rejected, non_neg_integer()}
    | {relay_bad_response_sig, binary()}
    | {session_admission_failed, term()}
    %% The session's supervisor refused to start it, and the wait the conn module
    %% imposes on it expired.
    | {session_start_failed, term()}
    | timeout
    %% A firewalled remote whose introducers the NetDb could not supply with a
    %% dialable address. The relay never ran, so this is silence with a cause we
    %% do know.
    | no_introducer
    %% Anything else the session died of, verbatim: `normal`, `shutdown`,
    %% `{idle_timeout, _}`, a crash. Open deliberately rather than a closed set,
    %% because these are the module's exits rather than this module's branches,
    %% and a closed list here would be an enumeration that goes stale silently.
    | term().

-doc """
What became of a decoded DatabaseStore.

`stored` is the only outcome that licenses floodfill replication, because
replication is the side effect that tells the rest of the network to hold an
entry. A type we do not implement and an entry the NetDb refused are both
`not_stored`, and pushing either onward would be us asking three other routers
to serve something we never held. See `t:store_not_stored_reason/0` for the
reason a `not_stored` carries.
""".
-type store_outcome() :: stored | not_stored.

%% `store_entry/4` returns `{Outcome, State}` where a `not_stored` outcome
%% carries its reason in a three-tuple, so the reason travels with the decision
%% rather than needing a second return value that only one branch populates.
-spec store_entry(byte(), i2p_crypto:hash(), binary(), pid() | undefined, term()) ->
    {stored, term()} | {not_stored, store_not_stored_reason(), term()}.

%% `f:handle_db_store/4` decided what became of an entry and then ignored its
%% own decision, replicating unconditionally on a path that had already
%% determined the entry was unusable. Two consequences, both of which this
%% function is the only defence against:
%%
%%  - a store type we do not implement (ELS2, MetaLeaseSet) was handed to
%%    `f:i2p_floodfill:replication_outbox/5` with its original type byte, so
%%    three other routers were asked to serve an entry we never parsed;
%%  - an entry the NetDb's clock window refused was pushed on the same way.
%%
%% On top of that, the per-type handlers replicated through `f:replicate_if_new/6`
%% *and* the caller replicated again, so every entry we did store went out
%% twice. The duplication of delivery is its own harm: the second copy reaches
%% the same three floodfills, each of which stores it and re-broadcasts in turn.
%%
%% So: replicate once, on `stored`, and report everything else with its reason
%% so an operator can tell a refusal from a corruption and neither from silence.
%%
%% `stored` is necessary and not sufficient. `f:m:i2p_floodfill:flood_requested/1`
%% is the other half: only a store that arrived with a reply token asked to be
%% distributed, and a token-free one is a direct announcement the references
%% store and stop on. That half needs the token, which is why
%% `f:replicate_stored/6` carries it.
handle_db_store(ConnPid, MsgID, Body, State) ->
    case i2p_i2np:decode_db_store(Body) of
        {ok, #{key := Key, store_type := StoreType, data := Data, reply_token := Token} = Store} ->
            reply_to_store(Store, MsgID, State),
            Result = store_entry(StoreType, Key, Data, ConnPid, State),
            replicate_stored(StoreType, Key, Data, Token, Result, ConnPid);
        error ->
            %% A DatabaseStore we cannot even parse came from a peer that is
            %% not speaking the protocol. Nothing is replicated and nothing is
            %% stored, so there is no entry to report a reason for.
            stop_conn(ConnPid),
            State
    end.

%% Route a decoded DatabaseStore by type and report what became of it, as
%% `{Outcome, State}` with the reason carried inside a `not_stored` outcome. Type
%% 0 is a RouterInfo, 1 a LeaseSet, 3 a local LeaseSet; 5 (ELS2) and 7
%% (MetaLeaseSet) decode but are not implemented, and neither is anything a
%% future type brings.
store_entry(0, _Key, Data, ConnPid, State) ->
    store_ri_entry(Data, ConnPid, State);
store_entry(StoreType, _Key, Data, _ConnPid, State) when StoreType =:= 1; StoreType =:= 3 ->
    store_ls_entry(StoreType, Data, State);
store_entry(StoreType, Key, Data, ConnPid, State) when StoreType =:= 5; StoreType =:= 7 ->
    store_raw_ls_entry(StoreType, Key, Data, ConnPid, State);
store_entry(StoreType, _Key, _Data, _ConnPid, State) ->
    {not_stored, {unsupported_type, StoreType}, State}.

store_ri_entry(Data, _ConnPid, State) ->
    case i2p_i2np:parse_router_info_data(Data) of
        {ok, RIBytes} ->
            NowMs = erlang:system_time(millisecond),
            case i2p_netdb_srv:store_binary(RIBytes, NowMs) of
                {ok, Outcome} ->
                    netdb_outcome(Outcome, remember_ri_entry(RIBytes, State));
                {error, Reason} ->
                    {not_stored, {Reason}, State}
            end;
        error ->
            {not_stored, unparseable_router_info_data, State}
    end.

store_ls_entry(StoreType, Data, State) ->
    Result =
        case StoreType of
            1 -> i2p_netdb_srv:store_ls_v1_binary(Data, erlang:system_time(second));
            3 -> i2p_netdb_srv:store_ls_binary(Data, erlang:system_time(second))
        end,
    case Result of
        {ok, Outcome} ->
            netdb_outcome(Outcome, State);
        {error, Reason} ->
            {not_stored, {Reason}, State}
    end.

store_raw_ls_entry(StoreType, Key, Data, _ConnPid, State) ->
    NowSec = erlang:system_time(second),
    Result =
        case StoreType of
            5 -> i2p_netdb_srv:store_ls_5_binary(Key, Data, NowSec);
            7 -> i2p_netdb_srv:store_ls_7_binary(Key, Data, NowSec)
        end,
    case Result of
        {ok, Outcome} ->
            netdb_outcome(Outcome, State);
        {error, Reason} ->
            {not_stored, {Reason}, State}
    end.

%% The NetDb's own verdict, in its own vocabulary. `added` and `updated` mean we
%% hold the entry; every other outcome — `older`, `from_future`, `too_old`,
%% `expired` — means we do not, and must not forward it. An `older` outcome is
%% worth a second thought: the key *is* in the store, but a copy we already had,
%% so forwarding the bytes we were just handed would push a stale one.
netdb_outcome(Outcome, State) when Outcome =:= added; Outcome =:= updated -> {stored, State};
netdb_outcome(Outcome, State) -> {not_stored, {refused_with_reason, Outcome}, State}.

%% Only `stored` licenses replication, and it licenses exactly one. Everything
%% else is reported, because an entry that arrived and was not kept is the fact
%% an operator needs: silently dropping it is indistinguishable from a peer that
%% never sent anything.
replicate_stored(StoreType, _Key, _Data, _Token, {stored, State}, _ConnPid) when StoreType =:= 7 ->
    %% MetaLeaseSet: store but do not re-broadcast (bytes we cannot parse).
    State;
replicate_stored(StoreType, Key, Data, Token, {stored, State}, ConnPid) ->
    _ = maybe_replicate(StoreType, Key, Data, Token, ConnPid, State),
    State;
replicate_stored(_StoreType, _Key, _Data, _Token, {not_stored, Reason, State}, _ConnPid) ->
    %% The announcement is the instrument; the `debug` line beside it is the
    %% off-by-default record ADR 0002 permits alongside one. It is there because the
    %% bus's bound kills the manager, and with it every fact the bus was carrying --
    %% which is exactly when somebody goes looking for the reason.
    %%
    %% This branch used to call a `report_not_stored/1` that is gone. It logged the
    %% same reason at `debug` *and* at `warning` for an unparseable RouterInfo, where
    %% the prominence was the only addition: `unparseable_router_info_data` is already
    %% a distinct reason a consumer can count apart from `{unsupported_type, T}`, so
    %% the second copy said nothing the first had not and cost a line on every refusal.
    %% What replaces it is one `debug` line, and the difference from then is that this
    %% one is a checklist fact's record rather than an ad-hoc copy of it.
    i2p_events:notify({db_store_not_stored, Reason}),
    i2p_log:debug(db_store_not_stored, #{reason => Reason}),
    State.

%% A DatabaseStore with a nonzero (and not 0xFFFFFFFF) reply token asks for a
%% DeliveryStatus acknowledgement. i2pd replies unconditionally, before any
%% storeability check; direct replies use tunnel ID 0 when no reply tunnel is
%% configured.
reply_to_store(#{reply_token := 0}, _MsgID, _State) ->
    ok;
reply_to_store(#{reply_token := 16#FFFFFFFF}, _MsgID, _State) ->
    ok;
reply_to_store(#{reply_token := ReplyToken, reply := {0, Gateway}}, _MsgID, State) ->
    case find_peer_by_hash(Gateway, State) of
        {ok, TargetConn, TargetTransport} ->
            send_i2np(
                TargetConn,
                TargetTransport,
                i2p_i2np:delivery_status(<<ReplyToken:32/big>>, erlang:system_time(millisecond))
            );
        error ->
            ok
    end;
reply_to_store(#{reply_token := _, reply := _}, _MsgID, _State) ->
    ok.

handle_db_lookup(ConnPid, Transport, Body, State) ->
    case i2p_i2np:decode_db_lookup(Body) of
        {ok, Parsed} ->
            case maps:get(delivery, Parsed) of
                #{tunnel_id := _ReplyTid} ->
                    %% The asker wants the answer inside its inbound tunnel
                    %% through the exploratory outbound pool.
                    OurHash = maps:get(our_hash, State),
                    tunnel_lookup_reply(Parsed, OurHash),
                    State;
                undefined ->
                    answer_over_conn(ConnPid, Transport, Parsed),
                    State
            end;
        error ->
            stop_conn(ConnPid),
            State
    end.

answer_over_conn(ConnPid, Transport, Parsed) ->
    #{key := Key, type := Type, excluded := Excluded} = Parsed,
    StdMsg =
        case lookup_reply(Type, Key, Excluded) of
            {store_ri, RI} ->
                i2p_i2np:db_store(
                    Key,
                    0,
                    0,
                    undefined,
                    i2p_i2np:router_info_data(i2p_router_info:to_binary(RI))
                );
            {store_ls, LS} ->
                ls_store_msg(LS, Key);
            {search, PeerHashes} ->
                i2p_i2np:db_search_reply(Key, PeerHashes, maps:get(from, Parsed))
        end,
    send_reply_msg(ConnPid, Transport, Parsed, StdMsg),
    ok.

%% `ls_store_msg/2` — the DatabaseStore message for a LeaseSet answer, the
%% same payload `f:send_ls_store/4` writes, as data for `f:send_reply_msg/4`.
-spec ls_store_msg(
    {ls2, i2p_leaset:lease_set()}
    | {ls1, i2p_leaset_v1:lease_set()}
    | {ls5, binary()}
    | {ls7, binary()},
    i2p_crypto:hash()
) ->
    i2p_i2np:i2np_message().
ls_store_msg({ls2, LS}, Key) ->
    i2p_i2np:db_store(Key, i2p_leaset:store_type(), 0, undefined, i2p_leaset:to_binary(LS));
ls_store_msg({ls1, LS}, Key) ->
    i2p_i2np:db_store(
        Key, i2p_leaset_v1:store_type(), 0, undefined, i2p_leaset_v1:to_binary(LS)
    );
ls_store_msg({ls5, Bin}, Key) ->
    i2p_i2np:db_store(Key, 5, 0, undefined, Bin);
ls_store_msg({ls7, Bin}, Key) ->
    i2p_i2np:db_store(Key, 7, 0, undefined, Bin).

%% Send a direct DatabaseLookup reply. When the request carried the ECIESFlag,
%% the reply rides an Existing Session garlic message sealed with the
%% requester's enclosed reply keys (0.9.46+); otherwise it is the raw message.
-spec send_reply_msg(
    pid(),
    ntcp2 | ssu2,
    i2p_i2np:db_lookup(),
    i2p_i2np:i2np_message()
) -> ok.
send_reply_msg(ConnPid, Transport, Parsed, StdMsg) ->
    case maps:get(ecies_reply, Parsed, undefined) of
        undefined ->
            send_i2np(ConnPid, Transport, StdMsg);
        #{reply_key := ReplyKey, reply_tag := ReplyTag} ->
            Clove = reply_clove(Parsed, StdMsg),
            Garlic = i2p_garlic:wrap_existing_session([Clove], ReplyKey, ReplyTag),
            send_i2np(ConnPid, Transport, Garlic)
    end,
    ok.

%% The garlic clove wrapping a direct lookup reply for an ECIES request:
%% addressed to the requester, carrying the DatabaseStore/DatabaseSearchReply
%% as the clove data.
-spec reply_clove(i2p_i2np:db_lookup(), i2p_i2np:i2np_message()) -> i2p_garlic:clove().
reply_clove(Parsed, StdMsg) ->
    #{
        delivery => {router, maps:get(from, Parsed)},
        type => maps:get(type, StdMsg),
        msg_id => maps:get(msg_id, StdMsg),
        expiration => maps:get(expiration, StdMsg),
        data => maps:get(body, StdMsg)
    }.

%% lookup_reply/3 — what we would answer a DatabaseLookup with: a RouterInfo
%% store, a LeaseSet store, or a search reply naming closer routers.
lookup_reply(routerinfo, Key, Excluded) ->
    case i2p_netdb_srv:find(Key) of
        {ok, RI} -> {store_ri, RI};
        not_found -> {search, i2p_netdb_srv:closest(Key, 8) -- Excluded}
    end;
lookup_reply(leaseset, Key, Excluded) ->
    case i2p_netdb_srv:find_ls(Key) of
        {ok, LS} ->
            {store_ls, {ls2, LS}};
        not_found ->
            case i2p_netdb_srv:find_ls_v1(Key) of
                {ok, LS} ->
                    {store_ls, {ls1, LS}};
                not_found ->
                    case i2p_netdb_srv:find_ls_5(Key) of
                        {ok, Bin} ->
                            {store_ls, {ls5, Bin}};
                        not_found ->
                            case i2p_netdb_srv:find_ls_7(Key) of
                                {ok, Bin7} -> {store_ls, {ls7, Bin7}};
                                not_found -> {search, i2p_netdb_srv:closest(Key, 8) -- Excluded}
                            end
                    end
            end
    end;
lookup_reply(_AnyOrExploratory, Key, Excluded) ->
    {search, i2p_netdb_srv:closest(Key, 8) -- Excluded}.

-doc """
Answer a tunnel-replied DatabaseLookup.

Input: `Parsed` - the decoded `t:i2p_i2np:db_lookup/0`; `OurHash` - this
router's identity hash (the search-reply sender field).
Output: `ok` - the DatabaseStore or DatabaseSearchReply is injected into the
requester's inbound tunnel (`{tunnel, From, ReplyTid}` delivery) through one
of our outbound tunnels; when none is active the reply is dropped and the
requester's retry picks another responder.

**Two ways to drop, and both answer `ok`.** Having no outbound tunnel at all is
the one the caller can see, and it is handled here. The other is the tunnel
going away *between* choosing it and sending on it -- a second lookup, which can
answer `error` after a successful pick -- counted as
`lookup_replies_dropped_no_tunnel` in `m:i2p_counters`. Neither is this router's
fault and neither is worth failing a lookup over, so this function is total by
design rather than by luck; see #MCVQ6D6 for why that used to be an assertion.
""".
-spec tunnel_lookup_reply(i2p_i2np:db_lookup(), i2p_crypto:hash()) -> ok.
tunnel_lookup_reply(
    #{key := Key, from := FromHash, type := Type, excluded := Excluded} = Parsed, OurHash
) ->
    #{tunnel_id := ReplyTid} = maps:get(delivery, Parsed),
    Msg =
        case lookup_reply(Type, Key, Excluded) of
            {store_ri, RI} ->
                Data = i2p_i2np:router_info_data(i2p_router_info:to_binary(RI)),
                i2p_i2np:db_store(Key, 0, 0, undefined, Data);
            {store_ls, {ls2, LS}} ->
                i2p_i2np:db_store(
                    Key, i2p_leaset:store_type(), 0, undefined, i2p_leaset:to_binary(LS)
                );
            {store_ls, {ls1, LS}} ->
                i2p_i2np:db_store(
                    Key, i2p_leaset_v1:store_type(), 0, undefined, i2p_leaset_v1:to_binary(LS)
                );
            {store_ls, {ls5, Bin}} ->
                i2p_i2np:db_store(
                    Key, 5, 0, undefined, Bin
                );
            {store_ls, {ls7, Bin}} ->
                i2p_i2np:db_store(
                    Key, 7, 0, undefined, Bin
                );
            {search, PeerHashes} ->
                i2p_i2np:db_search_reply(Key, PeerHashes, OurHash)
        end,
    case i2p_tunnel_srv:pick_lookup_outbound() of
        {ok, OutTid, _Entry} ->
            %% The standard header's expiration is an absolute I2P Date in
            %% milliseconds, not a relative lifetime.
            Wire =
                i2p_i2np:encode_std(#{
                    type => maps:get(type, Msg),
                    msg_id => maps:get(msg_id, Msg),
                    expiration_ms => erlang:system_time(millisecond) + 60_000,
                    body => maps:get(body, Msg)
                }),
            reply_via_outbound(OutTid, {tunnel, FromHash, ReplyTid}, Wire);
        error ->
            ok
    end.

%% The send above answers `error` when the tunnel is gone, and the two calls it
%% takes are separate: `pick_lookup_outbound/0` reads the pool, then
%% `send_via_outbound/3` re-resolves the id through `find_outbound/2`. A tunnel
%% retired by `pool_tick` in that window makes the second answer `error`, which
%% the `ok =` turned into a `badmatch` in the process every send path goes
%% through. The `error ->` branch one line below the assert is the same
%% condition handled for the pick; the send needed the same answer.
%%
%% **Not a counter here, and the reason is that the reply is not ours.** The
%% client-side twin of this loss is `client_messages_dropped_no_tunnel`
%% (#G9HZK8F), and merging the two would be the same category error as calling
%% that one `frames`: a lost client send is a client waiting on its own traffic,
%% and a lost lookup reply is *another router* waiting on an answer we had. The
%% operator acts on those differently -- one is our user's experience, the other
%% is our usefulness to the network -- so they are two counters.
%%
%% Exported for the same reason `f:tunnel_lookup_reply/2` is: it is the named
%% unit of the fix, and the race that reaches it cannot be built through the
%% public surface -- a pick returns a pool *key* and the send re-resolves that
%% same key, so only a concurrent removal separates them. Calling this directly
%% is the only way to put a red case on the line that changed, rather than a
%% green one on the drop path beside it.
-spec reply_via_outbound(0..16#FFFFFFFF, i2p_tunnel_srv:send_delivery(), binary()) -> ok.
reply_via_outbound(OutTid, Delivery, Wire) ->
    case i2p_tunnel_srv:send_via_outbound(OutTid, Delivery, Wire) of
        ok -> ok;
        error -> i2p_counters:add(lookup_replies_dropped_no_tunnel, 1)
    end.

handle_db_search_reply(ConnPid, Transport, Body, State) ->
    case i2p_i2np:decode_db_search_reply(Body) of
        {ok, #{peers := PeerHashes}} ->
            FromHash = maps:get(our_hash, State),
            lists:foldl(
                fun(PeerHash, S) ->
                    {ok, S1} =
                        send_db_lookup(ConnPid, Transport, FromHash, PeerHash, routerinfo, S),
                    S1
                end,
                State,
                PeerHashes
            );
        error ->
            State
    end.

-doc """
Send one DatabaseLookup to a peer over its connection.

When the target router's published `router.version` is 0.9.46 or newer, the
lookup carries the ECIESFlag (0.9.46+) with freshly generated reply keys
(`t:i2p_i2np:db_lookup_ecies/0`), and the pair is registered in the pending
table for `f:db_lookup_reply_unwrap/2` — otherwise the reply is left
unencrypted, per the spec's "must only be set when sending to routers with
version 0.9.46 or higher".

Output: `{ok, State}` — the send plus the registration in one.
""".
-spec send_db_lookup(
    pid(),
    ntcp2 | ssu2,
    i2p_crypto:hash(),
    i2p_crypto:hash(),
    i2p_i2np:lookup_type(),
    map()
) -> {ok, map()}.
send_db_lookup(ConnPid, Transport, FromHash, Key, LookupType, State) ->
    Flags = lookup_type_to_flag(LookupType),
    LookupKey =
        case LookupType of
            exploratory -> FromHash;
            _ -> Key
        end,
    {Msg, EciesKeys} =
        case conn_peer_hash(ConnPid, State) of
            {PeerHash, _} ->
                case ecies_reply_keys(PeerHash) of
                    undefined ->
                        {i2p_i2np:db_lookup(LookupKey, FromHash, Flags, []), undefined};
                    Keys ->
                        {
                            i2p_i2np:db_lookup_ecies(LookupKey, FromHash, Flags, [], Keys),
                            Keys
                        }
                end;
            not_found ->
                {i2p_i2np:db_lookup(LookupKey, FromHash, Flags, []), undefined}
        end,
    send_i2np(ConnPid, Transport, Msg),
    {ok, register_pending_reply(EciesKeys, State)}.

%% `t:i2p_i2np:db_lookup_ecies/0` for lookups sent to a peer with router.version
%% >= 0.9.46, else `undefined`. A fresh pair of ECIES reply keys per lookup
%% when it is set.
-spec ecies_reply_keys(i2p_crypto:hash()) -> i2p_i2np:db_lookup_ecies() | undefined.
ecies_reply_keys(PeerHash) ->
    case i2p_netdb_srv:find(PeerHash) of
        {ok, RI} ->
            case i2p_netdb:version_number(RI) >= 16#946 of
                true ->
                    #{
                        reply_key => crypto:strong_rand_bytes(32),
                        reply_tag => crypto:strong_rand_bytes(8)
                    };
                false ->
                    undefined
            end;
        not_found ->
            undefined
    end.

%%%%%%% The 0.9.46 ECIESFlag on direct replies: the requester's receive path %%%%%%%

-doc """
Record the reply keys of a DatabaseLookup sent with the 0.9.46 ECIESFlag.

Input: `Keys` — `t:i2p_i2np:db_lookup_ecies/0` for a lookup that set the
flag, `undefined` for one that did not; `State` — the manager state.
Output: the state with the (tag → key) pair added to the pending-reply
table, or unchanged for `undefined`.
""".
-spec register_pending_reply(i2p_i2np:db_lookup_ecies() | undefined, map()) -> map().
register_pending_reply(undefined, State) ->
    State;
register_pending_reply(#{reply_key := Key, reply_tag := Tag}, State) ->
    Now = erlang:system_time(millisecond),
    Table = maps:get(pending_ecies_replies, State, #{}),
    maps:put(
        pending_ecies_replies,
        maps:put(Tag, #{key => Key, ts => Now}, prune_pending_replies(Table, Now)),
        State
    ).

%% `prune_pending_replies/2` — drop entries past `?ECIES_REPLY_TTL_MS`, then%% the oldest beyond `?ECIES_REPLY_MAX`: lookups outpace replies under a
%% flaky path, so the table must not grow without bound.
-spec prune_pending_replies(map(), integer()) -> map().
prune_pending_replies(Table, Now) ->
    Pruned = maps:filter(fun(_Tag, #{ts := Ts}) -> Now - Ts < ?ECIES_REPLY_TTL_MS end, Table),
    case maps:size(Pruned) >= ?ECIES_REPLY_MAX of
        true ->
            [{_Ts, Oldest} | _] = lists:sort([
                {maps:get(ts, V), T}
             || {T, V} <- maps:to_list(Pruned)
            ]),
            maps:remove(Oldest, Pruned);
        false ->
            Pruned
    end.

-doc """
Record the reply keys of a DatabaseLookup that requested an ECIES reply.

The lookup orchestrator (`m:i2p_lookup_srv`) is a separate process from this
manager, so it hands the keys over and the table stays here, where the
returning garlic is opened. A no-op when the manager is not running: a cast
to an absent name is discarded, which is what a lookup sent while the router
is shutting down should do.

Input: `Keys` - `t:i2p_i2np:db_lookup_ecies/0`.
Output: `ok`.
""".
-spec register_lookup_reply(i2p_i2np:db_lookup_ecies()) -> ok.
register_lookup_reply(Keys) ->
    gen_server:cast(?MODULE, {register_lookup_reply, Keys}).

-doc """
Offer an inbound garlic to the pending ECIES lookup replies.

Called by the tunnel manager when garlic arriving at our inbound endpoint
does not open under the router key: a lookup reply is encrypted to a session
key we generated, not to the router. The unwrap happens in this process
because the pending table lives in its state; a garlic that opens is handed
back to the tunnel manager, whose clove dispatcher stores it and wakes the
lookup, exactly as for a directly delivered reply.

Input: `GarlicBody` - the I2NP body of the incoming type-11 message.
Output: `ok`.
""".
-spec deliver_lookup_reply(binary()) -> ok.
deliver_lookup_reply(GarlicBody) ->
    gen_server:cast(?MODULE, {lookup_reply_garlic, GarlicBody}).

-doc """
Open an incoming Garlic body as the encrypted reply to one of our lookups.

Input: `GarlicBody` — the I2NP body of the incoming type-11 message (the
`length(4) ‖ data` form of `i2p_i2np:garlic/1`); `State` — the manager state.
Output: `{ok, Cloves, State1}` — the decoded clove set and the state with the
reply tag spent — or `error` when the leading tag is not one we are waiting
on or the frame does not open.
""".
-spec db_lookup_reply_unwrap(binary(), map()) -> {ok, [i2p_garlic:clove()], map()} | error.
db_lookup_reply_unwrap(GarlicBody, State) ->
    case i2p_i2np:decode_garlic(GarlicBody) of
        {ok, #{data := Encrypted}} ->
            case Encrypted of
                <<Tag:8/binary, _/binary>> ->
                    Table = maps:get(pending_ecies_replies, State, #{}),
                    case maps:find(Tag, Table) of
                        {ok, #{key := ReplyKey}} ->
                            case i2p_garlic:unwrap_existing_session(Encrypted, ReplyKey, Tag) of
                                {ok, Blocks} ->
                                    {ok, i2p_garlic:extract_cloves(Blocks),
                                        maps:put(
                                            pending_ecies_replies, maps:remove(Tag, Table), State
                                        )};
                                error ->
                                    error
                            end;
                        error ->
                            error
                    end;
                _ ->
                    error
            end;
        error ->
            error
    end.

-doc """
Dispatch an incoming Garlic message as the reply to one of our lookups.

The requester side of the 0.9.46 ECIESFlag: when the frame opens, the
wrapped DatabaseStore or DatabaseSearchReply rides the same paths as a
direct answer — `f:handle_db_store/4` and `f:handle_db_search_reply/4`.
Garlic that is not such a reply (the tag is not ours, or the frame does not
open) goes to the tunnel manager as before.
""".
-spec handle_db_lookup_reply(pid(), ntcp2 | ssu2, i2p_i2np:i2np_message(), map()) -> map().
handle_db_lookup_reply(ConnPid, Transport, Msg, State) ->
    case db_lookup_reply_unwrap(maps:get(body, Msg), State) of
        {ok, Cloves, State1} ->
            case Cloves of
                [#{type := 1, msg_id := MsgID, data := Body} | _] ->
                    handle_db_store(ConnPid, MsgID, Body, State1);
                [#{type := 3, data := Body} | _] ->
                    handle_db_search_reply(ConnPid, Transport, Body, State1);
                _ ->
                    forward_to_tunnel(ConnPid, Msg, State),
                    State
            end;
        error ->
            forward_to_tunnel(ConnPid, Msg, State),
            State
    end.

%% handle_tunnel_lookup_reply/2 - an ECIES reply that arrived through our
%% inbound tunnel. The garlic is opened here because the pending keys live in
%% this process; the cloves go back to the tunnel manager, whose dispatcher
%% stores the entry and wakes the waiting lookup.
-spec handle_tunnel_lookup_reply(binary(), map()) -> map().
handle_tunnel_lookup_reply(GarlicBody, State) ->
    case db_lookup_reply_unwrap(GarlicBody, State) of
        {ok, Cloves, State1} ->
            i2p_tunnel_srv:dispatch_reply_cloves(Cloves),
            State1;
        error ->
            State
    end.

lookup_type_to_flag(any) -> i2p_i2np:lookup_type_any();
lookup_type_to_flag(leaseset) -> i2p_i2np:lookup_type_leaseset();
lookup_type_to_flag(routerinfo) -> i2p_i2np:lookup_type_routerinfo();
lookup_type_to_flag(exploratory) -> i2p_i2np:lookup_type_exploratory().

send_store(ConnPid, Transport, Key, RI, Token, Reply) ->
    Data = i2p_i2np:router_info_data(i2p_router_info:to_binary(RI)),
    send_i2np(ConnPid, Transport, i2p_i2np:db_store(Key, 0, Token, Reply, Data)).

%% Floodfill replication: forward a stored entry to the 3 closest eligible
%% floodfills (excluding self and the sender) — when the floodfill role and the
%% store's own reply token together ask for it.
%%
%% The caller is what makes the first half safe: `f:replicate_stored/6` reaches
%% here only on a `stored` outcome, so the `added`/`updated` filter this comment
%% used to describe now lives in one place, at the point where the decision is
%% made, rather than in a helper every caller had to remember to use. The token
%% is the other half and the caller carries it for the same reason: i2pd and Java
%% both refuse to forward a store that asked for nothing (see
%% `f:m:i2p_floodfill:flood_requested/1`), and forwarding one anyway is us
%% telling the network to hold an entry nobody requested.
%%
%% Both halves are decided here so they can be counted apart — a router that is
%% not a floodfill and a floodfill withholding an unrequested forward are
%% different facts, and only the second one is a suppression.
maybe_replicate(StoreType, Key, Data, Token, ConnPid, State) ->
    case i2p_floodfill:is_floodfill() of
        false ->
            %% Not our role. Nothing asked and nothing was withheld, so no
            %% counter moves: a zero here is the default configuration and not a
            %% fault, and a number that could not tell the two apart would read
            %% as one.
            ok;
        true ->
            case i2p_floodfill:flood_requested(Token) of
                false ->
                    i2p_counters:add(netdb_replications_suppressed_no_token, 1);
                true ->
                    send_replication(StoreType, Key, Data, ConnPid, State)
            end
    end.

%% The forward itself. An empty outbox is not a suppression — the token did ask,
%% and no eligible floodfill was reachable — so it moves no counter and the
%% counter that says what a peer actually received stays true.
send_replication(StoreType, Key, Data, ConnPid, State) ->
    OurHash = maps:get(our_hash, State),
    SenderHash = sender_hash(ConnPid, State),
    case i2p_floodfill:replication_outbox(StoreType, Key, Data, OurHash, SenderHash) of
        [] ->
            ok;
        Outbox ->
            i2p_counters:add(netdb_replications_sent, 1),
            lists:foreach(
                fun({Target, Msg}) ->
                    i2p_peer:send_when_ready(Target, Msg)
                end,
                Outbox
            )
    end.

%% A RouterInfo the NetDb accepted, which also means we should be willing to
%% dial it. `remember_ri/2` is the same list the seed set lives in.
remember_ri_entry(RIBytes, State) ->
    case i2p_router_info:decode(RIBytes) of
        {ok, RI} -> remember_ri(RI, State);
        {error, _} -> State
    end.

sender_hash(ConnPid, State) ->
    case conn_peer_hash(ConnPid, State) of
        {Hash, _} -> Hash;
        not_found -> maps:get(our_hash, State)
    end.

%% The two announcement modes: `plain` is the token-free self-announce sent to
%% every peer we connect to; `floodfill` asks the floodfill for a
%% DeliveryStatus acknowledgement back to us (direct reply, tunnel ID 0).
send_our_router_info(ConnPid, Transport, Local, Mode) ->
    OurRI = maps:get(ri, Local),
    Hash = i2p_router_info:hash(OurRI),
    case Mode of
        plain -> send_store(ConnPid, Transport, Hash, OurRI, 0, undefined);
        floodfill -> send_store(ConnPid, Transport, Hash, OurRI, ff_reply_token(), {0, Hash})
    end.

%% i2pd forbids the 0xFFFFFFFF "ignore" reply token; any other nonzero value
%% requests the acknowledgement.
ff_reply_token() ->
    <<Token:32/big>> = crypto:strong_rand_bytes(4),
    case Token of
        16#FFFFFFFF -> 1;
        _ -> Token
    end.

%% The boot floodfill-discovery kick chooses a small bounded set of
%% eligible floodfills and fire exploratory lookups. Reseed completion calls
%% this again after its RouterInfos have reached the peer manager. If the
%% NetDb has no eligible floodfill yet, fall back to at most three known seeds
%% so a small or unusual bundle can still make progress.
kick_floodfill_discovery(State) ->
    Candidates0 = discovery_candidates(State),
    Candidates =
        case application:get_env(i2per, live_network) of
            {ok, false} ->
                OurHash = maps:get(our_hash, State),
                [Hash || Hash <- Candidates0, Hash =:= OurHash];
            _ ->
                Candidates0
        end,
    State1 = lists:foldl(fun discover/2, State, Candidates),
    %% Publish our RouterInfo to the closest floodfills with reply tokens.
    %% Discovery dials the floodfills but never announced us; without this a
    %% freshly booted/reseeded router could wait for the 5-min refresh timer
    %% before any floodfill stored it with a reply token, so remote peers could
    %% not discover us in the meantime. `floodfill_publish/1` is a no-op under
    %% `live_network = false` and when the NetDb has no eligible floodfill yet.
    floodfill_publish(State1).

%% A candidate is only useful if the manager can dial it. `f:lookup/2` queues
%% against an existing peer config, and `f:find_peer_config/2` knows only the
%% operator's seeds and routers already learned over a connection. A live router
%% restarted against a populated NetDb with no seeds therefore had candidates it
%% could never dial: the reseed worker skips a populated NetDb, so nothing else
%% populated `known`, and the router sat idle with 75 RouterInfos on disk.
%%
%% `f:connect_to_hash/2` is the NetDb-aware dial path that publication already
%% uses. Remembering the RouterInfo and starting the dial there leaves the
%% queued exploratory lookup to `f:send_pending/4` when the connection is ready.
discover(Hash, State) ->
    case peer_status(Hash, State) of
        none ->
            State1 =
                case find_peer_config(Hash, State) of
                    undefined -> connect_to_hash(Hash, State);
                    _ -> State
                end,
            ok = i2p_peer:lookup(Hash, exploratory),
            State1;
        _ ->
            State
    end.

discovery_candidates(#{our_hash := OurHash, known := Known, seed_order := Seeds}) ->
    FloodfillN = discovery_floodfill_count(),
    NonFloodfillN = discovery_non_floodfill_count(),
    Floodfills = i2p_netdb_srv:closest_floodfills(OurHash, FloodfillN, [OurHash]),
    NonFloodfills = i2p_netdb_srv:closest_non_floodfills(OurHash, NonFloodfillN, [OurHash]),
    %% Probe both the closest eligible floodfills (the replication set) and the
    %% closest non-floodfills (the exploratory set i2pd keeps for probing
    %% regions of the keyspace floodfills do not cover), so a pass reaches
    %% routers a floodfill-only selection never touches. Deduplicate in case a
    %% hash appears in both sets.
    Combined0 = Floodfills ++ [H || H <- NonFloodfills, not lists:member(H, Floodfills)],
    %% Prefer routers we can dial directly when probing, so discovery does not
    %% spend its candidate slots on firewalled peers reached only via
    %% introducers. All candidates are retained as a fallback. See #5QNW2Y1.
    Combined = prefer_directly_dialable_list(Combined0),
    case Combined of
        [] ->
            %% **`seed_order`, not `known`.** This is the fallback for a router
            %% with no eligible floodfill in its NetDb, and the operator ranked
            %% these seeds by putting them in that order. Iterating the map
            %% instead would pick three at random, so `seed_order` is the
            %% ranking and `known` is only consulted for the RouterInfo.
            lists:sublist(
                [Hash || Hash <- Seeds, dialable_in_known(Hash, Known)], 4
            );
        _ ->
            Combined
    end.

dialable_in_known(Hash, Known) ->
    case maps:find(Hash, Known) of
        {ok, #{ri := RI}} -> dialable_ri(RI);
        error -> false
    end.

dialable_ri(RI) ->
    case i2p_router_info:ntcp2_connector(RI) of
        {ok, _} ->
            true;
        _ ->
            i2p_identity:ssu2_preferred() andalso
                i2p_router_info:ssu2_address_options(RI) =/= error
    end.

%% A *directly* dialable router publishes a concrete address we can reach
%% without introducer machinery: an NTCP2 address, or a published (non-
%% firewalled) SSU2 address. Firewalled routers whose only SSU2 address is
%% introducer-backed are still `dialable_ri/1` (they can be reached through a
%% Charlie), but dialling them is slower and far more likely to time out, so
%% dial selection prefers the directly dialable set and only falls back to the
%% introducer-backed set when it has to. See #5QNW2Y1.
-spec directly_dialable_ri(i2p_router_info:router_info()) -> boolean().
directly_dialable_ri(RI) ->
    case i2p_router_info:ntcp2_connector(RI) of
        {ok, _} ->
            true;
        _ ->
            i2p_identity:ssu2_preferred() andalso
                case i2p_router_info:ssu2_address_options(RI) of
                    {ok, #{published := true}} -> true;
                    _ -> false
                end
    end.

%% Sort a list of NetDb hashes so directly dialable routers come first and
%% non-dialable routers are dropped. NetDb access is guarded so callers that
%% run without the service (unit tests) keep the input order.
-spec sort_dialable_candidates([i2p_crypto:hash()]) -> [i2p_crypto:hash()].
sort_dialable_candidates(Hashes) ->
    case whereis(i2p_netdb_srv) of
        undefined ->
            Hashes;
        _ ->
            Dialable = [H || H <- Hashes, dialable_hash(H)],
            {Direct, Firewalled} = lists:partition(fun directly_dialable_hash/1, Dialable),
            Direct ++ Firewalled
    end.

-spec dialable_hash(i2p_crypto:hash()) -> boolean().
dialable_hash(Hash) ->
    case i2p_netdb_srv:find(Hash) of
        {ok, RI} -> dialable_ri(RI);
        not_found -> false
    end.

-spec directly_dialable_hash(i2p_crypto:hash()) -> boolean().
directly_dialable_hash(Hash) ->
    case i2p_netdb_srv:find(Hash) of
        {ok, RI} -> directly_dialable_ri(RI);
        not_found -> false
    end.

-spec prefer_directly_dialable_list([i2p_crypto:hash()]) -> [i2p_crypto:hash()].
prefer_directly_dialable_list(Hashes) ->
    case whereis(i2p_netdb_srv) of
        undefined ->
            Hashes;
        _ ->
            {Direct, Rest} = lists:partition(fun directly_dialable_hash/1, Hashes),
            Direct ++ Rest
    end.

%% App-env override for the boot kick delay; falls back to the default.
%% Stays a case: reads application env, which is not guard-legal.
discovery_kick_ms() ->
    case application:get_env(i2per, floodfill_discovery_delay_ms) of
        {ok, Ms} when is_integer(Ms), Ms >= 0 -> Ms;
        _ -> ?FLOODFILL_DISCOVERY_KICK_MS
    end.

exploration_delay_ms() ->
    case application:get_env(i2per, peer_exploration_delay_ms) of
        {ok, Ms} when is_integer(Ms), Ms >= 0 -> Ms;
        _ -> ?PEER_EXPLORATION_DELAY_MS
    end.

exploration_interval_ms() ->
    case application:get_env(i2per, peer_exploration_interval_ms) of
        {ok, Ms} when is_integer(Ms), Ms >= 0 -> Ms;
        _ -> ?PEER_EXPLORATION_INTERVAL_MS
    end.

%% Number of closest floodfills probed by one discovery pass. Overridable via
%% app env `i2per` -> `discovery_floodfill_count`.
discovery_floodfill_count() ->
    case application:get_env(i2per, discovery_floodfill_count) of
        {ok, N} when is_integer(N), N >= 0 -> N;
        _ -> ?DISCOVERY_FLOODFILL_COUNT
    end.

%% Number of closest non-floodfills probed by one discovery pass. Overridable
%% via app env `i2per` -> `discovery_non_floodfill_count`.
discovery_non_floodfill_count() ->
    case application:get_env(i2per, discovery_non_floodfill_count) of
        {ok, N} when is_integer(N), N >= 0 -> N;
        _ -> ?DISCOVERY_NON_FLOODFILL_COUNT
    end.

topup_delay_ms() ->
    case application:get_env(i2per, peer_topup_delay_ms) of
        {ok, Ms} when is_integer(Ms), Ms >= 0 -> Ms;
        _ -> 0
    end.

topup_interval_ms() ->
    case application:get_env(i2per, peer_topup_interval_ms) of
        {ok, Ms} when is_integer(Ms), Ms >= 0 -> Ms;
        _ -> ?PEER_TOPUP_INTERVAL_MS
    end.

%% Periodic NetDb exploration pass: re-run the boot floodfill discovery so a
%% long-running router keeps queuing exploratory RouterInfo lookups toward
%% eligible floodfills instead of sitting at its reseed bundle. Bounded by the
%% three-floodfill candidate set and the peer manager's dial cap; a pass that
%% finds no new candidate moves nothing.
explore_netdb(State) ->
    i2p_counters:add(netdb_explorations, 1),
    i2p_log:debug(netdb_exploration, #{}),
    kick_floodfill_discovery(State).

hydrate_known(State) ->
    case whereis(i2p_netdb_srv) of
        undefined ->
            State;
        _ ->
            RIs = i2p_netdb_srv:routers(),
            lists:foldl(fun remember_ri/2, State, RIs)
    end.

peer_topup(State) ->
    Peers = maps:get(peers, State),
    ManagedCount = map_size(Peers),
    case ManagedCount >= ?PEER_TOPUP_TARGET of
        true ->
            State;
        false ->
            OurHash = maps:get(our_hash, State),
            case whereis(i2p_netdb_srv) of
                undefined ->
                    State;
                _ ->
                    NetDbHashes = i2p_netdb_srv:keys(),
                    Candidates0 = [
                        H
                     || H <- NetDbHashes,
                        H =/= OurHash,
                        not maps:is_key(H, Peers)
                    ],
                    %% Prefer routers we can dial directly (published NTCP2 or
                    %% published SSU2) over firewalled/introducer-backed ones,
                    %% and drop routers with no dialable address at all, so a
                    %% top-up pass does not spend its dial budget on peers that
                    %% can only be reached through a Charlie (those dials time
                    %% out far more often). See #5QNW2Y1.
                    Candidates = sort_dialable_candidates(Candidates0),
                    Batch = min(?PEER_TOPUP_BATCH, ?PEER_TOPUP_TARGET - ManagedCount),
                    ToDial = lists:sublist(Candidates, Batch),
                    lists:foldl(fun connect_to_hash/2, State, ToDial)
            end
    end.

peer_topup_loop(State) ->
    State1 = peer_topup(State),
    case map_size(maps:get(peers, State1)) =:= map_size(maps:get(peers, State)) of
        true -> State1;
        false -> peer_topup_loop(State1)
    end.

%% How long `connecting` is allowed to last.
%%
%% **Derived, so it cannot be set below a working dial.** A dial blocks on at most
%% one SSU2 leg and then on NTCP2, and each of those bounds itself, so the deadline
%% is their sum plus `?DIAL_DEADLINE_MARGIN_MS` — a number chosen for what a
%% retransmitting-but-alive handshake needs, not a round figure. The SSU2 term is
%% asked of the module that owns it rather than copied here, so retuning
%% `handshake_retry_ms` / `handshake_max_resends` widens this with it; a deadline
%% written down independently would quietly start cutting short legitimate dials
%% the moment an operator slowed a handshake down.
dial_deadline_ms() ->
    case application:get_env(i2per, dial_deadline_ms) of
        {ok, Ms} when is_integer(Ms), Ms > 0 -> Ms;
        _ -> i2p_ssu2_conn:dial_budget_ms() + ?HANDSHAKE_TIMEOUT + ?DIAL_DEADLINE_MARGIN_MS
    end.

%% Cancel a pending timer found by maps:find/2; a missing key stays `ok`.
cancel_timer({ok, Ref}) ->
    erlang:cancel_timer(Ref);
cancel_timer(error) ->
    ok.

floodfill_publish(State) ->
    case application:get_env(i2per, live_network) of
        {ok, false} ->
            State;
        _ ->
            %% Re-sign the RouterInfo with a fresh publish timestamp before
            %% announcing, so peer netDbs never age our RouterInfo out (they drop
            %% RouterInfos older than ~27 h). The router hash is unchanged.
            Local = i2p_identity:rebuild_router_info(maps:get(local, State)),
            State1 = State#{local := Local},
            OurHash = maps:get(our_hash, State1),
            FFs = i2p_netdb_srv:closest_floodfills(OurHash, 3, [OurHash]),
            lists:foldl(fun(FFHash, Acc) -> publish_to_ff(FFHash, Acc) end, State1, FFs)
    end.

publish_to_ff(FFHash, State) ->
    case peer_status(FFHash, State) of
        connected ->
            {ok, PeerState} = peer_state(FFHash, State),
            ConnPid = maps:get(conn, PeerState),
            Transport = maps:get(transport, PeerState, ntcp2),
            send_our_router_info(ConnPid, Transport, maps:get(local, State), floodfill),
            State;
        _ ->
            %% Connect first so the peer entry exists, then flag the
            %% announce-on-ready so the first RouterInfo this floodfill sees
            %% carries the reply token (never a token-free self-announce).
            State1 = connect_to_hash(FFHash, State),
            mark_ff_publish(FFHash, State1)
    end.

%% Connect to a hash whose RouterInfo is in the NetDb (a floodfill discovered
%% through exploration), reusing the announce-on-ready path.
connect_to_hash(Hash, State) ->
    case i2p_netdb_srv:find(Hash) of
        {ok, RI} -> connect_to(RI, State);
        not_found -> State
    end.

mark_ff_publish(PeerHash, State) ->
    case peer_state(PeerHash, State) of
        {ok, PeerState} -> put_peer(PeerHash, PeerState#{ff_publish => true}, State);
        error -> State
    end.

clear_ff_publish(PeerHash, State) ->
    {ok, PeerState} = peer_state(PeerHash, State),
    put_peer(PeerHash, maps:remove(ff_publish, PeerState), State).

send_pending(ConnPid, Transport, PeerHash, State) ->
    case maps:find(PeerHash, maps:get(pending, State)) of
        {ok, LookupTypes} ->
            FromHash = maps:get(our_hash, State),
            State1 =
                lists:foldl(
                    fun(LookupType, S) ->
                        {ok, S1} =
                            send_db_lookup(ConnPid, Transport, FromHash, PeerHash, LookupType, S),
                        S1
                    end,
                    State,
                    LookupTypes
                ),
            State1#{pending := maps:remove(PeerHash, maps:get(pending, State))};
        error ->
            State
    end.

enqueue_lookup(PeerHash, LookupType, State) ->
    Pending = maps:get(pending, State),
    Existing = maps:get(PeerHash, Pending, []),
    case lists:member(LookupType, Existing) of
        true ->
            State;
        false ->
            State#{pending := maps:put(PeerHash, [LookupType | Existing], Pending)}
    end.

%% Send one complete I2NP message over the peer's transport. NTCP2 takes a
%% pre-encoded `i2p_framing` block; SSU2 takes the message split into its
%% type/msg-id/body components (the SSU2 session re-adds the 9-byte short
%% header inside its own I2NP block).
%%
%% Neither transport's send makes this process wait, and that is the property
%% this function is shaped around rather than a detail of it. This is a single
%% `gen_server` through which every inbound message from every connection
%% passes, so a send that blocked on one connection stopped I2NP for all of
%% them. Both entries are casts now (`f:i2p_ntcp2_conn:send/2`,
%% `f:i2p_ssu2_conn:send_i2np/4`), and a send to a connection that cannot take
%% it is lost rather than waited on — which the monitor on every connection
%% already turns into a disconnect and a backoff, the same recovery a failed
%% connect gets. Nothing here branches on the result, because there is none.
send_i2np(ConnPid, Transport, I2NPMsg) ->
    %% Stays a case: is_process_alive/1 is a BIF but not guard-legal.
    case is_process_alive(ConnPid) of
        true ->
            case Transport of
                ntcp2 ->
                    Wire = i2p_i2np:encode(I2NPMsg),
                    Block = i2p_framing:encode_block(3, Wire),
                    ok = i2p_ntcp2_conn:send(ConnPid, Block);
                ssu2 ->
                    #{type := Type, msg_id := <<MsgId:32>>, body := Body} = I2NPMsg,
                    ok = i2p_ssu2_conn:send_i2np(ConnPid, Type, MsgId, Body)
            end;
        false ->
            ok
    end.

%% Transport-agnostic teardown for a peer/inbound connection. Asks the
%% session to close gracefully, but never blocks: an owner that ignores the
%% close request (the other transport) is torn down with a normal shutdown
%% exit after a short grace period.
stop_conn(ConnPid) ->
    Ref = make_ref(),
    Mon = erlang:monitor(process, ConnPid),
    ConnPid ! {stop, self(), Ref},
    receive
        {stopped, Ref} ->
            erlang:demonitor(Mon, [flush]),
            ok;
        {'DOWN', Mon, process, ConnPid, _} ->
            ok
    after 500 ->
        erlang:demonitor(Mon, [flush]),
        _ = catch exit(ConnPid, shutdown),
        ok
    end.

%% learn_ri/2 — record an out-of-band RouterInfo (reseed) without dialling it.
%%
%% The NetDb can refuse a RouterInfo, and that outcome used to be discarded
%% here, so a refused reseed was indistinguishable from an accepted one:
%% remember_ri/2 added it to the known list either way and nothing was logged.
%% A silently failing reseed then looked exactly like a working one, and the
%% only symptom was a NetDb that never reached min_routers.
%%
%% Outcomes split in two. `older` means an equal-or-newer copy is already
%% stored, so the RouterInfo IS in the NetDb and remembering it is correct. The
%% clock rejections, `from_future` and `too_old`, mean it is not, so log those
%% and leave it out of the known list rather than treating it as dialable.
learn_ri(RI, State) ->
    case i2p_netdb_srv:store(RI, erlang:system_time(millisecond)) of
        Outcome when Outcome =:= added; Outcome =:= updated; Outcome =:= older ->
            remember_ri(RI, State);
        Refused ->
            %% Log-only. An out-of-band RouterInfo nobody asked for is not a
            %% DatabaseStore on a pending lookup, so there is no lookup to fail and
            %% nothing for `db_store_not_stored` to be about.
            i2p_log:emit(
                netdb_refused_routerinfo,
                "netdb refused RouterInfo ~0p: ~0p",
                [i2p_router_info:hash(RI), Refused]
            ),
            State
    end.

%% A RouterInfo the NetDb accepted, which also means we should be willing to
%% dial it. `remember_ri/2` is the same structure the seed set lives in.
%%
%% **Bounded, and keyed by hash.** Two reasons, and the second is the one that
%% made it a map rather than a capped list:
%%
%% - every distinct RouterInfo the router accepts was retained for the life of
%%   the process, at roughly the size of a RouterInfo each. Nothing ever
%%   removed one, so this grew without limit on a router that is being fed
%%   distinct RouterInfos;
%% - and because it was a *list*, `known_hash/2` was `lists:any/2` over all of
%%   it, on the dial path, per accepted RouterInfo and per dial decision. A cap
%%   alone would have bounded the growth and left an O(n) scan behind.
%%
%% An existing entry is *not* re-inserted on a repeat RouterInfo, so a peer we
%% already know does not get its place in the cap refreshed by a duplicate.
remember_ri(RI, State = #{known := Known}) ->
    Hash = i2p_router_info:hash(RI),
    case maps:is_key(Hash, Known) of
        true ->
            State;
        false ->
            Known1 = trim_known(maps:put(Hash, #{ri => RI, hash => Hash}, Known)),
            State#{known := Known1}
    end.

%% Enforce `?MAX_KNOWN` by dropping the stalest RouterInfo.
%%
%% **By publish time, which is the thing the entry actually stores.** A
%% RouterInfo is republished rather than mutated, so its `published` field is
%% both how fresh the knowledge is and the same measure `m:i2p_netdb` expires
%% its own entries by. Evicting the stalest here keeps the two structures
%% answering the same question the same way, and it needs no extra field and no
%% second order to maintain.
%%
%% Not least-recently-dialed. That would need an order touched on the dial path,
%% which is the path this change exists to keep cheap.
trim_known(Known) when map_size(Known) =< ?MAX_KNOWN ->
    Known;
trim_known(Known) ->
    ok = i2p_counters:add(known_evicted, 1),
    maps:remove(oldest_known(Known), Known).

%% The hash whose RouterInfo carries the earliest publish time.
%%
%% **A scan, and said so rather than hidden.** O(n) at the cap, run once per
%% insert *past* the cap, so it amortises to nothing for a router sitting at its
%% cap. An ordered map would make it O(1) and cost a structure maintained on the
%% dial path; at ?MAX_KNOWN = 500 the scan is not what matters here, and if it
%% ever becomes what matters that is a change to make against a measurement.
oldest_known(Known) ->
    Oldest = maps:fold(
        fun(Hash, #{ri := RI}, Acc) ->
            case Acc of
                undefined ->
                    {Hash, i2p_router_info:published(RI)};
                {_H, Ts} ->
                    case i2p_router_info:published(RI) < Ts of
                        true -> {Hash, i2p_router_info:published(RI)};
                        false -> Acc
                    end
            end
        end,
        undefined,
        Known
    ),
    element(1, Oldest).

find_peer_config(Hash, #{known := Known, peers := Peers}) ->
    case maps:find(Hash, Known) of
        {ok, Config} ->
            Config;
        error ->
            case maps:find(Hash, Peers) of
                {ok, #{config := Config}} -> Config;
                error -> undefined
            end
    end.

connect_to(RI, State) ->
    Hash = i2p_router_info:hash(RI),
    case peer_status(Hash, State) of
        none ->
            case dialable_ri(RI) of
                true ->
                    %% `remember_ri/2` rather than a bare insert, so the entry goes
                    %% through the `?MAX_KNOWN` bound like every other one. It was
                    %% a raw `maps:put` shape once the list became a map, and a
                    %% second write path around the bound is how a cap stops being
                    %% a cap.
                    State1 = remember_ri(RI, State),
                    maybe_connect(Hash, State1);
                false ->
                    State
            end;
        _ ->
            State
    end.

peer_state(Hash, #{peers := Peers}) ->
    maps:find(Hash, Peers).

peer_status(Hash, State) ->
    case peer_state(Hash, State) of
        {ok, #{status := Status}} -> Status;
        error -> none
    end.

backoff_elapsed(PeerHash, State) ->
    {ok, #{backoff := Backoff, last_attempt := Last}} = peer_state(PeerHash, State),
    erlang:system_time(second) - Last >= Backoff.

put_peer(Hash, PeerState, #{peers := Peers} = State) ->
    State#{peers := maps:put(Hash, PeerState, Peers)}.

enter_backoff(PeerHash, State) ->
    {ok, PeerState} = peer_state(PeerHash, State),
    Attempts = maps:get(attempts, PeerState),
    Backoff = calculate_backoff(Attempts),
    Now = erlang:system_time(second),
    Updated = PeerState#{
        conn := undefined,
        mon := undefined,
        %% Leaving `connecting` for `backoff` means no dial is in flight, so the
        %% dial's bookkeeping goes with it. Set here rather than only at the two
        %% release paths, because a `{connect_failed, ...}` from the dial arrives
        %% *before* the dial's own `DOWN` — and by then the entry must already
        %% stop claiming one, or the `DOWN` releases a peer that is retrying.
        dial := undefined,
        status := backoff,
        backoff := Backoff,
        attempts := Attempts + 1,
        last_attempt := Now
    },
    i2p_peer_rep:connect_failed(PeerHash),
    _ = erlang:send_after(Backoff * 1000, self(), {retry_peer, PeerHash}),
    _ = stop_dial(PeerState),
    %% The interval is returned as well as stored. It is the only figure that
    %% distinguishes a peer being retried aggressively from one the router has
    %% written off, and `f:handle_connect_failed/3` announces it. The other two
    %% callers of this function are connection *drops*, not connect failures, and
    %% are left to `peer_disconnected`.
    {put_peer(PeerHash, Updated, State), Backoff}.

calculate_backoff(Attempts) ->
    min(?MAX_BACKOFF_SECONDS, trunc(math:pow(2, Attempts))).

find_conn_peer(ConnPid, #{peers := Peers}) ->
    case
        [
            Hash
         || {Hash, PeerState} <- maps:to_list(Peers),
            maps:get(conn, PeerState, undefined) =:= ConnPid
        ]
    of
        [Hash | _] -> {Hash, maps:get(Hash, Peers)};
        [] -> not_found
    end.

%% Resolve a connection pid to its peer hash, whether the connection was dialed
%% outbound or accepted inbound. Outbound connections carry their full peer
%% state; inbound ones return an empty state (no backoff bookkeeping).
conn_peer_hash(ConnPid, State) ->
    case find_conn_peer(ConnPid, State) of
        {Hash, PeerState} ->
            {Hash, PeerState};
        not_found ->
            case maps:find(ConnPid, maps:get(inbound, State, #{})) of
                {ok, {Hash, _, _}} -> {Hash, #{}};
                error -> not_found
            end
    end.

find_peer_by_hash(Hash, #{peers := Peers}) ->
    case maps:find(Hash, Peers) of
        {ok, #{conn := Conn, transport := Transport}} when Conn =/= undefined ->
            {ok, Conn, Transport};
        _ ->
            error
    end.

find_peer_by_mon(MonRef, #{peers := Peers}) ->
    case
        [
            Hash
         || {Hash, PeerState} <- maps:to_list(Peers), maps:get(mon, PeerState, undefined) =:= MonRef
        ]
    of
        [Hash | _] -> {Hash, maps:get(Hash, Peers)};
        [] -> not_found
    end.

%% The same lookup over the *dial* monitor. A dial ref and a connection ref are
%% distinct by construction — `f:start_dial/3` takes one and `f:handle_conn_started/4`
%% takes the other, and neither is ever reused — so this cannot shadow a
%% connection's `DOWN`.
find_peer_by_dial_mon(MonRef, #{peers := Peers}) ->
    case
        [
            Hash
         || {Hash, PeerState} <- maps:to_list(Peers),
            dial_mon(maps:get(dial, PeerState, undefined)) =:= MonRef
        ]
    of
        [Hash | _] -> {Hash, maps:get(Hash, Peers)};
        [] -> not_found
    end.

%% Forward a non-DB I2NP message to the tunnel manager if it is registered.
forward_to_tunnel(ConnPid, Msg, #{our_hash := OurHash} = _State) ->
    PeerHash =
        case conn_peer_hash(ConnPid, _State) of
            {Hash, _} -> Hash;
            not_found -> OurHash
        end,
    case erlang:whereis(i2p_tunnel_srv) of
        Pid when is_pid(Pid) ->
            gen_server:cast(Pid, {i2np, ConnPid, PeerHash, Msg});
        undefined ->
            ok
    end.

%% Queue a message to be sent once the peer connection becomes ready.
%%
%% **Bounded in depth, dropping the OLDEST.** Two properties, and the ordering is
%% the one that is easy to get backwards:
%%
%% - `enqueue_send/3` prepends, so the head is the newest and the tail is the
%%   oldest. A relay frame belongs to a tunnel, and a frame that has waited is
%%   worth less than one that has not, so a full queue sheds its tail. Taking
%%   the head instead would keep the frame that has been waiting longest and
%%   deliver it in preference to a fresh one.
%% - The cap is what stops a peer that never connects from accumulating; the age
%%   in `f:sweep/1` is what stops the *capped* queue from being held for ever.
%%   Neither alone is enough: a cap alone converts unbounded growth into a
%%   bounded 64 KB per peer retained permanently, which is still a leak across
%%   every dead peer the router ever learned.
%%
%% A refused frame is counted. A frame dropped for want of queue space is a
%% different operator fact from one dropped for want of a route
%% (`transit_frames_dropped_no_route` on #W46KMT8), and a queue that is silently
%% truncating is exactly the kind of thing this board has twice found.
enqueue_send(PeerHash, Msg, #{pending_sends := Pending} = State) ->
    Existing = maps:get(PeerHash, Pending, []),
    %% Stamped on the way in, because the age sweep has to distinguish a frame
    %% queued a moment ago from one queued five minutes ago and the queue itself
    %% carries no other time.
    Stamped = {at, erlang:system_time(millisecond), Msg},
    case length(Existing) >= ?MAX_PENDING_SENDS_PER_PEER of
        true ->
            ok = i2p_counters:add(pending_sends_dropped_depth, 1),
            Trimmed = lists:sublist(Existing, ?MAX_PENDING_SENDS_PER_PEER - 1),
            State#{
                pending_sends := maps:put(
                    PeerHash, [Stamped | Trimmed], Pending
                )
            };
        false ->
            State#{pending_sends := maps:put(PeerHash, [Stamped | Existing], Pending)}
    end;
enqueue_send(PeerHash, Msg, State) ->
    enqueue_send(PeerHash, Msg, State#{pending_sends => #{}}).

%% Flush queued messages to a newly connected peer.
send_pending_sends(ConnPid, Transport, PeerHash, #{pending_sends := Pending} = State) ->
    case maps:find(PeerHash, Pending) of
        {ok, Msgs} ->
            %% Unwraps the `{at, _, _}` stamp and reverses, so a peer receives
            %% its frames in the order they were queued rather than the order
            %% they were enqueued.
            lists:foreach(
                fun({_at, _Ts, Msg}) -> send_i2np(ConnPid, Transport, Msg) end,
                lists:reverse(Msgs)
            ),
            State#{pending_sends := maps:remove(PeerHash, Pending)};
        error ->
            State
    end;
send_pending_sends(_ConnPid, _Transport, _PeerHash, State) ->
    State.
