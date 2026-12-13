-module(i2p_ssu2_conn).

-moduledoc """
One SSU2 session process: the Noise handshake over UDP and the established data
phase.

Exactly one process owns one session's handshake state and packet numbers;
a bad peer can only kill its own session. Handshake failures are permanent:
a protocol violation or exhausted identical retransmissions ends the
process (`exit({protocol_error, _} | {shutdown, {handshake_timeout, Phase}})`) — recovery is
the transport manager's job (`m:i2p_peer`), never this process's.

## Roles

* `alice` — started by `f:connect/5`; sends SessionRequest with a zero
  token, handles the Retry that grants one, then Created/Confirmed.
* `bob` — spawned by `m:i2p_ssu2_listener` with the first inbound
  SessionRequest; answers SessionCreated, validates Alice's RouterInfo
  against her decrypted static key, acknowledges packet zero.

Both roles register their connection ID in `i2p_ssu2_sessions` for routing,
exchange `{ssu2_packet, Datagram}` messages with the listener, and send
outbound datagrams through it because only the listener owns the socket.

## What an established session retains

An established session holds **no identity material**, and the split is
deliberate rather than incidental. NTCP2 gets this right already: its data loop
is handed the owner, socket, cipher state and timers, and nothing else. Here
`become_established_common/3` reduces the session's `config` the moment the
handshake completes, and the two halves separate cleanly:

* **A data-phase session needs two keys and one hash.** The introduction key,
  to open every inbound datagram; the signing seed, because the in-session
  peer-test roles sign with it; and the peer's 32-byte identity hash, which
  Charlie's message-3 reply signs over. The first is promoted to a top-level
  `intro_key` field rather than read back through `config/local` on each of the
  four inbound paths that need it.
* **A peer-test role needs a RouterInfo, and only during the handshake.** Alice's
  RouterInfo arrives in SessionConfirmed, is handed to the owner in
  `{ssu2_ready, ...}`, and the peer's identity hash is derived from it once. The
  RouterInfo itself — around 1,464 bytes, times `max_ssu2_sessions` — is not
  retained, and neither is the static keypair or the `ri`/`hash` entries of the
  incoming `t:local_keys/0` map.

* **So is our own encoded RouterInfo.** `config.ri_block` is read exactly once,
  by `maybe_created/2`, to build the block in our own SessionConfirmed, and
  establishment clears it for the same reason. The one session that keeps it is
  the requester leg of an indirect dial: `spawn_redirect/4` copies this config
  into the session it starts, and that session is an Alice too, so it runs its
  own handshake and needs `ri_block` of its own.

* **And so is the static keypair, for the same reason and by the same rule.**
  A copied config is only as good as what the copy is consumed for, so the
  fields the *redirect's* `init/1` reads — `static_priv` and `static_pub`, for
  its own `alice_init/4` — have to survive on the requester leg too. Dropping
  them cost the redirect at admission, on `{badkey, static_priv}`, before it
  reached the wire at all.

The consequence worth stating: what the handshake leaves behind is not what the
data phase needs, and a transition that copies rather than reduces preserves
the larger of the two. A consequence of *that* is that anything later reading a
cleared field gets a plausible default instead of an error — which is how
clearing `remote_ri` in isolation once made every Charlie reply sign over
`<<0:256>>`. What an established session retains is asserted, not assumed; see
`established_session_retains_no_identity_material` in `i2p_ssu2_e2e_SUITE`.

## Messages to the owner

* `{ssu2_ready, Pid, Info, RemoteRI}` — established; `Info` carries the
  derived `t:i2p_ssu2:data_keys/0`, `RemoteRI` the unverified RouterInfo that
  dialed us (bob), or `undefined` (alice).
* `{ssu2_data, Pid, Blocks}` — decoded blocks from a Data datagram.
* `{ssu2_closed, Pid, Reason}` — peer sent Termination.
""".

-behaviour(gen_server).

-export([
    connect/4,
    connect/5,
    connect_via_introducer/5,
    dial_budget_ms/0,
    set_owner/2,
    send_i2np/4,
    send_peertest/2,
    send_router_info/3,
    send_relay/2,
    initiate_peertest/4,
    maybe_observe_external_address/2,
    ip_bin/1,
    terminate_session/2,
    charlie_reply_block/7,
    %% Exported for the same reason as `charlie_reply_block/7` above: it is a
    %% pure function of session state, and "what does a data-phase session
    %% still know about its peer" is a claim a test can only make by asking.
    %% Reading `remote_ri` here while establishment clears it is exactly the
    %% divergence #ER0J6KM shipped, so the answer is asserted, not assumed.
    peer_hash/1,
    %% The congestion-control arithmetic, exported for the same reason:
    %% `apply_rtt_sample/2`, `apply_cc_ack/2`, `on_cc_loss/1` and
    %% `on_cc_timeout/1` are pure functions of the session state map, and
    %% "what does the window do when a packet is acknowledged, lost, or never
    %% acknowledged" is arithmetic whose coefficients are otherwise asserted
    %% nowhere. A transposed weight here produces plausible numbers and a
    %% throughput regression with no oracle to attribute it to, so the window's
    %% shape is a claim a test can only make by asking. `update_rtt_at/4`
    %% rather than `update_rtt/3` because the RTT path is only testable at all
    %% once the clock is a parameter -- see `f:update_rtt_at/4`. `send_packet/3`
    %% because whether a packet is queued or sent is not a function of the
    %% window alone but of the window *and* whether the packet is
    %% ack-eliciting, so neither half can be tested into the other's corner:
    %% a gate that throttled ACKs would still pass every window-only case.
    update_rtt_at/4,
    apply_rtt_sample/2,
    apply_cc_ack/2,
    on_cc_loss/1,
    on_cc_timeout/1,
    inflight_bytes/1,
    drain_send_queue/1,
    send_packet/3,
    %% The data-phase MTU, which is the unit every window above is counted in.
    %% Exported so the tests derive their expected values from the define
    %% rather than restating it: a hardcoded 1472 in a test is a second copy
    %% of a constant that gates the send path.
    mtu/0
]).
-export([
    handle_peertest/2,
    handle_peertest_msg4_timeout/3,
    peertest_msg1_pending/2,
    start_link/1,
    init/1,
    handle_call/3,
    handle_cast/2,
    handle_info/2,
    terminate/2
]).

-export_type([config/0, local_keys/0, remote_opts/0]).

-define(RETRY_MS, 1000).
%% Session-request retransmits before giving up. Session establishment over a
%% lossy path (or a stalled listener under load) retries every RETRY_MS; after
%% MAX_RESENDS unanswered retransmits the session exits
%% `{handshake_timeout, session_request}`. Defaults bound a ~10 s establishment
%% window (SSU2 has no fixed spec value; Java I2P/i2pd use comparable budgets).
%% Overridable per app via `i2per` env `handshake_retry_ms` /
%% `handshake_max_resends`.
-define(MAX_RESENDS, 9).
%% How far above the eager retransmit budget the direct leg's *outer* wait
%% sits, the margin being `f:handshake_budget_ms/0`.
%%
%% `f:await_ssu2_connection/2` is a backstop rather than the bound. A session
%% that exhausts its retransmits exits `{handshake_timeout, session_request}`,
%% and the `DOWN` arrives before any outer timeout could — which is exactly why
%% the 20 s literal this replaces never fired, and why a bound the budget always
%% beats is the wrong kind of number to leave lying around: it has no reachable
%% behaviour and no way to notice it is wrong. What it is *for* is a session
%% that is alive and silent — wedged below the gen_server in a blocking call —
%% which no timer inside the session can see. So it is derived from the budget
%% rather than written down, and the two can no longer disagree.
-define(HANDSHAKE_BACKSTOP_MARGIN_MS, 5000).
%% The indirect (introducer) leg's own floor: 15 s.
%%
%% **Chosen, not derived**, and the reason is worth stating because this
%% number's provenance is worse than arbitrary. The spec's entire normative
%% statement on the relay token carries no number at all — the token "must be
%% used immediately by Alice in the Session Request" — and the RelayResponse
%% block has no `expires` field, so nothing in the wire format bounds this. The
%% 60000 this replaces was in the root commit with no message, and is
%% i2p-java's `RELAY_TOKEN_LIFETIME` exactly, which bounds *Charlie's token
%% acceptance window*: a different quantity, and a dead one in Java, since
%% `MAX_OB_ESTABLISH_TIME` is 25 s there and the acceptance window never binds
%% inside it. Strong evidence the constant was ported and attached to the wrong
%% thing; the provenance itself is unconfirmable.
%%
%% 15 s sits between the two implementations rather than picking a side. i2pd
%% arms 5 s as its very first action, before it has even connected to Bob, so
%% one timer spans the whole path; i2p-java allows 25 s for the whole path with
%% `OB_MESSAGE_TIMEOUT = 15 s` on the relay phase specifically.
%%
%% **It is a floor rather than the value**, because this wait covers the direct
%% handshake with Bob *and then* the relay phase. A flat 15 s would therefore
%% contain the whole of Bob's retransmit budget, which at the default is 10 s,
%% leaving the relay itself about six — and an operator who raised
%% `handshake_max_resends` would have the leg killed before Bob's handshake
%% could finish. A bound that degrades as it is tuned toward working is not a
%% bound. `f:dial_budget_ms/0` takes the max of this and the retransmit budget,
%% so the two cannot disagree, and at the shipped defaults it is 15 s exactly.
%% See #SV6S264.
-define(REDIRECT_TIMEOUT_MS, 15000).
%% How many `{nack, ack}` range pairs a session's ACK blocks may carry. This is
%% a *policy* choice — the wire format would allow more — and it is deliberately
%% the single place the number is written down, because the receive window's
%% bound is derived from it: an ACK block cannot name a packet number further
%% than `?ACK_MAX + this * 2 * ?ACK_MAX` below the highest received, so this
%% value is also how far back `m:i2p_ssu2_recv` retains. Raising it widens the
%% window as a side effect; the two cannot be changed independently without the
%% window becoming wrong about what an ACK can still express. See #7GP4A4K.
-define(MAX_ACK_RANGES, 20).
%% How long after the in-session message 4 Alice waits before judging the
%% reachability result, so an absent but still-in-flight out-of-session
%% message 5 (or the 6->7 probe) has time to land (SSU2 spec: wait several
%% seconds after message 4). Overridable per app via `i2per` env
%% `peertest_settle_ms`.
-define(PEERTEST_SETTLE_MS, 10000).
%% How long a test stays open once the result is already known, so Charlie's
%% message 7 can still deliver the Address block carrying our external
%% endpoint. Overridable per app via `i2per` env `peertest_observe_ms`.
-define(PEERTEST_OBSERVE_MS, 2000).
%% An established session's Address block is an observation, not a verified
%% reachability result. One session emits at most one event per endpoint in this
%% window; the reachability manager then requires independent witnesses before
%% anything reaches the published RouterInfo. Overridable via app env `i2per`
%% -> `external_address_observe_ms`.
-define(EXTERNAL_OBSERVE_MS, 5000).
%% Re-arm interval while a peer test is waiting for in-session message 4.
%% The SSU2 spec delegates message 1-4 delivery to the data-phase ACK and
%% retransmission processes (no peer-test-specific timeout). i2pd expires a
%% pending peer test by wall clock at 60 s
%% (SSU2_PEER_TEST_EXPIRATION_TIMEOUT). We re-arm on this interval so a
%% congestion-delayed message 4 is not concluded as `no_charlie_report`
%% before the total deadline, while a test with no delivery progress still
%% resolves. Overridable per app via `i2per` env `peertest_msg4_timeout_ms`.
-define(PEERTEST_MSG4_TIMEOUT_MS, 15000).
%% Wall-clock budget per idle-deferral period for a peer test to produce
%% message 4 or other evidence, extended while the in-session message 1 is
%% still queued or unacked — see `f:handle_peertest_msg4_timeout/3`. Matches
%% i2pd's SSU2_PEER_TEST_EXPIRATION_TIMEOUT (60 s); the spec sets no
%% peer-test constant. Overridable per app via `i2per` env
%% `peertest_msg4_total_ms`.
-define(PEERTEST_MSG4_TOTAL_MS, 60000).
%% Out-of-session HolePunch (type 11): Charlie pre-opening a path to Alice
%% during an introducer relay. Inbound it is routed by the relay-nonce
%% connection ID and decoded with our own introduction key.
-define(TYPE_HOLE_PUNCH, 11).
%% Data-phase keepalive: a path_challenge (type 18) block is sent every
%% KEEPALIVE_INTERVAL_MS and the peer echoes it as a path_response (type 19).
%% Any received datagram refreshes the session's last-recv activity; if none
%% arrives for IDLE_TIMEOUT_MS the session is considered dead and stops with
%% `{idle_timeout, no_activity}`. Both are overridable per run via app env
%% `i2per` -> `keepalive_interval_ms` / `idle_timeout_ms`.
-define(KEEPALIVE_INTERVAL_MS, 60000).
-define(IDLE_TIMEOUT_MS, 120000).
%% Data-phase loss recovery for ack-eliciting packets. Every tracked outbound
%% packet stays in `out_pkts` until a peer ACK covers it, so a peer that has
%% not acknowledged one of them within DATA_RESEND_MS gets the whole unacked
%% set resent under fresh packet numbers (idempotent to a receiver: fragment
%% and message identity survives renumbering). Without this, recovery is
%% NACK-only and a single lost packet is unrecoverable once its NACK pair is
%% lost too. Overridable per run via app env `i2per` -> `data_resend_ms`.
-define(DATA_RESEND_MS, 2000).
-define(PATH_CHALLENGE_BYTES, 8).
-define(TYPE_PEER_TEST, 7).
-define(TYPE_SESSION_REQUEST, 0).
-define(MTU, 1472).
%% Bytes left for block data after the 16-byte header and 16-byte AEAD tag.
-define(MAX_PAYLOAD, ?MTU - 32).
%% Largest body a single fragment may carry, leaving room for the fragment
%% (or whole-I2NP) block overhead.
-define(MAX_FRAG_BODY, ?MAX_PAYLOAD - 12).
%% Upper bound on in-flight reassembly buffers for uncompleted fragments.
-define(MAX_REASSEMBLY, 128).
-define(MAX_SEND_QUEUE, 128).

-doc """
Local SSU2 identity material: the X25519 static keypair plus the
introduction key published in our SSU2 RouterAddress.
""".
-type local_keys() :: #{
    static_priv := i2p_crypto:x25519_private_key(),
    static_pub := i2p_crypto:x25519_public_key(),
    intro_key := binary(),
    sign_seed => i2p_crypto:ed25519_seed(),
    sign_pub => i2p_crypto:ed25519_public_key(),
    hash => i2p_crypto:hash(),
    ri => i2p_router_info:router_info()
}.

-doc """
Dial-out address options for a remote SSU2 router, as produced by
`f:i2p_router_info:ssu2_address_options/1` plus a `peer_test` flag. The
`peer_test` key is carried through the session but not consumed by the
Alice-side handshake; it is a hint that the remote advertises the `B`
(peer-test capable) capability. `pq` is the remote's raw post-quantum
capability, also carried rather than consumed: this handshake implements no
PQ variant, and the value is what a decode failure has to name.
""".
-type remote_opts() :: #{
    host := binary(),
    port := 1..65535,
    static_key := binary(),
    intro_key := binary(),
    peer_test := boolean(),
    %% The peer's raw SSU2 post-quantum capability, when it publishes one.
    %% Not consumed by this handshake (there is no PQ variant here), but
    %% carried so a decode failure can name it (#VG3CAM1).
    pq => undefined | binary()
}.

-doc """
Session start configuration. `alice` additionally needs `remote` (decoded
address options from `f:i2p_router_info:ssu2_address_options/1`), `ri_block`
(her encoded type-2 RouterInfo block for SessionConfirmed) and `listener`;
`bob` instead receives `first_packet` + `endpoint` + `listener` from
`m:i2p_ssu2_listener`.

`peer_test_role` is optional and holds the router's explicit peer-test intent
for this session — `alice` (the test target), `bob` (the introducer) or
`charlie` (the tested peer). When absent, the default inference from the
handshake role and the block message number applies.

`peer_test_coordinator` is optional and names an external coordinator (a
separate process) that owns the routing of this session's peer-test blocks.
When set on a `bob` session, the session no longer auto-answers an inbound
message 1 with the deterministic "no Charlie available" reject; instead it
forwards the block to the owner (the coordinator), which decides whether to
relay it to a Charlie session or reply with the reject itself.
""".
-type config() :: #{
    role := alice | bob,
    owner := pid(),
    local := local_keys(),
    listener := pid(),
    remote => remote_opts(),
    ri_block => binary(),
    first_packet => binary(),
    endpoint => {inet:ip_address(), 0..65535},
    peer_test_role => alice | bob | charlie,
    peer_test_coordinator => pid(),
    %% Indirect-dial (requester) overrides, set by `f:connect_via_introducer/5`
    %% and the redirect session it spawns.
    src_conn_id => i2p_ssu2:conn_id(),
    dst_conn_id => i2p_ssu2:conn_id(),
    token => i2p_ssu2:token(),
    relay_role => requester,
    %% Requester relay material: the introducer's placement, the target
    %% charlie's RouterInfo (keys + signing pub) and our asserted endpoint.
    relay => #{
        bob_hash := binary(),
        charlie_hash := binary(),
        charlie_ri := i2p_router_info:router_info(),
        tag := pos_integer(),
        our_port := 0..65535,
        our_ip := binary(),
        sign_seed := i2p_crypto:ed25519_seed()
    }
}.

%% ------------------------------------------------------------------
%% API

-doc """
Connect out to a remote SSU2 router; blocks until the handshake completes.

Input: local keys; remote address options; the encoded RouterInfo block to
carry in SessionConfirmed; the listener pid owning our UDP socket.
Output: `{ok, Pid, Info}` once established, `{error, Reason}` when the
session dies before that.
""".
-spec connect(i2p_ssu2_conn:local_keys(), i2p_ssu2_conn:remote_opts(), binary(), pid()) ->
    {ok, pid(), i2p_ssu2:data_keys()} | {error, term()}.
connect(LocalKeys, RemoteOpts, RIBlock, Listener) ->
    connect(LocalKeys, RemoteOpts, RIBlock, Listener, undefined).

-doc """
Connect out, optionally tagging the session with an explicit peer-test role
(`alice` the test target, `bob` the introducer, `charlie` the tested peer).
Passing `undefined` (the default) leaves the session untagged, so its
peer-test behavior is inferred as before.
""".
-spec connect(
    i2p_ssu2_conn:local_keys(),
    i2p_ssu2_conn:remote_opts(),
    binary(),
    pid(),
    alice | bob | charlie | undefined
) ->
    {ok, pid(), i2p_ssu2:data_keys()} | {error, term()}.
connect(LocalKeys, RemoteOpts, RIBlock, Listener, PeerTestRole) ->
    Args0 =
        #{
            role => alice,
            owner => self(),
            local => LocalKeys,
            remote => RemoteOpts,
            ri_block => RIBlock,
            listener => Listener
        },
    Args = maybe_tag_peertest_role(Args0, PeerTestRole),
    Timeout = handshake_budget_ms() + ?HANDSHAKE_BACKSTOP_MARGIN_MS,
    case i2p_ssu2_sup:start_session(i2p_ssu2_sup:session_child(Args)) of
        {ok, Pid} ->
            await_ssu2_connection(Pid, Timeout);
        {ok, Pid, _Extra} ->
            await_ssu2_connection(Pid, Timeout);
        {error, Reason} ->
            {error, Reason}
    end.

-spec await_ssu2_connection(pid(), timeout()) ->
    {ok, pid(), i2p_ssu2:data_keys()} | {error, term()}.
await_ssu2_connection(Pid, Timeout) ->
    MRef = erlang:monitor(process, Pid),
    receive
        {ssu2_ready, Pid, Info, _RemoteRI} ->
            erlang:demonitor(MRef, [flush]),
            {ok, Pid, Info};
        {'DOWN', MRef, process, Pid, Info} ->
            {error, Info}
    after Timeout ->
        exit(Pid, kill),
        {error, timeout}
    end.

-doc """
Dial a firewalled router (Charlie) indirectly, through one of her introducers
(Bob).

Input: local keys; Bob's SSU2 `remote_opts()` (a normal published address);
our RouterInfo block; the listener pid; and the relay material, a
map with `bob_hash` (Bob's router hash), `charlie_hash` (Charlie's),
`charlie_ri` (Charlie's full RouterInfo — she publishes no usable address,
only her keys and introducers), `tag` (the
relay tag Charlie published in her introducer address), `our_port`/`our_ip`
(our own asserted endpoint, which Charlie's HolePunch targets), and
`sign_seed` (used to sign the RelayRequest).

Flow: establish a session with Bob, send block 7 (RelayRequest), wait for the
RelayResponse (block 8) Charlie's tagged session answers with — the accept
carries her endpoint and a session token — then spawn the redirect session to
Charlie on the nonce-derived connection IDs, starting with the granted token.
Output: `{ok, BobPid, CharliePid, Keys}` — the introducer leg, the established
redirect session, and its data keys — or `{error, Reason}` when the relay is
rejected, the redirect fails, or either session dies before that.
""".
-spec connect_via_introducer(
    i2p_ssu2_conn:local_keys(),
    i2p_ssu2_conn:remote_opts(),
    binary(),
    pid(),
    map()
) ->
    {ok, pid(), pid(), i2p_ssu2:data_keys()} | {error, term()}.
connect_via_introducer(LocalKeys, BobOpts, RIBlock, Listener, Relay) ->
    Config =
        #{
            role => alice,
            owner => self(),
            local => LocalKeys,
            remote => BobOpts,
            ri_block => RIBlock,
            listener => Listener,
            relay_role => requester,
            relay => Relay
        },
    Timeout = dial_budget_ms(),
    case i2p_ssu2_sup:start_session(i2p_ssu2_sup:session_child(Config)) of
        {ok, Pid} ->
            await_ssu2_redirect(Pid, Timeout);
        {ok, Pid, _Extra} ->
            await_ssu2_redirect(Pid, Timeout);
        {error, Reason} ->
            {error, Reason}
    end.

%% The eager retransmit budget as a duration: how long a direct leg's
%% SessionRequest retries can run before the session gives up. This is the first
%% of the three parks on an outbound dial and the one the other two are measured
%% from, so it is asked for here rather than recomputed at each site.
%%
%% Private rather than exported: unlike `f:dial_budget_ms/0` no caller outside
%% this module needs it, and that one names the same quantity in terms of the
%% app-env keys an operator actually sets.
-spec handshake_budget_ms() -> pos_integer().
handshake_budget_ms() ->
    handshake_retry_ms() * (handshake_max_resends() + 1).

-doc """
The longest a single SSU2 leg of one outbound dial can block, in milliseconds.

Two legs exist and they are bounded differently. A direct handshake is bounded by
its SessionRequest retransmit budget: `handshake_retry_ms` times
`handshake_max_resends() + 1`, both app-env keys on the `i2per` application. The
indirect leg through an introducer is bounded by a wait with a 15 s floor. The
longer of the two is what a caller bounding the *whole* dial needs, so it is
asked for here rather than restated, and it moves when an operator retunes the
retransmit settings, which a number written down in the caller would not follow.

This is also the indirect leg's own wait rather than a sibling of it. That is
not a coincidence to be tidied away later: the indirect leg *is* the whole
indirect dial, because it covers Bob's direct handshake and then the relay
phase, so any number it used had to be at least the direct budget anyway. One
expression for both means the leg and the bound on the dial containing it
cannot drift apart.
""".
-spec dial_budget_ms() -> pos_integer().
dial_budget_ms() ->
    max(?REDIRECT_TIMEOUT_MS, handshake_budget_ms()).

-spec await_ssu2_redirect(pid(), timeout()) ->
    {ok, pid(), pid(), i2p_ssu2:data_keys()} | {error, term()}.
await_ssu2_redirect(Pid, Timeout) ->
    MRef = erlang:monitor(process, Pid),
    receive
        {i2p_ssu2_redirect, Pid, RedirectPid, Keys} ->
            erlang:demonitor(MRef, [flush]),
            {ok, Pid, RedirectPid, Keys};
        {'DOWN', MRef, process, Pid, Reason} ->
            {error, Reason}
    after Timeout ->
        exit(Pid, kill),
        {error, timeout}
    end.

maybe_tag_peertest_role(Args, undefined) ->
    Args;
maybe_tag_peertest_role(Args, Role) ->
    Args#{peer_test_role => Role}.

-doc """
Hand an established session to a new owner.

Input: `Pid` — an established session; `Owner` — the pid that will receive the
session's `{ssu2_data, Pid, Blocks}` / keepalive / peer-test messages from then
on.

Output: `ok`.

A dial completes its blocking handshake with `f:connect/5` while the caller
(the spawned dial process) owns the session; the router must hand ownership to
the peer manager afterwards so live data reaches it. `f:i2p_peer` does exactly
this, mirroring NTCP2 where the connection is born owned by the manager.
""".
-spec set_owner(pid(), pid()) -> ok.
set_owner(Pid, Owner) ->
    gen_server:cast(Pid, {set_owner, Owner}).

-doc "Send one complete I2NP message as an I2NP block in a Data datagram.".
send_i2np(Pid, Type, MsgId, Body) when is_binary(Body) ->
    gen_server:cast(Pid, {i2np, Type, MsgId, Body}).

-doc """
Send a peer-test block outbound on an established session so it travels
in-session (messages 1-4 of the Alice/Bob/Charlie peer test).

Input: the session pid and an SSU2 peer-test `block()` (see `m:i2p_peertest`).
The Bob introducer uses this to forward message 2 to Charlie and message 4
back to Alice; a test harness uses it to drive the Charlie responder.
""".
-spec send_peertest(pid(), i2p_ssu2:block()) -> ok.
send_peertest(Pid, Block) ->
    gen_server:cast(Pid, {peertest, Block}).

-doc """
Send a router_info block outbound on an established session so it travels
in-session. The Bob introducer uses this to relay Charlie's RouterInfo
back to Alice before message 4 (see `docs/protocol.md` PeerTest rules).

Input: the session pid; `Flag` byte (bit 0 flood request, bit 1 gzip);
`RIData` is the RouterInfo body (binary).
""".
-spec send_router_info(pid(), byte(), binary()) -> ok.
send_router_info(Pid, Flag, RIData) ->
    gen_server:cast(Pid, {router_info, Flag, RIData}).

-doc """
Send an introducer-relay block outbound on an established session so it
travels in-session (blocks 7/8/9 and the 15/16 relay-tag exchange).

Input: the session pid and an SSU2 relay `block()` (see `m:i2p_relay`). The
Bob introducer coordinator (`m:i2p_relay_coord`) uses this to issue a relay
tag (block 16) and relay block 8 back to the requester; a requester sends a
RelayRequest (block 7) or a relay-tag request (block 15) with it. Like
`f:send_peertest/2`, the block is ack-eliciting and tracked for loss
recovery (`f:ack_eliciting/1`).
""".
-spec send_relay(pid(), i2p_ssu2:block()) -> ok.
send_relay(Pid, Block) ->
    gen_server:cast(Pid, {relay, Block}).

-doc """
Initiate an SSU2 peer test from the Alice (test-target) side.

Builds and signs the message-1 request, sends it in-session to the introducer,
and records the test nonce so the eventual in-session message-4 reject can be
validated against it before any `{peertest_result, _AddrType, _Result}` event
is emitted.

Input: the session pid (an established Alice-role session); `BobHash` — the
32-byte introducer router hash; `Port` and `Ip` — the endpoint Alice asserts
reachable. The nonce is chosen fresh here; the caller need not supply one.
Automatic NetDb-driven Charlie selection is not part of this release.
Output: `ok`.
""".
-spec initiate_peertest(pid(), binary(), 0..65535, binary()) -> ok.
initiate_peertest(Pid, BobHash, Port, Ip) ->
    gen_server:cast(Pid, {initiate_peertest, BobHash, Port, Ip}).

-doc "Close the session by sending a Termination block.".
terminate_session(Pid, ReasonCode) ->
    gen_server:cast(Pid, {terminate, ReasonCode}).

%% ------------------------------------------------------------------
%% gen_server

-spec start_link(config()) -> {ok, pid()} | {error, term()}.
start_link(Config = #{role := Role}) when Role =:= alice; Role =:= bob ->
    gen_server:start_link(?MODULE, Config, []).

%% Alice: pick connection IDs, register, open with a zero-token
%% SessionRequest (Bob answers Retry granting a token).
init(Config = #{role := alice}) ->
    %% A redirect session (requester leg) arrives with the nonce-derived
    %% connection IDs `spawn_redirect/4` set, and starts the SessionRequest
    %% with the relay token instead of a zero token; a fresh direct dial keeps
    %% the random pair.
    SrcConnId = maps:get(src_conn_id, Config, rand_conn_id()),
    DstConnId = maps:get(dst_conn_id, Config, rand_conn_id(SrcConnId)),
    Remote = maps:get(remote, Config),
    State0 =
        i2p_ssu2:alice_init(
            maps:get(static_key, Remote),
            maps:get(intro_key, Remote),
            maps:get(static_priv, maps:get(local, Config)),
            maps:get(static_pub, maps:get(local, Config))
        ),
    Listener = maps:get(listener, Config),
    true = ets:insert(i2p_ssu2_sessions, {SrcConnId, self()}),
    erlang:monitor(process, Listener),
    {ok, Endpoint} =
        endpoint(maps:get(host, Remote), maps:get(port, Remote)),
    gen_server:cast(Listener, {register_pending, self(), Endpoint}),
    State =
        #{
            hs => State0,
            src_conn_id => SrcConnId,
            dst_conn_id => DstConnId,
            listener => Listener,
            endpoint => Endpoint
        },
    {State1, SRPacket} = new_session_request(State, maps:get(token, Config, 0)),
    Timer = arm_timer(),
    {ok, State1#{
        config => Config,
        phase => session_request,
        sr_packet => SRPacket,
        timer_ref => Timer,
        resends => 0,
        pkt_out => 0,
        seen_in => i2p_ssu2_recv:new()
    }};
%% Bob: consume the listener's first SessionRequest immediately.
init(Config = #{role := bob}) ->
    #{
        first_packet := SRPacket,
        endpoint := Endpoint,
        local := Local,
        listener := Listener
    } =
        Config,
    State0 =
        i2p_ssu2:bob_init(
            maps:get(static_priv, Local),
            maps:get(static_pub, Local),
            maps:get(intro_key, Local)
        ),
    Res = i2p_ssu2:receive_session_request(State0, SRPacket),
    case Res of
        {ok, SRInfo, State1} ->
            Token = maps:get(token, SRInfo),
            case i2p_ssu2:token_valid(Token) of
                true ->
                    %% Bob is addressed by the Destination Connection ID Alice
                    %% chose for him, which lands in our dst_conn_id slot.
                    true =
                        ets:insert(
                            i2p_ssu2_sessions,
                            {maps:get(dst_conn_id, State1), self()}
                        ),
                    erlang:monitor(process, Listener),
                    case answer_session_created(State1, Listener, Endpoint) of
                        {ok, HS2, SCPacket} ->
                            {ok, #{
                                hs => HS2,
                                config => Config,
                                phase => confirmed_wait,
                                fragments => [],
                                endpoint => Endpoint,
                                listener => Listener,
                                sr_info => SRInfo,
                                last_packet => SCPacket,
                                timer_phase => created_sent,
                                resends => 0,
                                pkt_out => 0,
                                seen_in => i2p_ssu2_recv:new()
                            }}
                    end;
                false ->
                    %% Token not granted (or expired): reject with a Retry that
                    %% grants a fresh one. The requester's existing Retry path
                    %% (phase `session_request`) re-sends the SessionRequest
                    %% carrying it. A token of 0 (direct dial) lands here too.
                    NewToken = i2p_ssu2:grant_token(),
                    Bik = maps:get(bik, State0),
                    RetryBlocks = [
                        {datetime, unix_now()},
                        {address, element(2, Endpoint), ip_bin(element(1, Endpoint))}
                    ],
                    {ok, RetryPacket} = i2p_ssu2:encode_retry(
                        Bik,
                        rand32(),
                        maps:get(src_conn_id, State1),
                        maps:get(dst_conn_id, State1),
                        NewToken,
                        RetryBlocks
                    ),
                    i2p_ssu2_listener:send(Listener, RetryPacket, Endpoint),
                    ignore
            end;
        error ->
            exit({protocol_error, session_request})
    end.

handle_call(_Other, _From, State) ->
    {noreply, State}.

handle_cast({i2np, Type, MsgId, Body}, State = #{phase := established}) ->
    {noreply, send_blocks([{i2np, Type, MsgId, unix_now(), Body}], State)};
handle_cast({peertest, Block}, State = #{phase := established}) ->
    {noreply, send_blocks([Block], State)};
handle_cast({router_info, Flag, RIData}, State = #{phase := established}) ->
    {noreply, send_blocks([{router_info, Flag, RIData}], State)};
handle_cast({relay, Block}, State = #{phase := established}) ->
    {noreply, send_blocks([Block], State)};
handle_cast(
    {initiate_peertest, BobHash, Port, Ip},
    State = #{phase := established, pending_test := undefined}
) ->
    {noreply, do_initiate_peertest(BobHash, Port, Ip, State)};
handle_cast(
    {initiate_peertest, _BobHash, _Port, _Ip},
    State = #{phase := established, pending_test := Pending}
) when Pending =/= undefined ->
    %% A peer test is already in flight; a second initiation is silently
    %% ignored until the outstanding one resolves.
    {noreply, State};
handle_cast({terminate, Reason}, State = #{phase := established}) ->
    %% Termination is sent untracked: it is the last thing this process
    %% does, so it cannot be retransmitted, and it must not be queued
    %% behind a full congestion window (which would drop it on the floor).
    _ = send_packet([{termination, 0, Reason, <<>>}], State, false),
    {stop, normal, State};
handle_cast({set_owner, Owner}, State) ->
    Config = maps:get(config, State),
    {noreply, State#{config := Config#{owner := Owner}}};
handle_cast(_Other, State) ->
    {noreply, State}.

handle_info({ssu2_packet, Packet}, State) ->
    Phase = maps:get(phase, State, undefined),
    i2p_log:debug({ssu2_packet, byte_size(Packet), Phase}, role(State)),
    try
        {noreply, on_packet(Packet, State)}
    catch
        exit:{protocol_error, Reason} ->
            %% A peer fault is a warning and a clean close, not a crash report.
            logger:warning("SSU2 peer fault, closing session: ~p", [Reason]),
            {stop, {shutdown, {peer_fault, Reason}}, State};
        Class:Reason:Stack ->
            logger:warning("SSU2 unexpected fault on peer input: ~p:~p~n~p", [
                Class, Reason, lists:sublist(Stack, 3)
            ]),
            {stop, {shutdown, {peer_fault, {Class, Reason}}}, State}
    end;
handle_info(retransmit, State = #{phase := established}) ->
    %% Stale handshake timer after establishment: ignore.
    {noreply, State};
handle_info(data_resend, State = #{phase := established}) ->
    %% Data-phase loss recovery: resend every packet that has gone
    %% unacknowledged for `data_resend_ms` under fresh packet numbers.
    {noreply, resend_unacked(State)};
handle_info(data_resend, State) ->
    %% Defensive: a data-resend timer must not outlive the established phase.
    {noreply, State};
handle_info(peertest_judge, State = #{pending_test := Pending}) when Pending =/= undefined ->
    {noreply, judge_peertest(State)};
handle_info(peertest_judge, State) ->
    {noreply, State};
handle_info({peertest_msg4_timeout, Nonce}, State = #{pending_test := Pending}) when
    Pending =/= undefined
->
    case Pending of
        #{nonce := Nonce, seen4 := false} = PT ->
            {noreply, handle_peertest_msg4_timeout(Nonce, PT, State)};
        _ ->
            {noreply, State}
    end;
handle_info({peertest_msg4_timeout, _Nonce}, State) ->
    {noreply, State};
handle_info(keepalive, State = #{phase := established}) ->
    State1 = send_keepalive(State),
    {noreply, arm_keepalive_timer(State1)};
handle_info(idle_timeout, State = #{phase := established}) ->
    {stop, {idle_timeout, no_activity}, State};
handle_info(retransmit, State = #{resends := N}) ->
    case N >= handshake_max_resends() of
        true ->
            Phase = maps:get(timer_phase, State, established),
            %% Routine on a live network: a peer that never answered is not a
            %% crash. Count and log it here, then stop with a `shutdown` reason
            %% so the temporary child leaves no crash report or supervisor
            %% report behind. The phase rides along in the reason for the peer
            %% manager's `ssu2_dial_parked` event.
            ok = i2p_counters:add(ssu2_handshake_timeout, 1),
            i2p_log:debug(
                ssu2_handshake_timeout,
                #{
                    peer => peer_hash(State),
                    phase => Phase,
                    endpoint => maps:get(endpoint, State, undefined)
                }
            ),
            {stop, {shutdown, {handshake_timeout, Phase}}, State};
        false ->
            case maps:get(last_packet, State, undefined) of
                undefined ->
                    {noreply, State};
                Pkt ->
                    i2p_ssu2_listener:send(
                        maps:get(listener, State),
                        Pkt,
                        maps:get(endpoint, State)
                    ),
                    Timer = arm_timer(),
                    {noreply, State#{resends => N + 1, timer_ref => Timer}}
            end
    end;
%% The redirect session (spawned after Charlie's RelayResponse) established:
%% the requester leg reports it to its caller, who adopts it and terminates
%% this Bob leg.
handle_info(
    {ssu2_ready, RedirectPid, Keys, _RemoteRI},
    State = #{redirect_pid := RedirectPid}
) ->
    Owner = maps:get(owner, maps:get(config, State)),
    i2p_log:debug({relay, redirect_ready, pid, RedirectPid}, role(State)),
    _ = Owner ! {i2p_ssu2_redirect, self(), RedirectPid, Keys},
    {noreply, State};
%% The redirect session died before establishing: the relay served nothing; end
%% this leg with the redirect's reason so the caller falls back.
handle_info(
    {'DOWN', _Ref, process, RedirectPid, Reason},
    State = #{redirect_pid := RedirectPid}
) ->
    i2p_log:debug({relay, redirect_down, pid, RedirectPid, reason, Reason}, role(State)),
    {stop, {redirect_failed, Reason}, State};
handle_info(
    {'DOWN', _Ref, process, Listener, _},
    State =
        #{listener := Listener}
) ->
    exit(listener_down),
    {stop, shutdown, State};
handle_info(_Other, State) ->
    {noreply, State}.

terminate(_Reason, State) ->
    _ = i2p_ssu2_sup:remove_metrics(self()),
    cancel_timer_field(keepalive_ref, State),
    cancel_timer_field(idle_ref, State),
    cancel_timer_field(data_resend_ref, State),
    %% Drop the relay-nonce routing row if the leg dies mid-relay; on success
    %% `clear_relay_nonce` already removed it and the redirect is owned here.
    case maps:get(relay_pending, State, undefined) of
        #{nonce := Nonce} ->
            _ = ets:delete(i2p_ssu2_sessions, i2p_relay:dst_conn_id(Nonce));
        _ ->
            ok
    end,
    %% The one-shot intro-key hand-off is consumed on reply. If this Charlie
    %% session dies before Alice's message 6 arrives, drop the entry here so a
    %% firewalled peer cannot leave one row per test behind.
    case maps:get(peertest_intro_nonce, State, undefined) of
        undefined ->
            ok;
        IntroNonce ->
            _ = ets:delete(i2p_ssu2_peertest_intros, IntroNonce),
            ok
    end,
    ok.

%% ------------------------------------------------------------------
%% Inbound datagram dispatch

on_packet(Packet, State = #{phase := session_request}) ->
    Bik = bik(State),
    case i2p_ssu2:decode_retry(Bik, Packet) of
        {ok, #{token := Token}} when Token =/= 0 ->
            %% Retry granted: fresh SessionRequest carrying the token.
            {State1, SRPacket} = new_session_request(State, Token),
            resend_now(State1#{sr_packet => SRPacket}),
            State1#{timer_ref => arm_timer()};
        {ok, #{token := 0} = Retry} ->
            retry_rejected(Retry, State);
        _Other ->
            %% Not a Retry: keep waiting for the SessionCreated.
            maybe_created(Packet, State)
    end;
on_packet(Packet, State = #{phase := session_created_wait}) ->
    maybe_created(Packet, State);
on_packet(Packet, State = #{phase := confirmed_wait}) ->
    %% A retransmitted SessionRequest for THIS session (same connection IDs)
    %% means the SessionCreated we already sent was lost in transit. Per SSU2
    %% the responder re-answers a duplicate SessionRequest by resending the
    %% SessionCreated, so the dial recovers within one retransmit interval
    %% instead of stranding until the budget expires. It also must NOT enter
    %% the SessionConfirmed fragment buffer below: one stray SessionRequest
    %% there would poison reassembly permanently.
    Bik = bik(State),
    case i2p_ssu2:open_long(Packet, Bik, Bik) of
        {ok, <<_:64, _Num:32, ?TYPE_SESSION_REQUEST:8, 2:8, 2:8, _:8, _:64, _/binary>>} ->
            i2p_log:debug({reanswer_created, byte_size(Packet)}, role(State)),
            resend_now(State),
            State;
        _ ->
            Fragments = [Packet | maps:get(fragments, State)],
            i2p_log:debug({fragment_buffer, byte_size(Packet), length(Fragments)}, role(State)),
            case i2p_ssu2:receive_session_confirmed(hs(State), Fragments) of
                {ok, Info, HS1} ->
                    establish(HS1, Info, State#{fragments => Fragments});
                error ->
                    %% Keep buffering until every fragment has arrived.
                    maps:put(fragments, Fragments, State)
            end
    end;
on_packet(Packet, State = #{phase := established}) ->
    State1 = refresh_idle(State),
    case peek_peertest(Packet, State1) of
        true ->
            %% An out-of-session PeerTest is only legitimate as a reply on an
            %% outstanding test. If the peek claimed one but the handler did not
            %% consume the datagram (no matching nonce), it was actually an
            %% in-session Data packet the listener mis-routed; do not drop it.
            case out_of_session_peertest(Packet, State1) of
                State1 -> data_packet(Packet, State1);
                State2 -> State2
            end;
        false ->
            case peek_holepunch(Packet, State1) of
                true ->
                    %% An out-of-session HolePunch (type 11) to a relayed-out
                    %% connection ID: Charlie pre-opening a path for our
                    %% redirect dial. Only honoured while a relay is pending —
                    %% the long-header mask can coincide with a Data packet
                    %% otherwise.
                    holepunch(Packet, State1);
                false ->
                    data_packet(Packet, State1)
            end
    end.

%% A Retry granting no token is a refusal: the responder will never create the
%% session, and its Termination block names why (19 is "connection limits
%% reached"). This used to fall through to `maybe_created/2`, whose
%% SessionCreated decoder opened the Retry under the wrong keys and exited
%% `{protocol_error, created_decode}` - a routine refusal reported as a
%% protocol violation, with the responder's reason discarded. `shutdown` so
%% the temporary child leaves no crash report; `m:i2p_peer` unwraps the reason
%% into its `ssu2_dial_parked` event.
-spec retry_rejected(map(), map()) -> no_return().
retry_rejected(Retry, State) ->
    Reason =
        case lists:keyfind(termination, 1, maps:get(blocks, Retry, [])) of
            {termination, _Valid, TerminationReason, _Addl} -> TerminationReason;
            false -> undefined
        end,
    i2p_log:debug(
        {ssu2, retry_rejected, Reason},
        #{endpoint => maps:get(endpoint, State, undefined)}
    ),
    exit({shutdown, {retry_rejected, Reason}}).

%% Peek whether an inbound datagram to an established session is an
%% out-of-session PeerTest (long header, type 7) rather than a Data packet.
%% The listener routes both to this session keyed on the connection ID; only
%% the type-7 messages are PeerTest. `open_long` de-obfuscates the header so
%% the type byte at offset 12 is readable. A short-header Data packet has no
%% long-header mask: opening it with our intro key yields garbage, which can
%% coincidentally match `?TYPE_PEER_TEST`; such a datagram must still be
%% handled as Data, so type-7 peeking is only honoured while a test is
%% outstanding and the handler must consume the datagram to count as one.
peek_peertest(Packet, State = #{pending_test := Pending}) when Pending =/= undefined ->
    own_type7(Packet, State);
peek_peertest(Packet, State) ->
    case own_type7(Packet, State) of
        true -> i2p_log:debug({peek_gated_pending_undefined}, role(State));
        false -> ok
    end,
    false.

own_type7(Packet, State) ->
    OwnIntro = maps:get(intro_key, State),
    case i2p_ssu2:open_long(Packet, OwnIntro, OwnIntro) of
        {ok, <<_Dst:64/big-unsigned-integer, _Num:32, ?TYPE_PEER_TEST:8, _/binary>>} -> true;
        _ -> false
    end.

%% Peek whether an inbound datagram to an established session is an
%% out-of-session HolePunch (long header, type 11) rather than a Data packet.
%% Like the peer-test peek, a short-header Data packet can coincidentally
%% de-obfuscate to type 11, so the peek is only honoured while a relay is
%% pending.
peek_holepunch(Packet, State = #{relay_pending := Pending}) when Pending =/= undefined ->
    own_type11(Packet, State);
peek_holepunch(Packet, State) ->
    case own_type11(Packet, State) of
        true -> i2p_log:debug({peek_gated_holepunch_pending_undefined}, role(State));
        false -> ok
    end,
    false.

own_type11(Packet, State) ->
    OwnIntro = maps:get(intro_key, State),
    case i2p_ssu2:open_long(Packet, OwnIntro, OwnIntro) of
        {ok, <<_Dst:64/big-unsigned-integer, _Num:32, ?TYPE_HOLE_PUNCH:8, _/binary>>} -> true;
        _ -> false
    end.

%% Handle an inbound out-of-session HolePunch (type 11) for the pending
%% relay: Charlie (the tagged peer) pre-opening a path to our asserted
%% endpoint so the redirect dial lands. Decoded with our own intro key and
%% surfaced to the owner so the relay flow is observable; it carries the
%% RelayResponse Charlie signed for us (block 8) in its payload.
holepunch(Packet, State) ->
    OwnIntro = maps:get(intro_key, State),
    case i2p_ssu2:decode_holepunch(OwnIntro, Packet) of
        {ok, Info} ->
            i2p_log:debug({holepunch, received}, role(State)),
            Owner = maps:get(owner, maps:get(config, State)),
            _ = Owner ! {holepunch, self(), Info},
            State;
        error ->
            i2p_log:debug(holepunch_decode_error, role(State)),
            State
    end.

%% Handle an inbound out-of-session PeerTest message (5 or 7, Charlie->Alice)
%% for one of our initiated tests. The message is encrypted under our intro
%% key and routed here by the nonce-derived connection ID. Match the echoed
%% nonce against the outstanding test and feed the result state machine.
out_of_session_peertest(Packet, State = #{pending_test := Pending}) when Pending =/= undefined ->
    OwnIntro = maps:get(intro_key, State),
    case i2p_ssu2:decode_peertest(OwnIntro, Packet) of
        {ok, #{blocks := Blocks}} ->
            case lists:keyfind(peertest, 1, Blocks) of
                {peertest, 5, _Code, _Flags, _Hash, _Ver, Nonce, _Ts, _Port, _Ip, _Sig} ->
                    i2p_log:debug({oos, 5}, role(State)),
                    maybe_seen5(Nonce, State);
                {peertest, 7, _Code, _Flags, _Hash, _Ver, Nonce, _Ts, _Port, _Ip, _Sig} ->
                    i2p_log:debug({oos, 7}, role(State)),
                    maybe_seen7(Nonce, Blocks, State);
                _Other ->
                    State
            end;
        error ->
            i2p_log:debug(oos_decode_error, role(State)),
            State
    end;
out_of_session_peertest(_Packet, State) ->
    State.

%% Mark the out-of-session message 5 as received for the matching test. When
%% the nonce does not match an outstanding test the datagram is ignored.
%% Message 5 is Charlie proving he can reach us directly, so its arrival alone
%% already resolves the test to `reachable`; the judge is still held for a short
%% observation window rather than run immediately, because message 4 (Charlie's
%% report, commonly arriving after message 5) has not necessarily been accepted
%% yet, and message 6/7 may follow it. Message 7 carries Charlie's view of our
%% endpoint, which is the only evidence external-address discovery has.
maybe_seen5(Nonce, #{pending_test := #{nonce := Nonce} = PT} = State) ->
    State1 = State#{pending_test => PT#{seen5 => true}},
    arm_judge_timer(State1, peertest_observe_ms());
maybe_seen5(_Nonce, State) ->
    State.

%% Mark the out-of-session message 7 as received for the matching test and keep
%% its Address block: it reports our endpoint as Charlie sees it, which is the
%% externally mapped address or port we cannot learn from our own socket. A
%% retransmitted message 7 carries the same value, so overwriting is harmless.
maybe_seen7(Nonce, Blocks, #{pending_test := #{nonce := Nonce} = PT} = State) ->
    _ = i2p_counters:add(peertest_msg7_received, 1),
    i2p_log:debug({peertest, msg7_received, Nonce}, role(State)),
    AddrType = maps:get(addr_type, PT, ipv4),
    PT1 = PT#{seen7 => true},
    PT2 =
        case i2p_peertest:observed_address(Blocks, AddrType) of
            {ok, Ip, Port} -> PT1#{observed => {Ip, Port}};
            none -> PT1
        end,
    State#{pending_test => PT2};
maybe_seen7(_Nonce, _Blocks, State) ->
    State.

%% Alice: SessionCreated arrived.
maybe_created(Packet, State) ->
    case i2p_ssu2:receive_session_created(hs(State), Packet) of
        {ok, _CreatedInfo, HS1} ->
            RIData = maps:get(ri_block, maps:get(config, State)),
            MaxPkt = 1472,
            {ok, SCPackets, Keys, HS2} =
                i2p_ssu2:create_session_confirmed(
                    HS1,
                    [{router_info, 0, RIData}],
                    MaxPkt
                ),
            send_all(SCPackets, State),
            become_established(HS2, Keys, State#{
                last_packet => lists:last(SCPackets),
                last_packet_kind => confirmed,
                resends => 0,
                timer_ref => arm_timer()
            });
        {error, Stage} ->
            log_created_decode(Stage, Packet, State),
            exit({protocol_error, created_decode})
    end.

%% A SessionCreated that will not decode exits the session with one generic
%% reason, and without a capture that is indistinguishable from a malformed
%% datagram, a peer mid-upgrade, or a key-derivation mismatch. The stage names
%% which step disagreed and the packet is the capture that makes it
%% reproducible offline. Debug like every wire frame: one line per failed
%% handshake, off at the shipped level.
log_created_decode(Stage, Packet, State) ->
    i2p_log:debug(
        {ssu2, created_decode, stage_name(Stage)},
        fun() ->
            Remote = maps:get(remote, maps:get(config, State), #{}),
            #{
                stage => Stage,
                remote => Remote,
                packet => base64:encode(Packet)
            }
        end
    ).

%% The header detail is a binary, which a label may be but should not be.
stage_name({header, _Header}) -> header;
stage_name(Stage) -> Stage.

%% Bob: full SessionConfirmed assembled; verify RI against Alice's key.
establish(HS1, Info, State) ->
    Apk = maps:get(static_key, Info),
    [{router_info, _Flag, RIData} | _] = maps:get(blocks, Info),
    case i2p_router_info:decode(RIData) of
        {ok, RI} ->
            Identity = i2p_router_info:identity(RI),
            PeerIntro =
                case i2p_router_info:ssu2_address_options(RI) of
                    {ok, Opts} -> maps:get(intro_key, Opts);
                    error -> undefined
                end,
            establish_key(
                HS1,
                Info,
                maps:get(crypto_key, Identity),
                Apk,
                State#{peer_intro => PeerIntro, remote_ri => RI}
            );
        {error, _Reason} ->
            exit({protocol_error, router_info})
    end.

establish_key(HS1, Info, Apk, Apk, State) ->
    Keys = maps:get(keys, Info),
    %% Established first so the ACK below can use the data keys.
    State1 = become_established(HS1, Keys, State#{resends => 0}),
    ack_packet_zero(Keys, State1);
establish_key(_HS1, _Info, _FromRI, _Apk, _State) ->
    exit({protocol_error, static_key_mismatch}).

become_established(HS, Keys, State) ->
    case maps:get(relay_role, maps:get(config, State), undefined) of
        requester ->
            %% The introducer (Bob) leg of an indirect dial: the callers owns
            %% the requester flow, not a session they can mark ready, so no
            %% `ssu2_ready` reaches the owner here — the redirect session
            %% (spawned after Charlie's RelayResponse) is signalled instead.
            begin_relay(become_established_common(HS, Keys, State));
        _ ->
            Owner = maps:get(owner, maps:get(config, State)),
            RemoteRI = maps:get(remote_ri, State, undefined),
            _ = Owner ! {ssu2_ready, self(), Keys, RemoteRI},
            become_established_common(HS, Keys, State)
    end.

become_established_common(HS, Keys, State) ->
    OrgConfig = maps:get(config, State),
    Local = maps:get(local, OrgConfig),
    OwnIntro = maps:get(intro_key, Local),
    %% **The requester leg keeps the whole `local` map, and that is the same
    %% exception as `ri_block` below for the same reason.** `spawn_redirect/4`
    %% copies this config into the session it starts, and *that* session is an
    %% Alice too: its `init/1` reads `static_priv` and `static_pub` out of
    %% `local` to run its own `alice_init/4`. Reducing `local` here leaves the
    %% redirect with an introduction key and no keypair, and it dies in `init/1`
    %% on `{badkey, static_priv}` -- at admission, before a byte reaches the
    %% wire, so nothing on the relay path is even wrong yet. #98GAVQK found it.
    RetainedLocal =
        case maps:get(relay_role, OrgConfig, undefined) of
            requester ->
                Local;
            _ ->
                #{
                    intro_key => OwnIntro,
                    sign_seed => maps:get(sign_seed, Local, undefined)
                }
        end,
    ReducedConfig = OrgConfig#{local => RetainedLocal},
    %% **Our own encoded RouterInfo goes the same way as the peer's.** `ri_block`
    %% is read exactly once, by `maybe_created/2`, to build the RouterInfo block
    %% in our own SessionConfirmed -- which is what established means it is done.
    %% Past that point it is ~1.4 KB per session of our own RouterInfo that no
    %% data-phase code will ever look at, and it scales with
    %% `max_ssu2_sessions` exactly as the peer's did.
    %%
    %% **Except on the requester leg of an indirect dial.** Not because anything
    %% here reads it: `spawn_redirect/4` copies this config into the session it
    %% starts, and *that* session is an Alice too, so it runs its own
    %% `maybe_created/2` and needs `ri_block` for its own SessionConfirmed.
    %% Clearing it here would leave the redirect with nothing to send and fail
    %% it at handshake rather than at anything to do with the relay.
    RetainedConfig =
        case maps:get(relay_role, OrgConfig, undefined) of
            requester -> ReducedConfig;
            _ -> ReducedConfig#{ri_block => undefined}
        end,
    %% Charlie's in-session reply (message 3) signs over the tested peer's
    %% identity hash, so the hash has to survive establishment even though the
    %% RouterInfo it is derived from does not. Derived here, while
    %% `remote_ri` still holds it -- `peer_hash/1` below reads this field, and
    %% dropping `remote_ri` without it is what made every Charlie signature
    %% cover `<<0:256>>`.
    PeerHash = peer_hash(State),
    case maps:get(timer_ref, State, undefined) of
        undefined ->
            ok;
        Ref ->
            _ = erlang:cancel_timer(Ref),
            ok
    end,
    State1 =
        State#{
            phase => established,
            hs => HS,
            keys => Keys,
            timer_phase => established,
            last_packet => undefined,
            resends => 0,
            out_pkts => #{},
            reassembly => #{},
            pending_test => undefined,
            pt_target => undefined,
            cwnd => 4 * ?MTU,
            ssthresh => 65535,
            send_queue => queue:new(),
            retransmitting => false,
            rtt_initialized => false,
            srtt_ms => 0,
            rttvar_ms => 0,
            rtt_ms => 0,
            rtt => 0,
            srtt => 0,
            %% The steady-state data path reads the introduction key from this
            %% field rather than descending through config/local per packet.
            intro_key => OwnIntro,
            %% The retained configuration is what a data-phase session needs:
            %% no RouterInfo and no static material. See the retained-local
            %% note above.
            config => RetainedConfig,
            %% The handshake's inbound reassembly buffer. It only ever holds
            %% SessionConfirmed fragments, and by here they have all been
            %% consumed, so leaving it resident would keep the last fragment's
            %% payload alive for the whole session. It was also the one field
            %% this transition forgot, which is why a session's heap depended on
            %% what the handshake happened to leave behind rather than on its
            %% data phase.
            fragments => [],
            sr_info => undefined,
            %% Charlie's in-session peer-test role is the one thing in a
            %% data-phase session that still needs something derived from the
            %% peer's identity, and this 32-byte hash is all of it.
            peer_hash => PeerHash,
            %% `remote_ri` was only needed to hand Alice's RouterInfo to the
            %% owner on establishment; keeping it in the session would mirror
            %% the very retention this transition exists to drop (NTCP2 hands
            %% `RemoteRI` over and then holds none). `peer_intro` (the Bob
            %% side's need) is a derived key and stays, and `peer_hash` above
            %% is the one hash derived from the RouterInfo before it went.
            remote_ri => undefined
        },
    State2 = arm_keepalive_timer(arm_idle_timer(State1)),
    _ = i2p_ssu2_sup:update_metrics(self(), 0, false, 4 * ?MTU, established),
    case role(State2) of
        %% Alice's SessionConfirmed already consumed packet zero; her first
        %% Data packet must be numbered one (spec: Alice 0 = Session
        %% Confirmed, Bob 0 = ACK of it).
        alice -> State2#{pkt_out => 1};
        bob -> State2
    end.

%% ------------------------------------------------------------------
%% Data phase

data_packet(Packet, State = #{keys := Keys}) ->
    RecvDir =
        case role(State) of
            alice -> ba;
            bob -> ab
        end,
    OwnIntro = maps:get(intro_key, State),
    case i2p_ssu2:decode_data(Keys, RecvDir, OwnIntro, Packet) of
        {ok, #{pkt_num := Num, immediate_ack := ImmediateAck, blocks := Blocks}} ->
            on_data(Num, Blocks, ImmediateAck, RecvDir, State);
        error ->
            i2p_log:debug({recv, RecvDir, decode_error}, role(State)),
            State
    end.

%% Classify an inbound Data packet number against the receive window, then
%% deliver its blocks. The three outcomes differ only in what happens to the
%% window and to the telemetry -- the blocks are delivered either way, because
%% an out-of-window packet is still a real, authenticated packet carrying data
%% this router has not processed, and dropping it would lose traffic to save
%% bookkeeping. Block handling is idempotent by message identity, so delivering
%% a duplicate we could not recognise costs work rather than correctness.
on_data(Num, Blocks, ImmediateAck, RecvDir, State = #{seen_in := SeenIn}) ->
    case i2p_ssu2_recv:add(Num, SeenIn, ?MAX_ACK_RANGES) of
        {new, SeenIn1} ->
            i2p_log:debug({recv, RecvDir, Num, new}, frame(State, Blocks)),
            deliver(Num, Blocks, ImmediateAck, State#{seen_in => SeenIn1});
        duplicate ->
            i2p_log:debug({recv, RecvDir, Num, duplicate}, role(State)),
            State;
        stale ->
            %% Too old to be nameable in any ACK we could send, so it cannot be
            %% recorded — see `m:i2p_ssu2_recv`. Counted rather than silently
            %% treated as new, because a peer doing this routinely is
            %% retransmitting numbers the spec says it must not reuse.
            i2p_counters:add(ssu2_stale_packets, 1),
            i2p_log:debug({recv, RecvDir, Num, out_of_window}, frame(State, Blocks)),
            deliver(Num, Blocks, ImmediateAck, State)
    end.

%% The context of a per-datagram frame, **as a fun** rather than as a term.
%%
%% `m:i2p_log:debug/2` calls it only when the level would record the frame, and at
%% the `notice` default that is never -- so this is the shape that keeps a frame
%% nobody is reading off the per-datagram path. Building the term at the call site
%% instead would walk the datagram's blocks on every datagram to produce a list that
%% is then discarded by the level, which is the whole cost the ticket names. See
%% #XZTYAVX.
%%
%% The block kinds moved from the label into here for the same reason. They are
%% what the datagram carried, not what happened to it, and a label carrying them
%% made the label a payload rather than a name -- which is also why the level
%% could not be checked before constructing it.
-spec frame(map(), [tuple() | atom()]) -> fun(() -> {atom(), [tuple() | atom()]}).
frame(State, Blocks) ->
    fun() -> {role(State), block_kinds(Blocks)} end.

%% One entry per block, for a frame that will be read by somebody at `debug`.
-spec block_kinds([tuple() | atom()]) -> [tuple() | atom()].
block_kinds(Blocks) ->
    [block_kind(B) || B <- Blocks].

deliver(Num, Blocks, ImmediateAck, State) ->
    State1 = maybe_observe_external_address(Blocks, State),
    State2 = handle_blocks(Blocks, State1),
    maybe_ack(Num, Blocks, ImmediateAck, State2).

block_kind({i2np, Type, _MsgId, _Exp, _Body}) ->
    {i2np, Type};
block_kind({first_fragment, _Type, _MsgId, _Exp, _Body}) ->
    fragment;
block_kind({follow_on_fragment, _FragNum, _IsLast, _MsgId, _Body}) ->
    fragment;
block_kind({peertest, N, _Code, _Flags, _Hash, _Ver, _Nonce, _Ts, _Port, _Ip, _Sig}) ->
    {peertest, N};
block_kind({relay_request, _Flag, Nonce, _Tag, _Ts, _Ver, _Port, _Ip, _Sig}) ->
    {relay_request, Nonce};
block_kind({relay_response, _Flag, Code, Nonce, _Ts, _Ver, _Port, _Ip, _Sig, _Token}) ->
    {relay_response, Code, Nonce};
block_kind({relay_intro, _Flag, _AliceHash, Nonce, _Tag, _Ts, _Ver, _Port, _Ip, _Sig}) ->
    {relay_intro, Nonce};
block_kind(relay_tag_request) ->
    relay_tag_request;
block_kind({relay_tag, Tag}) ->
    {relay_tag, Tag};
block_kind({router_info, Flag, _RIData}) ->
    {router_info, Flag};
block_kind({ack, _AT, _Acnt, _Ranges}) ->
    ack;
block_kind({path_challenge, _Data}) ->
    path_challenge;
block_kind({path_response, _Data}) ->
    path_response;
block_kind({congestion, _Flags}) ->
    congestion;
block_kind({termination, _Soon, _ConnId, _Reason}) ->
    termination;
block_kind(_) ->
    other.

peertest_msg_num({peertest, N, _Code, _Flags, _Hash, _Ver, _Nonce, _Ts, _Port, _Ip, _Sig}) ->
    N;
peertest_msg_num(_) ->
    0.

%% A packet is ack-eliciting when it carries blocks the peer needs to know
%% arrived: I2NP messages, fragments, peer-test and introducer-relay blocks
%% (7/8/9), router-info replies, or termination. Pure ACK/padding keepalive
%% blocks are not, so we never build a feedback loop of pure-ACK replies.
ack_eliciting(Blocks) ->
    lists:any(
        fun(B) ->
            case B of
                {i2np, _, _, _, _} -> true;
                {first_fragment, _, _, _, _} -> true;
                {follow_on_fragment, _, _, _, _} -> true;
                {termination, _, _, _} -> true;
                {peertest, _, _, _, _, _, _, _, _, _, _} -> true;
                {relay_request, _, _, _, _, _, _, _, _} -> true;
                {relay_response, _, _, _, _, _, _, _, _, _} -> true;
                {relay_intro, _, _, _, _, _, _, _, _, _} -> true;
                {router_info, _, _} -> true;
                _ -> false
            end
        end,
        Blocks
    ).

%% Timely ACK: sending an ACK block without delay for ack-eliciting packets
%% (or an explicit immediate-ack request), as one ACK-only Data packet in
%% response — the spec forbids more than one ACK-only packet per received
%% ack-eliciting packet. Every received packet feeds the ACK, so
%% non-ack-eliciting packets are acknowledged opportunistically too.
maybe_ack(_Num, Blocks, ImmediateAck, State) ->
    case ack_eliciting(Blocks) orelse ImmediateAck of
        true -> send_ack(State);
        false -> State
    end.

send_ack(State = #{seen_in := SeenIn}) ->
    AckBlock = i2p_ssu2:build_ack(SeenIn, ?MAX_ACK_RANGES),
    send_packet([AckBlock], State, false).

%% ------------------------------------------------------------------
%% Outbound: fragment oversized I2NP messages and send each block as one
%% Data packet, tracking ack-eliciting packets for NACK-driven
%% retransmission.
%% ------------------------------------------------------------------

%% Send data blocks (an I2NP message, typically) to the peer, fragmenting
%% any message that exceeds the per-packet budget and recording ack-eliciting
%% packets so a peer NACK (or a data resend) can retransmit them under fresh
%% packet numbers. Non-ack-eliciting blocks (path_response, path_challenge)
%% are never recorded: they are pure liveness exchanges and must not be
%% rescheduled by the data-resend timer.
send_blocks(Blocks0, State) ->
    Frags = expand_fragments(Blocks0, State),
    lists:foldl(
        fun(Block, St) -> send_packet([Block], St, ack_eliciting([Block])) end,
        State,
        Frags
    ).

%% Replace oversized whole-I2NP blocks with SSU2 fragment blocks; leave
%% everything else (small I2NP, ACK, termination) untouched.
expand_fragments(Blocks0, State) ->
    MaxBody = max_frag_body(State),
    lists:flatmap(
        fun
            ({i2np, Type, MsgId, ShortExp, Body}) when byte_size(Body) + 9 =< MaxBody ->
                [{i2np, Type, MsgId, ShortExp, Body}];
            ({i2np, Type, MsgId, ShortExp, Body}) ->
                i2p_ssu2:fragment_i2np(Type, MsgId, ShortExp, Body, MaxBody);
            (Other) ->
                [Other]
        end,
        Blocks0
    ).

max_frag_body(_State) ->
    ?MAX_FRAG_BODY.

%% Build, seal and send one Data datagram carrying `Blocks` using the next
%% outbound packet number. When `Track` is true the packet is recorded in
%% `out_pkts` so a peer NACK -- or the data-resend timer, if unacknowledged
%% for too long -- can retransmit it; ACK-only and pure-keepalive packets are
%% not tracked (per spec, pure ACKs are not retransmitted).
send_packet(Blocks, State = #{keys := Keys, pkt_out := Num}, Track) ->
    case Track of
        true ->
            Inflight = inflight_bytes(State),
            Cwnd = maps:get(cwnd, State, 4 * ?MTU),
            case Inflight > 0 andalso Inflight + ?MTU > Cwnd of
                true ->
                    %% Congested: queue rather than send. The packet keeps its
                    %% block list and is drained once the in-flight window opens.
                    Queue = maps:get(send_queue, State, queue:new()),
                    case queue:len(Queue) >= ?MAX_SEND_QUEUE of
                        true ->
                            %% Full queue: drop the oldest queued packet so the
                            %% newest (and least stale) one can be enqueued.
                            %% Announce and log at warning level rather than
                            %% silently discarding.
                            {_, Queue1} = queue:out(Queue),
                            logger:warning(
                                "~0p ~0p",
                                [send_queue_full, #{role => role(State)}],
                                #{label => send_queue_full, context => #{role => role(State)}}
                            ),
                            _ = i2p_events:notify({ssu2_send_queue_full, role(State)}),
                            State#{send_queue => queue:in(Blocks, Queue1)};
                        false ->
                            State#{send_queue => queue:in(Blocks, Queue)}
                    end;
                false ->
                    send_packet_now(Blocks, State, Keys, Num, Track)
            end;
        false ->
            send_packet_now(Blocks, State, Keys, Num, Track)
    end.

send_packet_now(Blocks, State = #{keys := Keys, pkt_out := Num}, _Keys, Num, Track) ->
    Dir =
        case role(State) of
            alice -> ab;
            bob -> ba
        end,
    RemoteIntro = remote_intro(State),
    Header = i2p_ssu2:short_header_data(dst_id(State), Num, 0),
    Payload = i2p_ssu2:ensure_min_payload(i2p_ssu2:encode_blocks(Blocks)),
    {KOwn, KH2Own} = dir_keys(Keys, Dir),
    {CT, MAC} = i2p_crypto:chacha20_poly1305_encrypt(
        KOwn,
        data_nonce(Num),
        Payload,
        Header
    ),
    Plain = <<Header/binary, CT/binary, MAC/binary>>,
    Datagram = seal_data(Plain, RemoteIntro, KH2Own),
    i2p_ssu2_listener:send(
        maps:get(listener, State),
        Datagram,
        maps:get(endpoint, State)
    ),
    i2p_log:debug({send, Num, Track}, frame(State, Blocks)),
    Out =
        case Track of
            true ->
                Retransmitted = maps:get(retransmitting, State, false),
                maps:put(
                    Num,
                    {Blocks, byte_size(Datagram), erlang:monotonic_time(millisecond),
                        Retransmitted},
                    maps:get(out_pkts, State)
                );
            false ->
                maps:get(out_pkts, State)
        end,
    State1 = maybe_arm_data_resend(State#{
        pkt_out => Num + 1,
        out_pkts => Out
    }),
    drain_send_queue(State1).

%% ------------------------------------------------------------------
%% Inbound: consume ACK blocks (drop ack'd, retransmit nack'd), reassemble
%% fragments into whole I2NP messages, and forward complete messages (and
%% termination) to the owner.
%% ------------------------------------------------------------------

handle_blocks(
    Blocks,
    State = #{relay_pending := Pending, phase := established}
) when
    Pending =/= undefined
->
    %% Requester waiting on Charlie's RelayResponse (block 8): absorb the ACK
    %% so the retransmission map drains (block 7 is ack-eliciting), then act
    %% on the response itself instead of forwarding it to the owner. Any other
    %% block still follows the default routing.
    State1 = handle_ack(Blocks, State),
    case lists:keyfind(relay_response, 1, Blocks) of
        false ->
            handle_termination(
                Blocks,
                handle_forward(Blocks, handle_keepalive(Blocks, State1))
            );
        Response ->
            requester_relay_response(Response, State1)
    end;
handle_blocks(Blocks, State) ->
    default_handle_blocks(Blocks, State).

default_handle_blocks(Blocks, State) ->
    handle_peertest(
        Blocks,
        handle_termination(
            Blocks, handle_ack(Blocks, handle_forward(Blocks, handle_keepalive(Blocks, State)))
        )
    ).

%% Data-phase keepalive: a peer's path_challenge (type 18) is answered with a
%% path_response (type 19) echoing the block data, and a peer's path_response is
%% merely a liveness signal — the session's last-recv refresh in
%% `f:refresh_idle/1` already re-arms the idle timer on any datagram, so nothing
%% else is needed. Neither block carries sidestate.
handle_keepalive(Blocks, State) ->
    case lists:keyfind(path_challenge, 1, Blocks) of
        {path_challenge, Data} ->
            send_blocks([{path_response, Data}], State);
        false ->
            State
    end.

%% The SSU2 PeerTest (transport-level reachability probe) carried as a block
%% (type 10) inside Data messages for messages 1-4 (see `m:i2p_peertest` and
%% `docs/protocol.md`). In-session responses and explicit Alice initiation are
%% implemented. On Bob's side, when a peer-test coordinator owns this session
%% the message-1 block is deferred to it, which forwards Alice's request to a
%% NetDb-selected Charlie session (or replies with the deterministic code-2
%% reject "no Charlie available" if none is reachable); without a coordinator
%% the same code-2 reject is returned directly. The dispatch keys off the
%% session's peer-test discriminator (`f:peertest_discriminator/2`): an
%% explicit peer-test role when the session carries one, otherwise the default
%% handshake-role-and-message inference.
handle_peertest(Blocks, State) ->
    Block = lists:keyfind(peertest, 1, Blocks),
    case {peertest_discriminator(Block, State), Block} of
        {bob, {peertest, 1, _Code, _Flags, _Hash, _Ver, Nonce, Ts, Port, Ip, _Sig}} ->
            %% We are the introducer (Bob) and Alice asked us to test her.
            %% When a peer-test coordinator (a separate process) owns this
            %% session, the block is left for it to route — it forwards Alice's
            %% request to a Charlie session, or replies with the deterministic
            %% reject itself if no Charlie is reachable. Without a coordinator,
            %% Charlie selection is not wired, so reply with the deterministic
            %% Bob-side reject "no Charlie available" (code 2).
            case is_coordinator_owned(State) of
                true ->
                    i2p_log:debug({pt_dispatch, bob, 1, defer_coordinator}, role(State)),
                    State;
                false ->
                    i2p_log:debug({pt_dispatch, bob, 1, reject}, role(State)),
                    reply_peertest_reject(Nonce, Ts, Port, Ip, State)
            end;
        {charlie, {peertest, 2, _Code, _Flags, AliceHash, _Ver, Nonce, Ts, Port, Ip, _Sig}} ->
            %% We are the tested peer (Charlie): Bob (our session peer) relayed
            %% Alice's request in-session. When we have Alice's SSU2 address
            %% (from her forwarded RouterInfo) we also send the out-of-session
            %% message 5 to her; then reply message 3 signed with our own key,
            %% echoing Alice's nonce/timestamp/port/IP.
            i2p_log:debug({pt_dispatch, charlie, 2, charlie_reply}, role(State)),
            %% Alice's RouterInfo is forwarded ahead of message 2, so her SSU2
            %% intro key is available here. Hand it to the out-of-session
            %% responder keyed by the test nonce: message 7 goes back to Alice
            %% and must be encrypted under *her* intro key, not ours.
            State1 = cache_peertest_intro(Nonce, State),
            State2 = send_charlie_msg5(Nonce, Ts, Port, Ip, State1),
            charlie_reply(AliceHash, Nonce, Ts, Port, Ip, State2);
        {alice, {peertest, 4, Code, _Flags, _Hash, _Ver, Nonce, _Ts, _Port, Ip, _Sig}} ->
            %% We are the test target (Alice) and the introducer relayed a
            %% message 4 back in-session: either a reject or Charlie's response.
            %% The gate is the outstanding test, not the explicit role tag: a
            %% test this session originated (the nonce matches) takes the full
            %% flow, so the driver's tests run on any session regardless of how
            %% it was tagged at connect time. A message 4 with no matching
            %% test is ignored — a stale or forged block can neither conclude a
            %% test nor emit a spurious result.
            case maps:get(pending_test, State, undefined) of
                #{nonce := Nonce} ->
                    _ = i2p_counters:add(peertest_msg4_handled, 1),
                    case i2p_peertest:is_reject(Code) of
                        true ->
                            i2p_log:debug({pt_dispatch, alice, 4, reject_concluded}, role(State)),
                            conclude_peertest_reject(Nonce, State);
                        false ->
                            %% Message 4 accepted: Charlie is reachable.
                            %% Record it and trigger the out-of-session
                            %% message 6 probe to Charlie's address when we
                            %% have his endpoint cached; otherwise
                            %% `forward_block` will do so when his
                            %% RouterInfo arrives.
                            i2p_log:debug({pt_dispatch, alice, 4, accepted}, role(State)),
                            maybe_seen4_accept(Nonce, Ip, State)
                    end;
                _ ->
                    i2p_log:debug({pt_dispatch, alice, 4, unmatched_ignored}, role(State)),
                    State
            end;
        _ ->
            i2p_log:debug(
                {pt_dispatch, peertest_discriminator(Block, State), peertest_msg_num(Block),
                    passthrough},
                role(State)
            ),
            State
    end.

%% Is this session owned by an external peer-test coordinator (a separate
%% process that routes peer-test blocks to a Charlie session)? When it is, the
%% session defers the deterministic message-1 reject to the coordinator.
is_coordinator_owned(State) ->
    maps:is_key(peer_test_coordinator, maps:get(config, State)).

%% Resolve an in-session message 4 reject against Alice's outstanding peer
%% test. The message must be a reject (`m:i2p_peertest:is_reject/1`) and its
%% nonce must match the one Alice chose when she initiated (message 1); only
%% then is the pending test concluded with the typed outcome (`unknown` with
%% reason `no_charlie_report` — a reject is the introducer chain failing before
%% Charlie's confirmation, not evidence about our own reachability) and
%% `pending_test` cleared. Unsolicited, mismatched, or non-reject message 4s
%% are ignored so a stale or forged block can neither conclude a test nor emit
%% a spurious result.
conclude_peertest_reject(Nonce, State) ->
    case maps:get(pending_test, State, undefined) of
        #{nonce := Nonce, addr_type := AddrType, judge_ref := JudgeRef} = PT ->
            cancel_judge_timer(JudgeRef),
            cancel_msg4_timer(maps:get(msg4_ref, PT, undefined)),
            Outcome = i2p_peertest:result(reject, false, false),
            i2p_events:notify({peertest_result, AddrType, Outcome}),
            State1 = clear_peertest(State),
            _ = unregister_peertest_conn_ids(Nonce),
            State1;
        _ ->
            State
    end.

%% An accepted in-session message 4 (Charlie reachable). Mark it seen, and as
%% soon as Charlie's out-of-session address is cached, probe him with message
%% 6 and start the settle timer after which the 4/5/7 result is judged.
maybe_seen4_accept(Nonce, Ip, State) ->
    case maps:get(pending_test, State, undefined) of
        #{nonce := Nonce} = PT ->
            cancel_msg4_timer(maps:get(msg4_ref, PT, undefined)),
            State1 = State#{pending_test => PT#{seen4 => true, addr_type => addr_type(Ip)}},
            %% The settle window arms on message 4's acceptance — the SSU2
            %% "wait several seconds after message 4" rule — not on message 6
            %% having been sent, so a Charlie RouterInfo that never arrives
            %% cannot leave the test pending forever with a second initiation
            %% silently ignored behind it. When message 5 already landed, the
            %% result is known and only the observation window remains.
            Delay =
                case maps:get(seen5, PT, false) of
                    true -> peertest_observe_ms();
                    false -> peertest_settle_ms()
                end,
            State2 = arm_judge_timer(State1, Delay),
            maybe_probe_charlie(State2);
        _ ->
            State
    end.

%% Send message 6 to Charlie once his out-of-session address is known. The
%% settle timer is already armed (`f:maybe_seen4_accept/3`); message 6 is the
%% reply that lets Charlie echo message 7, not the thing the judge waits on.
maybe_probe_charlie(State = #{pending_test := #{seen4 := true} = PT, pt_target := Target}) when
    Target =/= undefined
->
    case maps:is_key(sent6, PT) of
        true ->
            State;
        false ->
            State1 = send_msg6(Target, PT, State),
            State1#{pending_test := PT#{sent6 => true}}
    end;
maybe_probe_charlie(State) ->
    State.

%% Send the out-of-session Alice->Charlie message 6, addressed to Charlie's
%% address and encrypted under his intro key. The connection IDs are the
%% nonce-derived pair with dst/src swapped (message 6 is the reverse
%% direction of messages 5/7); the block re-asserts Alice's reachable
%% endpoint, as in the message-1 request. Signature is optional out-of-session.
send_msg6(Target, #{nonce := Nonce, aport := Port, aip := Ip}, State) ->
    Msg6 = i2p_peertest:block(6, 0, 0, <<>>, 2, Nonce, unix_now(), Port, Ip, <<>>),
    _ = i2p_counters:add(peertest_msg6_sent, 1),
    i2p_log:debug({peertest, msg6_sent, Nonce}, role(State)),
    send_out_of_session(Target, Nonce, Msg6, State).

%% Send an out-of-session (type 7) PeerTest message addressed to `Target`
%% (`#{host, port, intro_key}`) and encrypted under its intro key.
send_out_of_session(Target, Nonce, Block, State) ->
    Dst = i2p_peertest:src_conn_id(Nonce),
    Src = i2p_peertest:dst_conn_id(Nonce),
    Bik = maps:get(intro_key, Target),
    {ok, Packet} = i2p_ssu2:encode_peertest(Bik, 0, Dst, Src, [Block]),
    {ok, {IP, Port}} = endpoint(maps:get(host, Target), maps:get(port, Target)),
    i2p_ssu2_listener:send(maps:get(listener, State), Packet, {IP, Port}),
    State.

%% Arm the settle timer; when it fires the result is judged from whichever of
%% messages 4/5/7 have arrived (the SSU2 "wait several seconds after message
%% 4" rule).
arm_judge_timer(State = #{pending_test := #{judge_ref := OldRef} = PT}, DelayMs) ->
    case OldRef of
        undefined ->
            ok;
        _ ->
            _ = erlang:cancel_timer(OldRef),
            ok
    end,
    NewRef = erlang:send_after(DelayMs, self(), peertest_judge),
    State#{pending_test => PT#{judge_ref => NewRef}}.

cancel_judge_timer(undefined) ->
    ok;
cancel_judge_timer(Ref) ->
    _ = erlang:cancel_timer(Ref),
    ok.

cancel_msg4_timer(undefined) ->
    ok;
cancel_msg4_timer(Ref) ->
    _ = erlang:cancel_timer(Ref),
    ok.

%% Message-4 timeout: re-arm while the total budget remains and there is no
%% Charlie evidence, so congestion-delayed in-session blocks do not produce a
%% false `no_charlie_report`. The SSU2 spec covers messages 1-4 with data-phase
%% ACK/retransmission and sets no peer-test timeout; i2pd expires at 60 s wall
%% clock. We only conclude `no_charlie_report` once the total budget is spent
%% and no out-of-session evidence arrived.
handle_peertest_msg4_timeout(Nonce, PT, State) ->
    #{addr_type := AddrType, seen5 := S5, seen7 := S7} = PT,
    case S5 orelse S7 of
        true ->
            %% Charlie already reported out-of-session; judge from the real
            %% flags rather than claiming no_charlie_report. `result(accept,...)`
            %% is correct here: message 5/7 is Charlie's confirmation.
            cancel_judge_timer(maps:get(judge_ref, PT, undefined)),
            cancel_msg4_timer(maps:get(msg4_ref, PT, undefined)),
            Result = i2p_peertest:result(accept, S5, S7),
            logger:info("SSU2 peer test ~p: ~p (observed ~p, msg4 timeout)", [
                AddrType, Result, maps:get(observed, PT, undefined)
            ]),
            i2p_events:notify({peertest_result, AddrType, Result}),
            announce_external_address(AddrType, Result, PT),
            _ = unregister_peertest_conn_ids(Nonce),
            clear_peertest(State);
        false ->
            Now = erlang:monotonic_time(millisecond),
            Deadline = maps:get(msg4_deadline, PT, Now),
            Remaining = Deadline - Now,
            Msg1Pending = peertest_msg1_pending(Nonce, State),
            case Remaining =< 0 of
                true ->
                    case Msg1Pending of
                        true ->
                            %% The deadline passed while the in-session message 1
                            %% is still queued or unacked: the session is alive
                            %% here and the block is merely delayed, not absent.
                            %% The SSU2 spec delegates message 1-4 delivery to
                            %% the data-phase ACK and retransmission processes
                            %% and sets no peer-test timeout, so this is
                            %% idle-deferral progress: extend the deadline. The
                            %% genuinely-absent `no_charlie_report` conclusion
                            %% additionally requires the leg to have left the
                            %% data phase.
                            i2p_log:debug({peertest, msg4_timeout, Nonce, extend}, role(State)),
                            Ref = erlang:send_after(
                                peertest_msg4_timeout_ms(),
                                self(),
                                {peertest_msg4_timeout, Nonce}
                            ),
                            State#{
                                pending_test => PT#{
                                    msg4_ref => Ref,
                                    msg4_deadline => Now + peertest_msg4_total_ms()
                                }
                            };
                        false ->
                            i2p_log:debug({peertest, msg4_timeout, Nonce, expired}, role(State)),
                            logger:info("SSU2 peer test ~p: no_charlie_report", [AddrType]),
                            Outcome = i2p_peertest:result(reject, false, false),
                            i2p_events:notify({peertest_result, AddrType, Outcome}),
                            _ = unregister_peertest_conn_ids(Nonce),
                            clear_peertest(State)
                    end;
                false ->
                    i2p_log:debug(
                        {peertest, msg4_timeout, Nonce, rearm, Remaining, Msg1Pending},
                        role(State)
                    ),
                    Delay = min(peertest_msg4_timeout_ms(), Remaining),
                    Ref = erlang:send_after(Delay, self(), {peertest_msg4_timeout, Nonce}),
                    State#{pending_test => PT#{msg4_ref => Ref}}
            end
    end.

%% True when the in-session message 1 carrying `Nonce` is still queued or
%% unacknowledged in the data-phase transport. While it is pending, the absence
%% of message 4 is not evidence that Charlie never reported; it may be local
%% congestion or loss recovery still in progress.
peertest_msg1_pending(Nonce, #{send_queue := Queue, out_pkts := OutPkts}) ->
    peertest_msg1_in_queue(Nonce, Queue) orelse peertest_msg1_in_out_pkts(Nonce, OutPkts);
peertest_msg1_pending(_Nonce, _State) ->
    false.

peertest_msg1_in_queue(Nonce, Queue) ->
    lists:any(fun(Blocks) -> peertest_msg1_in_blocks(Nonce, Blocks) end, queue:to_list(Queue)).

peertest_msg1_in_out_pkts(Nonce, OutPkts) ->
    maps:fold(
        fun
            (_Num, {Blocks, _Size, _SentMs, _Retransmitted}, Acc) ->
                Acc orelse peertest_msg1_in_blocks(Nonce, Blocks);
            (_Num, _Val, Acc) ->
                Acc
        end,
        false,
        OutPkts
    ).

peertest_msg1_in_blocks(Nonce, Blocks) when is_list(Blocks) ->
    lists:any(
        fun
            ({peertest, 1, _Code, _Flags, _Hash, _Ver, N, _Ts, _Port, _Ip, _Sig}) -> N =:= Nonce;
            (_) -> false
        end,
        Blocks
    );
peertest_msg1_in_blocks(_Nonce, _Blocks) ->
    false.

%% Judge the completed test: resolve the 4/5/7 matrix, emit the result, and
%% release the test's state and nonce-derived connection IDs.
judge_peertest(State = #{pending_test := PT}) when is_map(PT) ->
    #{addr_type := AddrType, seen5 := S5, seen7 := S7, nonce := Nonce} = PT,
    cancel_msg4_timer(maps:get(msg4_ref, PT, undefined)),
    %% The judge only fires after an accepted message 4 (the settle timer is
    %% armed on `seen4`, and message 5's arrival short-circuits it), so the
    %% outcome is `accept` here; a reject concludes in
    %% `f:conclude_peertest_reject/2` instead.
    Result = i2p_peertest:result(accept, S5, S7),
    logger:info("SSU2 peer test ~p: ~p (observed ~p)", [
        AddrType, Result, maps:get(observed, PT, undefined)
    ]),
    i2p_events:notify({peertest_result, AddrType, Result}),
    announce_external_address(AddrType, Result, PT),
    _ = unregister_peertest_conn_ids(Nonce),
    clear_peertest(State).

%% Report Charlie's observed endpoint whenever a peer test completed far
%% enough to receive message 7. Message 7 carries Charlie's view of where our
%% message 6 arrived from, which is the externally mapped address and port; it
%% is the only source for that mapping, and without it a router behind NAT
%% cannot learn the public endpoint it must assert next. The observation is
%% forwarded to the peer manager, which applies the live-network publicness
%% gate and the operator's `published_host` pin, so an untrusted or private
%% mapping never reaches the published RouterInfo.
%%
%% A `reachable` conclusion means message 5 also arrived unsolicited, so the
%% mapping is one a new peer can dial without our having spoken first; an
%% `introducer_only` conclusion still carries the mapping, because message 6
%% was delivered and Charlie answered it, and the address is what the next test
%% must assert before it can become reachable at all (#BT0MPG9).
announce_external_address(AddrType, _Result, #{observed := {Ip, Port}}) ->
    logger:info("SSU2 external address discovered: ~p ~p:~p", [AddrType, Ip, Port]),
    i2p_events:notify({external_address, AddrType, {Ip, Port}});
announce_external_address(AddrType, Result, _PT) ->
    logger:info("SSU2 external address not discovered: ~p ~p", [AddrType, Result]),
    ok.

-doc """
Announce an external endpoint observed in an established session's Data blocks.

i2pd puts a type-13 Address block in its path-challenge and path-response
packets, naming the endpoint it sees for us. That arrives on an authenticated
Data packet, so it is evidence worth forwarding — but unlike a completed peer
test it does not prove a new peer can dial us. The event therefore names the
observing peer (or the session pid when no peer hash is known) so
`m:i2p_ssu2_reachability` can require independent witnesses. Repeated blocks
from one session are collapsed inside `external_address_observe_ms`.

Input: the decoded blocks of one authenticated Data packet and the session
state. Output: the state with its last-observation marker refreshed. The bus
notification is best-effort, as elsewhere in this module.
""".
-spec maybe_observe_external_address([i2p_ssu2:block()], map()) -> map().
maybe_observe_external_address(Blocks, State) ->
    case i2p_peertest:observed_endpoint(Blocks) of
        none ->
            State;
        {ok, AddrType, Ip, Port} ->
            Observation = {AddrType, Ip, Port},
            Now = erlang:monotonic_time(millisecond),
            ObserveMs = external_observe_ms(),
            case maps:get(external_observation, State, undefined) of
                #{endpoint := Observation, at := At} when
                    Now - At < ObserveMs
                ->
                    State;
                _ ->
                    Source = external_observation_source(State),
                    i2p_events:notify(
                        {observed_external_address, AddrType, {Ip, Port}, Source}
                    ),
                    State#{external_observation => #{endpoint => Observation, at => Now}}
            end
    end.

external_observation_source(State) ->
    case peer_hash(State) of
        Hash when is_binary(Hash), Hash =/= <<0:256>> -> Hash;
        _ -> self()
    end.

external_observe_ms() ->
    case application:get_env(i2per, external_address_observe_ms) of
        {ok, Ms} when is_integer(Ms), Ms >= 0 -> Ms;
        _ -> ?EXTERNAL_OBSERVE_MS
    end.

clear_peertest(State = #{pending_test := PT}) when is_map(PT) ->
    cancel_judge_timer(maps:get(judge_ref, PT, undefined)),
    cancel_msg4_timer(maps:get(msg4_ref, PT, undefined)),
    State#{pending_test => undefined};
clear_peertest(State) ->
    State#{pending_test => undefined}.

unregister_peertest_conn_ids(Nonce) ->
    _ = ets:delete(i2p_ssu2_sessions, i2p_peertest:dst_conn_id(Nonce)),
    _ = ets:delete(i2p_ssu2_peertest_intros, Nonce),
    ok.

reply_peertest_reject(Nonce, Ts, Port, Ip, State) ->
    Reject = i2p_peertest:block(4, 2, 0, <<0:256>>, 2, Nonce, Ts, Port, Ip, <<>>),
    send_blocks([Reject], State).

%% Charlie-side in-session reply (message 3) to a message 2 relay from Bob.
%% The signature covers `bhash` (Bob, our session peer) and `ahash` (Alice,
%% carried in the message 2 hash field); the block itself omits both hash
%% fields (message 3 carries none).
charlie_reply(AliceHash, Nonce, Ts, Port, Ip, State) ->
    Local = maps:get(local, maps:get(config, State)),
    BobHash = peer_hash(State),
    Reply = charlie_reply_block(AliceHash, Nonce, Ts, Port, Ip, Local, BobHash),
    send_blocks([Reply], State).

%% Build the signed message-3 block Charlie replies with. Exposed as a pure
%% function so it can be verified independently of a live session.
charlie_reply_block(AliceHash, Nonce, Ts, Port, Ip, Local, BobHash) ->
    Sig = i2p_peertest:sign(
        BobHash, AliceHash, 2, Nonce, Ts, Port, Ip, maps:get(sign_seed, Local)
    ),
    i2p_peertest:block(3, 0, 0, <<>>, 2, Nonce, Ts, Port, Ip, Sig).

%% Charlie's out-of-session message 5 to Alice. Sent once Charlie is the
%% tested peer (message 2 received) and Alice's SSU2 address is known (her
%% forwarded RouterInfo). The connection IDs are the nonce-derived pair with
%% dst = `dst_conn_id(Nonce)` (Charlie->Alice direction); the signature is
%% optional out-of-session, so we omit it as the message-7 responder does.
send_charlie_msg5(Nonce, Ts, Port, Ip, State = #{pt_target := Target}) when Target =/= undefined ->
    Msg5 = i2p_peertest:block(5, 0, 0, <<>>, 2, Nonce, Ts, Port, Ip, <<>>),
    Dst = i2p_peertest:dst_conn_id(Nonce),
    Src = i2p_peertest:src_conn_id(Nonce),
    Bik = maps:get(intro_key, Target),
    {ok, Packet} = i2p_ssu2:encode_peertest(Bik, 0, Dst, Src, [Msg5]),
    {ok, {IP, TPort}} = endpoint(maps:get(host, Target), maps:get(port, Target)),
    i2p_ssu2_listener:send(maps:get(listener, State), Packet, {IP, TPort}),
    _ = i2p_counters:add(peertest_msg5_sent, 1),
    i2p_log:debug({peertest, msg5_sent, Nonce}, role(State)),
    State;
send_charlie_msg5(_Nonce, _Ts, _Port, _Ip, State) ->
    State.

%% Alice-outbound initiation (message 1): choose a fresh nonce, build and sign
%% the request to the introducer, send it in-session, and remember the nonce
%% so the in-session message-4 reject can be validated against it later.
do_initiate_peertest(BobHash, Port, Ip, State) ->
    %% The peer-test nonce is a 4-byte wire field, so clamp the random value to
    %% 32 bits; a wider nonce would be truncated on encode and fail to match
    %% the echoed value when the message-4 reject comes back.
    Nonce = rand_conn_id() band 16#FFFFFFFF,
    Local = maps:get(local, maps:get(config, State)),
    Ts = unix_now(),
    Sig = i2p_peertest:sign(
        BobHash, undefined, 2, Nonce, Ts, Port, Ip, maps:get(sign_seed, Local)
    ),
    Msg1 = i2p_peertest:block(1, 0, 0, <<0:256>>, 2, Nonce, Ts, Port, Ip, Sig),
    State1 = send_blocks([Msg1], State),
    %% Register the nonce-derived connection IDs so the listener routes the
    %% out-of-session messages 5 and 7 (Charlie -> Alice) to this session.
    _ = ets:insert(i2p_ssu2_sessions, {i2p_peertest:dst_conn_id(Nonce), self()}),
    %% Arm a re-arm timer for message 4. The SSU2 spec covers message 1-4 with
    %% data-phase ACK/retransmission and sets no peer-test timeout; i2pd uses a
    %% 60 s wall-clock expiry (SSU2_PEER_TEST_EXPIRATION_TIMEOUT). We re-arm
    %% while the total budget has not elapsed so congestion-delayed in-session
    %% blocks do not produce a false `no_charlie_report`; once the budget has
    %% elapsed while the delivery leg is still pending we extend it instead —
    %% the deadline measures idle-deferral progress, per the spec.
    Interval = peertest_msg4_timeout_ms(),
    Total = peertest_msg4_total_ms(),
    Deadline = erlang:monotonic_time(millisecond) + Total,
    Msg4Ref = erlang:send_after(min(Interval, Total), self(), {peertest_msg4_timeout, Nonce}),
    State1#{
        pending_test =>
            #{
                nonce => Nonce,
                addr_type => addr_type(Ip),
                aport => Port,
                aip => Ip,
                seen4 => false,
                seen5 => false,
                seen7 => false,
                observed => undefined,
                judge_ref => undefined,
                msg4_ref => Msg4Ref,
                msg4_deadline => Deadline
            }
    }.

%% ----------------------------------------------------------------------
%% Indirect dial (requester role), see `f:connect_via_introducer/6`

%% The introducer leg established: sign and send the RelayRequest (block 7)
%% and register the nonce-derived connection IDs so the listener routes
%% Charlie's out-of-session HolePunch (type 11) to this session.
begin_relay(State) ->
    Relay = maps:get(relay, maps:get(config, State)),
    Nonce = rand32(),
    #{
        bob_hash := BobHash,
        charlie_hash := CharlieHash,
        tag := Tag,
        our_port := Port,
        our_ip := Ip,
        sign_seed := Seed
    } = Relay,
    Ts = unix_now(),
    Sig = i2p_relay:sign_request(BobHash, CharlieHash, 2, Nonce, Tag, Ts, Port, Ip, Seed),
    Block7 = i2p_relay:request_block(2, Nonce, Tag, Ts, Port, Ip, Sig),
    State1 = send_blocks([Block7], State),
    _ = ets:insert(i2p_ssu2_sessions, {i2p_relay:dst_conn_id(Nonce), self()}),
    i2p_log:debug({relay, request_sent, nonce, Nonce}, role(State1)),
    State1#{relay_pending => #{nonce => Nonce}}.

%% Charlie's RelayResponse (block 8) arrived in-session. Verify her signature
%% (the block is signed by her, relayed unmodified by Bob), then on accept
%% spawn the redirect dial toward her endpoint carrying the granted token; a
%% reject from either side ends the leg so the caller falls back.
requester_relay_response(
    {relay_response, _Flag, Code, Nonce, Ts, Ver, Port, Ip, Sig, Token}, State
) ->
    Relay = maps:get(relay, maps:get(config, State)),
    #{bob_hash := BobHash, charlie_ri := CharlieRI} = Relay,
    Pub = i2p_keys:signing_key(i2p_router_info:identity(CharlieRI)),
    case i2p_relay:verify_response(BobHash, Ver, Nonce, Ts, Port, Ip, Sig, Pub) of
        true when Code =:= 0, is_integer(Token) ->
            i2p_log:debug({relay, response_ok, nonce, Nonce}, role(State)),
            spawn_redirect(Port, Ip, Token, Nonce, clear_relay_nonce(State));
        true ->
            i2p_log:debug({relay, rejected, code, Code}, role(State)),
            exit({relay_rejected, Code});
        false ->
            exit({relay_bad_response_sig, Nonce})
    end.

%% The relay is done either way: drop the pending marker and the
%% nonce-derived routing row (the HolePunch routing no longer applies).
clear_relay_nonce(State) ->
    #{nonce := Nonce} = maps:get(relay_pending, State),
    _ = ets:delete(i2p_ssu2_sessions, i2p_relay:dst_conn_id(Nonce)),
    maps:remove(relay_pending, State).

%% Spawn the redirect session to Charlie: an ordinary alice dial at her
%% asserted endpoint, starting the SessionRequest with Charlie's relay token.
%% The session is owned by this leg; when it establishes it reports back as
%% `{i2p_ssu2_redirect, ...}`.
%%
%% **The connection IDs are the nonce-derived pair, not this leg's.** This used
%% to copy `src_conn_id`/`dst_conn_id` from the introducer session, which is
%% wrong in a way only running the whole path exposes: those IDs name the
%% session with *Bob*, and Charlie's listener has them registered against
%% Bob's own session, so the redirect's SessionRequest is routed to that
%% established session instead of spawning a new one. It then arrives as a Data
%% packet, fails to decode, and the redirect times out at
%% `{handshake_timeout, session_request}` -- reported as if the relay had failed
%% when nothing was wrong with it.
%%
%% i2pd rewrites the IDs at the moment of the RelayRequest for the same reason
%% (`SSU2Session::Introduce`: `m_SourceConnID = (nonce << 32) | nonce`,
%% `m_DestConnID = ~m_SourceConnID`) and `ConnectAfterIntroduction` keeps them
%% with the comment "keep ConnIDs used for introduction, because Charlie waits
%% for SessionRequest from us". They are the pair Charlie's HolePunch is already
%% addressed to, so they are the only IDs on which Charlie can recognise the
%% redirect as the continuation of this relay. #98GAVQK found it.
spawn_redirect(Port, Ip, Token, Nonce, State) ->
    Config = maps:get(config, State),
    Relay = maps:get(relay, Config),
    CharlieRI = maps:get(charlie_ri, Relay),
    {ok, COpts} = i2p_router_info:ssu2_address_options(CharlieRI),
    RemoteC =
        #{
            host => iolist_to_binary(inet:ntoa(ip_tuple(Ip))),
            port => Port,
            static_key => maps:get(static_key, COpts),
            intro_key => maps:get(intro_key, COpts),
            peer_test => false
        },
    RedirectConfig =
        (maps:remove(relay, maps:remove(relay_role, Config)))#{
            owner => self(),
            remote => RemoteC,
            %% The pair Charlie's HolePunch already used; see the note above.
            src_conn_id => i2p_relay:dst_conn_id(Nonce),
            dst_conn_id => i2p_relay:src_conn_id(Nonce),
            token => Token
        },
    case i2p_ssu2_sup:start_session(i2p_ssu2_sup:session_child(RedirectConfig)) of
        {ok, RedirectPid} ->
            _ = erlang:monitor(process, RedirectPid),
            i2p_log:debug({relay, redirect_spawned, pid, RedirectPid}, role(State)),
            State#{redirect_pid => RedirectPid};
        {ok, RedirectPid, _Extra} ->
            _ = erlang:monitor(process, RedirectPid),
            i2p_log:debug({relay, redirect_spawned, pid, RedirectPid}, role(State)),
            State#{redirect_pid => RedirectPid};
        {error, Reason} ->
            exit({session_admission_failed, Reason})
    end.

%% Relay block endpoints arrive as raw IPv4/IPv6 byte strings; the redirect
%% needs them as an IP tuple for its host string.
ip_tuple(Ip) ->
    list_to_tuple(binary_to_list(Ip)).

%% The tested peer's identity hash, as Charlie's in-session reply signs over
%% it. Once the session is established this reads the hash derived at that
%% transition; before it, it reads `remote_ri` directly, which is where the
%% handshake leaves the RouterInfo until then.
peer_hash(State) ->
    case maps:get(peer_hash, State, undefined) of
        undefined ->
            case maps:get(remote_ri, State, undefined) of
                #{identity := Identity} -> i2p_keys:hash(Identity);
                _ -> <<0:256>>
            end;
        Hash ->
            Hash
    end.

addr_type(Ip) when byte_size(Ip) == 16 -> ipv6;
addr_type(_Ip) -> ipv4.

handle_termination(Blocks, State) ->
    Owner = maps:get(owner, maps:get(config, State)),
    case lists:keyfind(termination, 1, Blocks) of
        {termination, _Valid, Reason, _Addl} ->
            _ = Owner ! {ssu2_closed, self(), Reason},
            ok;
        false ->
            ok
    end,
    State.

handle_ack(Blocks, State) ->
    case lists:keyfind(ack, 1, Blocks) of
        {ack, AT, Acnt, Ranges} ->
            process_ack({ack, AT, Acnt, Ranges}, State);
        false ->
            State
    end.

%% A received ACK/NACK block: drop fully-acked packets from the retransmit
%% map and retransmit NACKed packets' fragments under fresh packet numbers.
%% NACKed entries are dropped too: they are superseded by the fresh numbers
%% the retransmission uses, so the data-resend timer must not keep them alive.
process_ack({ack, AT, Acnt, Ranges}, State = #{out_pkts := Out}) ->
    {Acked, Nacked} = i2p_ssu2:ack_expand({ack, AT, Acnt, Ranges}),
    AckedSet = sets:from_list(Acked),
    NackedSet = sets:from_list(Nacked),
    Gone =
        fun(Num) ->
            sets:is_element(Num, AckedSet) orelse sets:is_element(Num, NackedSet)
        end,
    Out1 = maps:filter(fun(Num, _) -> not Gone(Num) end, Out),
    RetransmitBlocks = [
        Blocks
     || N <- Nacked,
        maps:is_key(N, Out),
        {Blocks, _, _, _} <- [maps:get(N, Out)]
    ],
    State0 = State#{out_pkts => Out1},
    State1 = update_rtt(State0, Acked, Out),
    AckedBytes1 = lists:sum([
        Size
     || N <- Acked,
        {_, Size, _, _} <- [maps:get(N, Out, {undefined, 0, 0, false})],
        Size =/= undefined
    ]),
    State2 = apply_cc_ack(State1, AckedBytes1),
    State3 =
        case RetransmitBlocks of
            [] -> State2;
            _ -> on_cc_loss(State2)
        end,
    State4 = State3#{retransmitting => true},
    State5 = lists:foldl(fun(Blocks, St) -> send_blocks(Blocks, St) end, State4, RetransmitBlocks),
    State6 = State5#{retransmitting => false},
    State7 = drain_send_queue(State6),
    maybe_arm_data_resend(State7).

%% Fold incoming blocks, feeding fragments into the reassembly buffer and
%% collecting complete I2NP messages to hand to the owner in one
%% `{ssu2_data, self(), ...}` message.
handle_forward(Blocks, State) ->
    {Forward, State1} = lists:foldl(fun forward_block/2, {[], State}, Blocks),
    Owner = maps:get(owner, maps:get(config, State)),
    case Forward of
        [] ->
            ok;
        _ ->
            i2p_log:debug(forwarded, frame(State, Forward)),
            _ = Owner ! {ssu2_data, self(), lists:reverse(Forward)},
            ok
    end,
    State1.

forward_block(B, {Acc, State}) ->
    case B of
        {i2np, Type, MsgId, ShortExp, Body} ->
            {[{i2np, Type, MsgId, ShortExp, Body} | Acc], State};
        {first_fragment, Type, MsgId, ShortExp, Body} ->
            frag_forward({first_fragment, Type, MsgId, ShortExp, Body}, Acc, State);
        {follow_on_fragment, FragNum, IsLast, MsgId, Body} ->
            frag_forward(
                {follow_on_fragment, FragNum, IsLast, MsgId, Body},
                Acc,
                State
            );
        {peertest, _, _, _, _, _, _, _, _, _, _} = Peertest ->
            %% Peer-test blocks (messages 1-4) are forwarded to the owner so
            %% an introducer Bob can relay Charlie's message 3 back to Alice
            %% (and the responder can react to messages 1 and 2).
            {[Peertest | Acc], State};
        {relay_request, _, _, _, _, _, _, _, _} = RelayRequest ->
            %% Introducer-relay blocks (7/8/9) and the relay-tag exchange
            %% (15/16) travel in Data messages and are forwarded to the owner
            %% so an introducer Bob (`m:i2p_relay_coord`) can route the
            %% relay between his two sessions, and a requester or tagged peer
            %% observes its own leg of the exchange.
            {[RelayRequest | Acc], State};
        {relay_response, _, _, _, _, _, _, _, _, _} = RelayResponse ->
            {[RelayResponse | Acc], State};
        {relay_intro, _, _, _, _, _, _, _, _, _} = RelayIntro ->
            {[RelayIntro | Acc], State};
        relay_tag_request ->
            {[relay_tag_request | Acc], State};
        {relay_tag, _} = RelayTag ->
            {[RelayTag | Acc], State};
        {router_info, _Flag, RIData} = Ri ->
            %% RouterInfo blocks are forwarded to the owner so Bob can relay
            %% Charlie's RouterInfo back to Alice before message 4. We also
            %% cache the relayed peer's SSU2 address so this session can send
            %% it the out-of-session PeerTest messages (Alice->Charlie
            %% message 6, or Charlie->Alice message 5): the forwarded
            %% RouterInfo is the tested peer's own, carrying its intro key.
            State1 = cache_pt_target(RIData, State),
            {[Ri | Acc], State1};
        {path_challenge, _} ->
            %% Keepalive probes are answered by `handle_keepalive/2`, and a
            %% path_response is a liveness signal already observed by datagram
            %% receipt. Neither has an owner-side handler, so forwarding them
            %% would only make the peer manager warn about them as unhandled.
            {Acc, State};
        {path_response, _} ->
            {Acc, State};
        {congestion, _Flags} ->
            %% Congestion-control feedback from the peer. i2per's send side
            %% is governed by its own window and RTT estimate; the peer's
            %% congestion block is observed but not acted on (documented
            %% divergence).
            {Acc, State};
        _ ->
            {Acc, State}
    end.

%% Cache the SSU2 address of a peer tested via an out-of-session PeerTest
%% message, learned from a forwarded RouterInfo. Alice caches Charlie (for
%% message 6); a Charlie-role session caches Alice (for message 5). When the
%% peer-test block has already arrived, re-trigger the now-possible probe.
cache_pt_target(RIData, State = #{pt_target := undefined}) ->
    case i2p_router_info:decode(RIData) of
        {ok, RI} ->
            %% A peer test exposes the tested peer's RouterInfo (Charlie's,
            %% or Alice's from a Charlie-side session) as an I2NP block. Store
            %% it in the NetDb so the hop pool learns a quality candidate it
            %% would otherwise only see if the same router arrived through an
            %% inbound DatabaseStore (#QVPGBAY).
            _ = i2p_peer:learn_ri(RI),
            case i2p_router_info:ssu2_address_options(RI) of
                {ok, Opts} ->
                    State1 = State#{pt_target => Opts},
                    probe_pending_peertest(State1);
                error ->
                    State
            end;
        _ ->
            State
    end;
cache_pt_target(_RIData, State) ->
    State.

%% Remember the tested peer's introduction key for a Charlie-side message 7.
%% The router info is cached before message 2 is handled (block order), so
%% `pt_target` is Alice's own SSU2 address and its intro key is the one Alice
%% uses to open a reply. The responder is a different process from this
%% session, so the nonce is the hand-off: message 6 echoes it and the reply
%% looks it up. One-shot by construction — the responder removes the entry
%% once it has answered.
cache_peertest_intro(Nonce, State = #{pt_target := #{intro_key := Intro}}) ->
    _ = ets:insert(i2p_ssu2_peertest_intros, {Nonce, Intro}),
    State#{peertest_intro_nonce => Nonce};
cache_peertest_intro(_Nonce, State) ->
    State.

%% A cached out-of-session peer address may unlock a pending action: Alice's
%% message 6 (when she already accepted message 4) or Charlie's message 5
%% (when he already received message 2). Dispatch on the session's role.
probe_pending_peertest(State) ->
    case maps:get(pending_test, State, undefined) of
        #{seen4 := true} -> maybe_probe_charlie(State);
        _ -> State
    end.

frag_forward(Frag, Acc, State) ->
    {Completed, State1} = reassemble_fragment(Frag, State),
    {lists:reverse(Completed) ++ Acc, State1}.

%% Buffer a fragment for `MsgId`; when a complete message is assembled
%% return it (as whole-I2NP blocks) and drop it from the buffer.
reassemble_fragment({first_fragment, Type, MsgId, ShortExp, Body}, State = #{reassembly := Reas}) ->
    E = maps:get(MsgId, Reas, empty_reassembly()),
    Reas1 = maps:put(MsgId, E#{first => {Type, ShortExp, Body}}, Reas),
    complete_msg(MsgId, State#{reassembly => capped(Reas1)});
reassemble_fragment(
    {follow_on_fragment, FragNum, IsLast, MsgId, Body},
    State = #{reassembly := Reas}
) ->
    E = maps:get(MsgId, Reas, empty_reassembly()),
    Parts = maps:get(parts, E),
    PendingTotal = maps:get(total, E),
    Total =
        case IsLast of
            true -> FragNum;
            false -> PendingTotal
        end,
    Parts1 = maps:put(FragNum, Body, Parts),
    Reas1 = maps:put(MsgId, E#{parts => Parts1, total => Total}, Reas),
    complete_msg(MsgId, State#{reassembly => capped(Reas1)}).

empty_reassembly() ->
    #{first => undefined, parts => #{}, total => undefined}.

%% Cap the reassembly buffer so a malicious or broken peer that never
%% completes a message cannot grow memory without bound. The oldest (by
%% arbitrary key order) incomplete message is dropped.
capped(Reas) when map_size(Reas) > ?MAX_REASSEMBLY ->
    case maps:keys(Reas) of
        [Oldest | _] -> maps:remove(Oldest, Reas);
        [] -> Reas
    end;
capped(Reas) ->
    Reas.

%% When every fragment of `MsgId` is present, assemble the body and return
%% it as a whole-I2NP block for the owner.
complete_msg(MsgId, State = #{reassembly := Reas}) ->
    case maps:get(MsgId, Reas, undefined) of
        #{first := {Type, ShortExp, FirstBody}, parts := Parts, total := Total} when
            Total =/= undefined
        ->
            case has_all_parts(Total, Parts) of
                true ->
                    Body = build_body(FirstBody, Total, Parts),
                    Reas1 = maps:remove(MsgId, Reas),
                    {[{i2np, Type, MsgId, ShortExp, Body}], State#{reassembly => Reas1}};
                false ->
                    {[], State}
            end;
        _ ->
            {[], State}
    end.

has_all_parts(Total, Parts) ->
    lists:all(fun(N) -> maps:is_key(N, Parts) end, lists:seq(1, Total)).

build_body(First, Total, Parts) ->
    Rest = [maps:get(N, Parts) || N <- lists:seq(1, Total)],
    iolist_to_binary([First | Rest]).

seal_data(Packet, ReceiverIntroKey, KH2Own) ->
    Len = byte_size(Packet),
    M1 = i2p_ssu2:header_mask(
        ReceiverIntroKey,
        binary:part(Packet, Len - 24, 12)
    ),
    M2 = i2p_ssu2:header_mask(KH2Own, binary:part(Packet, Len - 12, 12)),
    <<First:8/binary, Second:8/binary, Rest/binary>> = Packet,
    <<
        (crypto:exor(First, M1))/binary,
        (crypto:exor(Second, M2))/binary,
        Rest/binary
    >>.

dir_keys(#{k_ab := Kab, kh2_ab := KH2Ab}, ab) -> {Kab, KH2Ab};
dir_keys(#{k_ba := Kba, kh2_ba := KH2Ba}, ba) -> {Kba, KH2Ba}.

data_nonce(N) -> <<0:32, N:64/little>>.

ack_packet_zero(_Keys, State = #{seen_in := SeenIn}) ->
    %% Alice's SessionConfirmed is her data-phase packet zero; record its
    %% receipt and ACK it with Bob's first Data packet (spec: Bob 0 = ACK).
    {new, SeenIn1} = i2p_ssu2_recv:add(0, SeenIn, ?MAX_ACK_RANGES),
    State1 = State#{seen_in => SeenIn1},
    AckBlock = i2p_ssu2:build_ack(SeenIn1, ?MAX_ACK_RANGES),
    send_packet([AckBlock], State1, false).

%% ------------------------------------------------------------------
%% Handshake helpers

hs(State) -> maps:get(hs, State).

role(State) -> maps:get(role, maps:get(config, State)).

%% The router's peer-test discriminator for an inbound peer-test block: the
%% session's explicit `peer_test_role` when it carries one, otherwise the
%% default inference from the handshake role and block message number. A
%% handshake-`bob` session is the introducer on message 1 but the tested peer
%% (Charlie) on message 2, so the untagged fallback stays message-sensitive.
peertest_discriminator(Block, State) ->
    case maps:get(peer_test_role, maps:get(config, State), undefined) of
        undefined -> legacy_peertest_role(role(State), Block);
        Role -> Role
    end.

legacy_peertest_role(_Role, {peertest, 1, _Code, _Flags, _Hash, _Ver, _N, _Ts, _P, _IP, _Sig}) ->
    bob;
legacy_peertest_role(_Role, {peertest, 2, _Code, _Flags, _AliceHash, _Ver, _N, _Ts, _P, _IP, _Sig}) ->
    charlie;
legacy_peertest_role(_Role, {peertest, 4, _Code, _Flags, _Hash, _Ver, _N, _Ts, _P, _IP, _Sig}) ->
    alice;
legacy_peertest_role(_Role, _Other) ->
    undefined.

bik(State) -> maps:get(bik, hs(State)).

dst_id(State) ->
    case role(State) of
        alice -> maps:get(dst_conn_id, hs(State));
        bob -> maps:get(src_conn_id, hs(State))
    end.

remote_intro(State) ->
    case role(State) of
        alice ->
            maps:get(intro_key, maps:get(remote, maps:get(config, State)));
        bob ->
            %% Learned from Alice's RouterInfo during the handshake.
            maps:get(peer_intro, State)
    end.

new_session_request(State, Token) ->
    EphPriv = fresh_ephemeral(),
    RandNum = rand32(),
    %% Reinitialize the noise state from scratch.  When i2pd's Bob receives
    %% the first SessionRequest with token=0 he replies Retry *without*
    %% advancing the Noise state, so Alice must not carry forward the
    %% state from the first (failed) attempt either.
    HS0 = maps:get(hs, State),
    FreshHS = i2p_ssu2:alice_init(
        maps:get(bpk, HS0),
        maps:get(bik, HS0),
        maps:get(my_static_priv, HS0),
        maps:get(my_static_pub, HS0)
    ),
    {ok, SRPacket, HS1} =
        i2p_ssu2:create_session_request(
            FreshHS,
            EphPriv,
            maps:get(dst_conn_id, State),
            maps:get(src_conn_id, State),
            Token,
            RandNum,
            [{datetime, unix_now()}, {padding, <<0, 0, 0, 0, 0>>}]
        ),
    i2p_ssu2_listener:send(
        maps:get(listener, State),
        SRPacket,
        maps:get(endpoint, State)
    ),
    {
        State#{
            hs => HS1,
            last_packet => SRPacket,
            resends => 0,
            timer_phase => session_request
        },
        SRPacket
    }.

answer_session_created(HS1, Listener, Endpoint) ->
    BeskPriv = fresh_ephemeral(),
    SCBlocks =
        [
            {datetime, unix_now()},
            {address, element(2, Endpoint), ip_bin(element(1, Endpoint))}
        ],
    {ok, SCPacket, HS2} = i2p_ssu2:create_session_created(HS1, BeskPriv, rand32(), SCBlocks),
    _ = i2p_ssu2_listener:send(Listener, SCPacket, Endpoint),
    {ok, HS2, SCPacket}.

send_all([Packet], State) ->
    i2p_ssu2_listener:send(
        maps:get(listener, State),
        Packet,
        maps:get(endpoint, State)
    );
send_all([Packet | Rest], State) ->
    i2p_ssu2_listener:send(
        maps:get(listener, State),
        Packet,
        maps:get(endpoint, State)
    ),
    send_all(Rest, State).

resend_now(State = #{last_packet := Pkt}) ->
    i2p_ssu2_listener:send(
        maps:get(listener, State),
        Pkt,
        maps:get(endpoint, State)
    ).

arm_timer() ->
    erlang:send_after(handshake_retry_ms(), self(), retransmit).

%% Send a fresh path_challenge probe: 8 random bytes per spec. The block is
%% sent as one (untracked is fine) Data packet; the peer's path_response echo
%% refreshes our idle timer.
send_keepalive(State) ->
    send_blocks([{path_challenge, crypto:strong_rand_bytes(?PATH_CHALLENGE_BYTES)}], State).

%% Any datagram proves peer liveness: record the timestamp and re-arm the idle
%% deadline.
refresh_idle(State) ->
    State1 = State#{last_recv => erlang:system_time(second)},
    cancel_timer_field(idle_ref, State1),
    State1#{idle_ref => erlang:send_after(idle_timeout_ms(), self(), idle_timeout)}.

%% Re-arm the keepalive probe timer so it fires every interval, cancelling any
%% pending one first.
arm_keepalive_timer(State) ->
    cancel_timer_field(keepalive_ref, State),
    State#{keepalive_ref => erlang:send_after(keepalive_interval_ms(), self(), keepalive)}.

%% Arm the idle timer without touching last_recv (used at establishment).
arm_idle_timer(State) ->
    State#{
        last_recv => erlang:system_time(second),
        idle_ref => erlang:send_after(idle_timeout_ms(), self(), idle_timeout)
    }.

cancel_timer_field(Key, State) ->
    case maps:get(Key, State, undefined) of
        undefined ->
            ok;
        Ref ->
            _ = erlang:cancel_timer(Ref),
            ok
    end.

%% Arm a single data-resend timer while any packet awaits an ACK, and drop it
%% the moment none does. Arming only on the empty-to-non-empty transition keeps
%% at most one timer in flight and lets an idling session (no tracked packets)
%% stay timer-free, so `idle_timeout` remains authoritative for death.
maybe_arm_data_resend(State = #{out_pkts := Out}) ->
    case map_size(Out) of
        0 ->
            cancel_timer_field(data_resend_ref, State),
            State#{data_resend_ref => undefined};
        _ ->
            case maps:get(data_resend_ref, State, undefined) of
                undefined ->
                    State#{
                        data_resend_ref => erlang:send_after(data_resend_ms(), self(), data_resend)
                    };
                _ ->
                    State
            end
    end.

%% Congestion-control and RTT helpers.

inflight_bytes(#{out_pkts := Out}) ->
    lists:sum([Size || {_Num, {_Blocks, Size, _Sent, _Ret}} <- maps:to_list(Out)]).

drain_send_queue(State = #{send_queue := Q}) ->
    case queue:is_empty(Q) of
        true ->
            State;
        false ->
            {{value, Blocks}, Rest} = queue:out(Q),
            Inflight = inflight_bytes(State),
            Cwnd = maps:get(cwnd, State, 4 * ?MTU),
            case Inflight =:= 0 orelse Inflight + ?MTU =< Cwnd of
                true ->
                    State1 = State#{send_queue => Rest},
                    State2 = send_packet(Blocks, State1, ack_eliciting(Blocks)),
                    drain_send_queue(State2);
                false ->
                    State#{send_queue => queue:in_r(Blocks, Rest)}
            end
    end.

update_rtt(State, Acked, Out) ->
    update_rtt_at(State, Acked, Out, erlang:monotonic_time(millisecond)).

%% The same fold with the clock passed in. `NowMs` is a parameter rather than
%% a read so that "a replayed ACK sequence drives srtt toward the inter-arrival
%% interval" is a claim a test can make with the captured i2pd vectors: with
%% the clock read inside, the only thing observable about a sample is that one
%% happened, and the whole Jacobson/Karels estimator is unreachable.
%%
%% Only packets recorded with `Retransmitted =:= false` contribute -- Karn's
%% algorithm, since a retransmitted packet's sample would fold the peer's
%% retransmit delay into the estimate.
update_rtt_at(State, Acked, Out, NowMs) ->
    State1 = lists:foldl(
        fun(Num, St) ->
            case maps:get(Num, Out, undefined) of
                {_, _Size, SentMs, false} when is_integer(SentMs) ->
                    Sample = NowMs - SentMs,
                    case Sample >= 0 of
                        true -> apply_rtt_sample(St, Sample);
                        false -> St
                    end;
                _ ->
                    St
            end
        end,
        State,
        Acked
    ),
    _ = i2p_ssu2_sup:update_metrics(
        self(),
        maps:get(rtt_ms, State1, 0),
        maps:get(rtt_initialized, State1, false),
        maps:get(cwnd, State1, 0),
        maps:get(phase, State1, undefined)
    ),
    State1.

apply_rtt_sample(State, R) ->
    case maps:get(rtt_initialized, State, false) of
        false ->
            State#{
                rtt_initialized => true,
                srtt_ms => R,
                rttvar_ms => max(1, R div 2),
                rtt_ms => R,
                rtt => R,
                srtt => R
            };
        true ->
            Srtt = maps:get(srtt_ms, State, 0),
            Rttvar = maps:get(rttvar_ms, State, 0),
            Rttvar1 = max(1, (3 * Rttvar + abs(Srtt - R)) div 4),
            Srtt1 = (7 * Srtt + R) div 8,
            State#{
                srtt_ms => Srtt1,
                rttvar_ms => Rttvar1,
                rtt_ms => Srtt1,
                rtt => Srtt1,
                srtt => Srtt1
            }
    end.

apply_cc_ack(State, AckedBytes) ->
    State1 =
        case AckedBytes > 0 of
            true ->
                Cwnd = maps:get(cwnd, State, 4 * ?MTU),
                Ssthresh = maps:get(ssthresh, State, 65535),
                Cwnd1 =
                    case Cwnd =< Ssthresh of
                        true -> Cwnd + AckedBytes;
                        false -> Cwnd + max(1, ?MTU * AckedBytes div max(1, Cwnd))
                    end,
                State#{cwnd => Cwnd1};
            false ->
                State
        end,
    _ = i2p_ssu2_sup:update_metrics(
        self(),
        maps:get(rtt_ms, State1, 0),
        maps:get(rtt_initialized, State1, false),
        maps:get(cwnd, State1, 0),
        maps:get(phase, State1, undefined)
    ),
    State1.

on_cc_loss(State) ->
    Cwnd = maps:get(cwnd, State, 4 * ?MTU),
    New = max(?MTU, Cwnd div 2),
    State1 = State#{cwnd => New, ssthresh => New},
    _ = i2p_ssu2_sup:update_metrics(
        self(),
        maps:get(rtt_ms, State1, 0),
        maps:get(rtt_initialized, State1, false),
        maps:get(cwnd, State1, 0),
        maps:get(phase, State1, undefined)
    ),
    State1.

on_cc_timeout(State) ->
    Cwnd = maps:get(cwnd, State, 4 * ?MTU),
    State1 = State#{cwnd => ?MTU, ssthresh => max(?MTU, Cwnd div 2)},
    _ = i2p_ssu2_sup:update_metrics(
        self(),
        maps:get(rtt_ms, State1, 0),
        maps:get(rtt_initialized, State1, false),
        maps:get(cwnd, State1, 0),
        maps:get(phase, State1, undefined)
    ),
    State1.

%% Repair path: re-send every unacked packet set. Each block re-enters
%% `out_pkts` under a fresh packet number (arming a new timer), while the
%% superseded entries that fired this resend are dropped first so they cannot
%% be rescheduled forever.
resend_unacked(State = #{out_pkts := Out}) ->
    Pending = maps:to_list(Out),
    i2p_log:debug({data_resend_pending, length(Pending)}, role(State)),
    Empty0 = State#{out_pkts => #{}, data_resend_ref => undefined},
    Empty = on_cc_timeout(Empty0#{retransmitting => true}),
    State1 = lists:foldl(
        fun({_Num, {Blocks, _, _, _}}, St) -> send_blocks(Blocks, St) end, Empty, Pending
    ),
    State2 = State1#{retransmitting => false},
    drain_send_queue(State2).

keepalive_interval_ms() ->
    case application:get_env(i2per, keepalive_interval_ms) of
        {ok, Ms} when is_integer(Ms), Ms > 0 -> Ms;
        _ -> ?KEEPALIVE_INTERVAL_MS
    end.

idle_timeout_ms() ->
    case application:get_env(i2per, idle_timeout_ms) of
        {ok, Ms} when is_integer(Ms), Ms > 0 -> Ms;
        _ -> ?IDLE_TIMEOUT_MS
    end.

handshake_retry_ms() ->
    case application:get_env(i2per, handshake_retry_ms) of
        {ok, Ms} when is_integer(Ms), Ms > 0 -> Ms;
        _ -> ?RETRY_MS
    end.

handshake_max_resends() ->
    case application:get_env(i2per, handshake_max_resends) of
        {ok, N} when is_integer(N), N > 0 -> N;
        _ -> ?MAX_RESENDS
    end.

-doc """
The data-phase MTU in bytes: the unit the congestion window, the in-flight
total and the send queue are all counted in.

Exported so callers and tests derive window arithmetic from the define rather
than restating it. A window is `N * ?MTU` bytes wide, so a test that hardcodes
1472 is asserting against a second copy of a constant that gates the send path.

No `-spec`: dialyzer infers `1472` here, and a written one would only ever be
a second copy of the define. `rtt/1` and its siblings below are the same shape.
""".
mtu() -> ?MTU.

data_resend_ms() ->
    case application:get_env(i2per, data_resend_ms) of
        {ok, Ms} when is_integer(Ms), Ms > 0 -> Ms;
        _ -> ?DATA_RESEND_MS
    end.

peertest_settle_ms() ->
    case application:get_env(i2per, peertest_settle_ms) of
        {ok, Ms} when is_integer(Ms), Ms > 0 -> Ms;
        _ -> ?PEERTEST_SETTLE_MS
    end.

%% How long a test stays open after the result is already known (message 5
%% landed, or message 4 was accepted after it) so the 4→6→7 exchange can still
%% complete. The extra time buys one observation: message 7's Address block,
%% Charlie's view of our external endpoint. It is short because reachability is
%% already decided; it only bounds the wait for an optional side-channel.
%% Overridable per app via `i2per` env `peertest_observe_ms`.
peertest_observe_ms() ->
    case application:get_env(i2per, peertest_observe_ms) of
        {ok, Ms} when is_integer(Ms), Ms > 0 -> Ms;
        _ -> ?PEERTEST_OBSERVE_MS
    end.

peertest_msg4_timeout_ms() ->
    case application:get_env(i2per, peertest_msg4_timeout_ms) of
        {ok, Ms} when is_integer(Ms), Ms > 0 -> Ms;
        _ -> ?PEERTEST_MSG4_TIMEOUT_MS
    end.

peertest_msg4_total_ms() ->
    case application:get_env(i2per, peertest_msg4_total_ms) of
        {ok, Ms} when is_integer(Ms), Ms > 0 -> Ms;
        _ -> ?PEERTEST_MSG4_TOTAL_MS
    end.

fresh_ephemeral() ->
    {_Pub, Priv} = i2p_crypto:x25519_keygen(),
    Priv.

rand_conn_id() ->
    <<N:64/big-unsigned-integer>> = crypto:strong_rand_bytes(8),
    N.

rand_conn_id(Exclude) ->
    case rand_conn_id() of
        Exclude -> rand_conn_id(Exclude);
        Other -> Other
    end.

rand32() ->
    <<N:32/big-unsigned-integer>> = crypto:strong_rand_bytes(4),
    N.

unix_now() ->
    os:system_time(second).

endpoint(HostBin, Port) ->
    case inet:parse_address(binary_to_list(HostBin)) of
        {ok, IP} -> {ok, {IP, Port}};
        Error -> Error
    end.

-doc """
The SSU2 wire bytes for an IP tuple.

Input: a parsed IPv4 tuple (4 elements) or IPv6 tuple (8). Output: the address
as 4 or 16 bytes in network byte order — the shape a peer-test block's `Ip`
field and an SSU2 address block carry.
""".
-spec ip_bin(
    {0..255, 0..255, 0..255, 0..255}
    | {0..65535, 0..65535, 0..65535, 0..65535, 0..65535, 0..65535, 0..65535, 0..65535}
) ->
    binary().
ip_bin({A, B, C, D}) -> <<A, B, C, D>>;
ip_bin({A, B, C, D, E, F, G, H}) -> <<A:16, B:16, C:16, D:16, E:16, F:16, G:16, H:16>>.
