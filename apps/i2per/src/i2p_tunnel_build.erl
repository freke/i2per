-module(i2p_tunnel_build).

-moduledoc """
Creator-side tunnel construction for `m:i2p_tunnel_srv`: outbound and inbound
ECIES builds, OTBRM processing, and the returning-STB validation that
activates local inbound tunnels.

The functions here are pure state transformers over
`t:i2p_tunnel_srv:tunnel_srv_state/0` — they pick hops from the NetDb,
generate fresh tunnel IDs, encrypt per-record build requests via `m:i2p_ecies`,
wrap them in garlic via `m:i2p_garlic`, and send the STB (type 25) to the
first hop through `m:i2p_peer`. Replies are matched by I2NP message ID and
peeled via `m:i2p_tunnel:process_otbrm/2`; an all-zero ret-code set activates
the tunnel. Outbound replies normally ride one of our inbound tunnels. When
that reply path keeps timing out, a bounded fallback sends the OTBRM straight
to our router instead, so outbound builds still make progress.

## The build clove is LOCAL-delivered

Both directions send the STB as one clove inside a router-directed
ECIES/Noise-N envelope addressed to the first hop — the IBGW for an inbound
build, the OBGW for an outbound one. The clove *inside* that envelope is
`local`, not `{router, Hash}`:

- The envelope already names the recipient router, so `local` means "process
  this here" — exactly what i2pd's `WrapECIESX25519MessageForRouter` writes
  (`payload[0] = 0`) for the same case.
- i2pd's ECIES handler,
  `GarlicDestination::HandleECIESx25519GarlicClove`, accepts destination,
  local and tunnel delivery only. A router-delivered clove
  (`(flag >> 5) & 3 == 2`) falls into its `default:` branch, is logged as
  `Unexpected delivery type`, and is discarded — the STB would never reach
  the build machinery, so no reply could ever return and every live build
  would time out.

The router hash is therefore used only where the *envelope* or the dial needs
it: `f:i2p_garlic:wrap_router/2` for the Noise-N session and
`f:i2p_peer:send_when_ready/2` for the send.

## Usage

These functions are called by the `m:i2p_tunnel_srv` GenServer and its
`m:i2p_tunnel_relay` / `m:i2p_tunnel_publish` helpers, not directly by user
code:

```erlang
%% Queue an outbound 3-hop build from a handle_cast clause
State1 = i2p_tunnel_build:do_build_outbound(State),

%% Queue an inbound build of exactly 2 remote hops
State2 = i2p_tunnel_build:do_build_inbound(State1, 2),

%% Queue an exploratory 2-hop outbound build for the lookup pool.
State3 = i2p_tunnel_build:do_build_outbound(State2, 2, exploratory),

%% An OTBRM arrived over the wire: match it against pending builds
State4 = i2p_tunnel_build:handle_otbrm(Msg, State3).
```

The `pool` tag (`client` or `exploratory`) travels with every build: the
pool tick routes `client` tunnels into the regular `tunnels` / `inbound`
maps used by client traffic, while `exploratory` tunnels land in the
`exploratory` / `exploratory_in` maps used for NetDb lookups. All
public entry points default to the `client` pool, so manual builds and
existing callers are unaffected.
""".

-export([
    do_build_outbound/1,
    do_build_outbound/2,
    do_build_outbound/3,
    do_build_inbound/1,
    do_build_inbound/2,
    do_build_inbound/3,
    build_plaintext_records/6,
    handle_otbrm/2,
    handle_returned_stb/2,
    generate_tunnel_id_base/0,
    note_timeout/3,
    clear_backoff/2,
    backoff_active/2,
    tick_backoff/1,
    order_hops/2
]).

-export_type([pool/0, build_backoff/0]).

-define(BUILD_TIMEOUT_MS, 30000).
%% Consecutive timeouts in one pool before its tick arms pause. Below this
%% a single timeout is a peer being slow, not evidence of a broken path.
-define(BACKOFF_AFTER, 3).
%% Upper bound on the pause, in pool ticks (30s each), so a router that
%% becomes reachable again is retried within a few minutes.
-define(BACKOFF_MAX_PAUSED_TICKS, 5).
-define(NUM_HOPS, 3).
-define(MAX_TUNNEL_ID, 16#FFFFFFFF).
%% Client LeaseSet publication: leases die with their tunnel; republish
%% this many seconds before lease end so lookups never see a gap.
-define(REPLY_RET_OFFSET, 201).
%% How many additional distance-closest candidates to fetch beyond the `Len`
%% hops required, so a repeatedly unreliable peer can be replaced by a
%% slightly farther reliable one without starving the build.
-define(SELECT_MARGIN, 8).

-doc "Which tunnel pool a build belongs to: the client pool or the exploratory lookup pool.".
-type pool() :: client | exploratory.

-doc """
A pool's timeout streak: how many builds timed out in a row, how many pool
ticks the tick arms must still skip, and the gateway hop of the latest timeout.

The hop is kept with the streak so a timeout names where the reply was expected
from. A pool with no entry has had no recent timeout and needs no backoff.
""".
-type build_backoff() :: #{
    failures := pos_integer(),
    paused_ticks := non_neg_integer(),
    last_hop := i2p_crypto:hash()
}.

%%%%%%% %%% Public API %%%%%%%

-spec do_build_outbound(i2p_tunnel_srv:tunnel_srv_state()) ->
    i2p_tunnel_srv:tunnel_srv_state().
do_build_outbound(State) ->
    do_build_outbound(State, ?NUM_HOPS).

-doc """
An outbound build of exactly `Len` remote hops.

Input: `State` — the tunnel manager state; `Len` — the hop count to build.
Output: the updated state; when fewer than `Len` usable routers exist in the
NetDb, or no reply path exists yet, the state passes through unchanged (the
latter triggers an inbound build instead, which the next tick will follow
with an outbound one).
""".
-spec do_build_outbound(i2p_tunnel_srv:tunnel_srv_state(), pos_integer()) ->
    i2p_tunnel_srv:tunnel_srv_state().
do_build_outbound(State, Len) ->
    do_build_outbound(State, Len, client).

-doc """
An outbound build of `Len` remote hops for a specific tunnel pool.

Input: `State` — the tunnel manager state; `Len` — the hop count to build;
`Pool` — `client` (streams, SAM, stores) or `exploratory` (lookup pool).
Output: the updated state with the build tagged `Pool`; it is queued into
the matching pool's pending map and, on success, activates in that pool
(`tunnels` / `exploratory`). Reply paths prefer a tunnel from the same pool
(an exploratory outbound builds an exploratory inbound first when none is
active). After `?BACKOFF_AFTER` consecutive timeouts in the pool, an outbound
build with no active reply tunnel falls back to direct router delivery
(next-tunnel-ID 0) instead of queuing another inbound build, so outbound
progress is not starved when inbound builds keep failing. Hops are selected
from the closest NetDb routers.
`m:i2p_peer_rep` marks unreliable peers as skipped whenever enough reliable
candidates remain.

The STB clove is LOCAL-delivered inside the OBGW's router-directed ECIES
envelope; see the module doc for why i2pd discards a router-delivered clove.
""".
-spec do_build_outbound(i2p_tunnel_srv:tunnel_srv_state(), pos_integer(), pool()) ->
    i2p_tunnel_srv:tunnel_srv_state().
do_build_outbound(#{local := Local, next_tunnel_id := Base} = State, Len, Pool) ->
    OurHash = maps:get(hash, Local),
    %% Pick `Len` hops from the NetDb, excluding our own hash, skipping peers
    %% the reliability store calls out (when reliable alternatives exist).
    HopHashes = select_hops(OurHash, Len, failed_hops(Pool, State)),
    case length(HopHashes) >= Len of
        false ->
            %% Not enough hops in NetDb yet; silently skip
            State;
        true ->
            case pick_reply_path(State, Pool) of
                error ->
                    %% No inbound tunnel to receive the reply on yet; build
                    %% one first and retry outbound on a later round.
                    do_build_inbound(State, Len, Pool);
                {ok, ReplyPath} ->
                    SelectedHashes = lists:sublist(HopHashes, Len),
                    do_build_outbound(SelectedHashes, Base, ReplyPath, State, Len, Pool)
            end
    end.

-doc """
Initiate an inbound tunnel build of the default hop count (`f:do_build_inbound/2`
with the configured default).

Input: `State` — the tunnel manager state.
Output: the updated state with a new pending inbound build, or unchanged when
the NetDb cannot supply enough hops yet.
""".
-spec do_build_inbound(i2p_tunnel_srv:tunnel_srv_state()) ->
    i2p_tunnel_srv:tunnel_srv_state().
do_build_inbound(State) ->
    do_build_inbound(State, ?NUM_HOPS).

-doc """
An inbound tunnel of exactly `Len` remote hops (we are the endpoint).

Input: `State` — the tunnel manager state; `Len` — the hop count to build.
Output: the updated state; the records point back at us so the sealed STB
travels `IBGW → … → us`, and a fourth fake record conceals that the path
terminates at its originator.
""".
-spec do_build_inbound(i2p_tunnel_srv:tunnel_srv_state(), pos_integer()) ->
    i2p_tunnel_srv:tunnel_srv_state().
do_build_inbound(State, Len) ->
    do_build_inbound(State, Len, client).

-doc """
An inbound tunnel of `Len` remote hops for a specific tunnel pool.

Input: `State` — the tunnel manager state; `Len` — the hop count to build;
`Pool` — `client` (streams, SAM, stores) or `exploratory` (lookup pool).
Output: the updated state with the build tagged `Pool`, queued into the
matching pending map and activating in `inbound` / `exploratory_in` on
success. Hops are selected from the closest NetDb routers.
`m:i2p_peer_rep` marks unreliable peers as skipped whenever enough reliable
candidates remain.

The STB clove is LOCAL-delivered inside the IBGW's router-directed ECIES
envelope; see the module doc for why i2pd discards a router-delivered clove.
""".
-spec do_build_inbound(i2p_tunnel_srv:tunnel_srv_state(), pos_integer(), pool()) ->
    i2p_tunnel_srv:tunnel_srv_state().
do_build_inbound(
    #{local := Local, pending_in := PendingIn, next_tunnel_id := Base} = State, Len, Pool
) ->
    OurHash = maps:get(hash, Local),
    HopHashes = select_hops(OurHash, Len, failed_hops(Pool, State)),
    case length(HopHashes) >= Len of
        false ->
            %% Not enough hops in NetDb yet; silently skip
            State;
        true ->
            SelectedHashes = lists:sublist(HopHashes, Len),
            TunnelIds = [Base + I || I <- lists:seq(0, Len)],
            MsgID = i2p_i2np:fresh_msg_id(),
            case extract_hop_descs(SelectedHashes) of
                {ok, RealDescs} ->
                    %% RealDescs comes back reversed (farthest hop first, the
                    %% inbound gateway), so the records' next-hop chains must
                    %% follow the same order: IBGW → … → nearest → us.
                    Plaintexts = build_inbound_plaintext_records(
                        TunnelIds, lists:reverse(SelectedHashes), OurHash, Len, MsgID
                    ),
                    %% Fake record addressed to ourselves: our truncated hash
                    %% prefix with a fresh ephemeral, Noise-N encrypted to our
                    %% own static key so we can validate integrity on return.
                    FakeDesc = #{
                        eph_priv => element(2, i2p_crypto:x25519_keygen()),
                        hop_pub => maps:get(static_pub, Local),
                        id_hash => OurHash
                    },
                    {EncRecords, AllKeys} =
                        i2p_ecies:encrypt_build_records(
                            RealDescs ++ [FakeDesc], Plaintexts, none
                        ),
                    {HopKeys, [_FakeKey]} = lists:split(Len, AllKeys),
                    STBMsg = i2p_i2np:short_tunnel_build(EncRecords),
                    #{hop_pub := IbgwPub, id_hash := IbgwHash} = hd(RealDescs),
                    i2p_log:debug(inbound_build_dispatch, #{
                        msg_id => MsgID,
                        ibgw => IbgwHash,
                        hops => SelectedHashes,
                        has_router => i2p_netdb_srv:has_router(IbgwHash)
                    }),
                    GarlicClove = #{
                        %% LOCAL, not {router, IbgwHash}: the Noise-N envelope
                        %% is already router-directed, and i2pd's ECIES clove
                        %% handler discards router-delivered cloves (see the
                        %% module doc) — the STB would never reach its build
                        %% machinery and no reply could ever return.
                        delivery => local,
                        type => 25,
                        msg_id => MsgID,
                        expiration => erlang:system_time(millisecond) div 1000 + 60,
                        data => maps:get(body, STBMsg)
                    },
                    GarlicMsg = i2p_garlic:wrap_router([GarlicClove], IbgwPub),
                    i2p_peer:send_when_ready(IbgwHash, GarlicMsg),
                    %% The nearest hop (the last record's next hop) is the one
                    %% that hands the returning STB to us directly. With no
                    %% session to us it can only do that by dialing our
                    %% RouterInfo, and a firewalled RI advertises nothing
                    %% dialable, so the reply is dropped unless a session
                    %% already exists. Ask for one now; the dial runs while
                    %% the request travels the path.
                    NearestHash = hd(SelectedHashes),
                    request_reply_peer(NearestHash),
                    TimerRef = erlang:send_after(?BUILD_TIMEOUT_MS, self(), {build_timeout, MsgID}),
                    Build = #{
                        tunnel_ids => TunnelIds,
                        router_hashes => lists:reverse(SelectedHashes),
                        hop_keys => HopKeys,
                        timer_ref => TimerRef,
                        pool => Pool,
                        reply_hop => NearestHash
                    },
                    State#{
                        pending_in := maps:put(MsgID, Build, PendingIn),
                        next_tunnel_id := Base + Len + 1
                    };
                error ->
                    State
            end
    end.

-doc """
Process an OutboundTunnelBuildReply (type 26) for one of our pending builds.

Input: `Msg` — the OTBRM I2NP message; `State` — the manager state.
Output: the state with the matched pending build removed and, when the reply
validates, the activated tunnel added. Outbound creators store the build in
`pending`; inbound creators store it in `pending_in` (the same reply may reach
us as an OTBRM rather than a returned STB). Unmatched message IDs leave the
state unchanged.
""".
-spec handle_otbrm(map(), i2p_tunnel_srv:tunnel_srv_state()) ->
    i2p_tunnel_srv:tunnel_srv_state().
handle_otbrm(Msg, State) ->
    MsgID = maps:get(msg_id, Msg, undefined),
    #{pending := Pending, pending_in := PendingIn} = State,
    case maps:find(MsgID, Pending) of
        {ok, Build} ->
            _ = erlang:cancel_timer(maps:get(timer_ref, Build)),
            State0 = State#{pending := maps:remove(MsgID, Pending)},
            case i2p_i2np:decode_outbound_tunnel_build_reply(maps:get(body, Msg)) of
                {ok, #{records := Records}} ->
                    finish_build(Build, Records, State0);
                error ->
                    State0
            end;
        error ->
            case maps:find(MsgID, PendingIn) of
                {ok, BuildIn} ->
                    _ = erlang:cancel_timer(maps:get(timer_ref, BuildIn)),
                    State0 = State#{pending_in := maps:remove(MsgID, PendingIn)},
                    case i2p_i2np:decode_outbound_tunnel_build_reply(maps:get(body, Msg)) of
                        {ok, #{records := Records}} ->
                            finish_inbound(BuildIn, Records, State0);
                        error ->
                            logger:info(
                                "tunnel build invalid: inbound OTBRM reply decode failed (msg_id=~p)",
                                [MsgID]
                            ),
                            i2p_tunnel_outcome:failed(inbound, invalid),
                            State0
                    end;
                error ->
                    State
            end
    end.

-doc """
Validate our own returning ShortTunnelBuild: an inbound build's modified
type-25 message has come back over the wire.

Input: `Msg` — the returned STB I2NP message; `State` — the manager state.
Output: the state with the pending inbound build removed and, when all reply
layers peel cleanly, the activated local inbound tunnel added.
""".
-spec handle_returned_stb(map(), i2p_tunnel_srv:tunnel_srv_state()) ->
    i2p_tunnel_srv:tunnel_srv_state().
handle_returned_stb(Msg, State) ->
    MsgID = maps:get(msg_id, Msg),
    #{pending_in := PendingIn} = State,
    case maps:find(MsgID, PendingIn) of
        error ->
            %% No pending inbound build for this message id: a stale or
            %% duplicate returned STB. Nothing to activate; do not crash.
            i2p_log:debug(returned_stb_unmatched, #{msg_id => MsgID}),
            State;
        {ok, Build} ->
            _ = erlang:cancel_timer(maps:get(timer_ref, Build)),
            State0 = State#{pending_in := maps:remove(MsgID, PendingIn)},
            case i2p_i2np:decode_short_tunnel_build(maps:get(body, Msg)) of
                {ok, #{records := Records}} ->
                    finish_inbound(Build, Records, State0);
                error ->
                    %% A returned STB we cannot decode is a build that did not
                    %% produce a usable tunnel: charge and announce it so the
                    %% failure is visible instead of being silently dropped.
                    logger:info("tunnel build invalid: returned STB decode failed (msg_id=~p)", [
                        MsgID
                    ]),
                    i2p_tunnel_outcome:failed(inbound, invalid),
                    State0
            end
    end.

-doc "A fresh random 32-bit tunnel-ID base for a new build batch.".
-spec generate_tunnel_id_base() -> non_neg_integer().
generate_tunnel_id_base() ->
    <<Base:32/big>> = crypto:strong_rand_bytes(4),
    Base band ?MAX_TUNNEL_ID.

-doc """
Charge a timed-out build to its pool and remember the gateway hop.

Input: `Pool` — the pool the build belonged to; `FirstHop` — the router the
sealed build was handed to and whose reply never arrived; `State` — the manager
state. Output: the state with that pool's streak incremented. The pause grows
by one tick per timeout past `?BACKOFF_AFTER`, capped at
`?BACKOFF_MAX_PAUSED_TICKS`; earlier timeouts leave it at zero so one slow peer
does not stall the pool.
""".
-spec note_timeout(pool(), i2p_crypto:hash(), i2p_tunnel_srv:tunnel_srv_state()) ->
    i2p_tunnel_srv:tunnel_srv_state().
note_timeout(Pool, FirstHop, State) ->
    Backoffs = maps:get(build_backoff, State, #{}),
    Previous = maps:get(Pool, Backoffs, #{failures => 0}),
    Failures = maps:get(failures, Previous) + 1,
    ok = i2p_peer_rep:build_failed(FirstHop),
    PausedTicks =
        case Failures >= ?BACKOFF_AFTER of
            true -> min(?BACKOFF_MAX_PAUSED_TICKS, Failures - ?BACKOFF_AFTER + 1);
            false -> 0
        end,
    Entry = #{failures => Failures, paused_ticks => PausedTicks, last_hop => FirstHop},
    State#{build_backoff := maps:put(Pool, Entry, Backoffs)}.

-doc """
Forget a pool's timeout streak after a successful build.

Input: `Pool` and `State`. Output: the state with that pool's entry removed.
A build that completed proves the path works, so every paused tick and every
failure in the streak is stale from that moment.
""".
-spec clear_backoff(pool(), i2p_tunnel_srv:tunnel_srv_state()) ->
    i2p_tunnel_srv:tunnel_srv_state().
clear_backoff(Pool, State) ->
    State#{build_backoff := maps:remove(Pool, maps:get(build_backoff, State, #{}))}.

-doc """
Whether a pool's tick arms must skip this round.

Input: `Pool` and `State`. Output: `true` while the pool has paused ticks left.
Both arms of a pool share the answer: an outbound build with no reply path
falls back to an inbound build in the same pool, so pausing only one arm would
leave the fallback free to build anyway.
""".
-spec backoff_active(pool(), i2p_tunnel_srv:tunnel_srv_state()) -> boolean().
backoff_active(Pool, State) ->
    Entry = maps:get(Pool, maps:get(build_backoff, State, #{}), #{paused_ticks => 0}),
    maps:get(paused_ticks, Entry) > 0.

-doc """
Decay every pool's pause by one tick.

Input: `State`. Output: the state with each paused tick count floored at zero.
Called once per pool tick, before the arms run, so a pause of N skips N rounds.
""".
-spec tick_backoff(i2p_tunnel_srv:tunnel_srv_state()) -> i2p_tunnel_srv:tunnel_srv_state().
tick_backoff(State) ->
    Decay = fun(_Pool, #{paused_ticks := Paused} = Entry) ->
        Entry#{paused_ticks := max(0, Paused - 1)}
    end,
    State#{build_backoff := maps:map(Decay, maps:get(build_backoff, State, #{}))}.

%%%%%%% %%% Internal %%%%%%%

%% select_hops/3 — distance-ordered hop candidates with unreliable peers
%% skipped when reliable alternatives exist. Fetches a handful more than `Len`
%% closest candidates so an avoided peer can be replaced by a slightly farther
%% reliable one, then tops up from the avoided set when the NetDb cannot
%% supply `Len` reliable hops (a build must never starve over reputation).
%% Without the reliability store running, `f:i2p_peer_rep:avoided/1` answers
%% `false` for everyone and the first `Len` closest are returned, unchanged
%% from distance-only selection.
%%
%% `Excluded` is the pool's most recent build-timeout first hop: it is skipped
%% exactly like an avoided peer, so the retry after a timeout does not go back
%% to the peer that just failed. It is a preference, not a hard filter, for the
%% same reason as avoidance: a small NetDb must still be able to build.
%%
%% Candidates without a usable address (no published NTCP2 or SSU2 address, or
%% carrying the unreachable/hidden caps `U`/`H`) are dropped before selection,
%% matching i2pd, which never uses such routers as tunnel hops. When no usable
%% router exists at all, selection falls back to the full candidate set so a
%% build is never starved over address availability. Congestion caps do not
%% disqualify a peer: `f:order_hops/2` ranks `D`/`E` behind clean peers and `G`
%% last, the i2pd preference expressed as an ordering rather than a filter.
%%
%% The final order (see `f:order_hops/2`) puts connected peers first and keeps
%% the hops of one path spread across IPv4 /16s - both are preferences, never
%% hard filters, so a small NetDb still builds.
-spec select_hops(i2p_crypto:hash(), pos_integer(), #{i2p_crypto:hash() => true}) ->
    [i2p_crypto:hash()].
select_hops(OurHash, Len, Excluded) ->
    Candidates = i2p_netdb_srv:closest(OurHash, Len + 1 + ?SELECT_MARGIN) -- [OurHash],
    Usable = [H || H <- Candidates, usable_hop(H)],
    Pool =
        case Usable of
            [] -> Candidates;
            _ -> Usable
        end,
    {Reliable, Avoided} = lists:partition(
        fun(Hash) -> not i2p_peer_rep:avoided(Hash) andalso not maps:is_key(Hash, Excluded) end,
        Pool
    ),
    TopUp = lists:sublist(Avoided, max(0, Len - length(Reliable))),
    Connected = maps:from_keys(connected_peers(), true),
    order_hops(
        [
            {H, maps:is_key(H, Connected), subnet_of(H), congestion_rank(H)}
         || H <- Reliable ++ TopUp
        ],
        Len
    ).

%% connected_peers/0 — peers with a live session, or none when the peer
%% manager is not running or is too busy to answer.
-spec connected_peers() -> [i2p_crypto:hash()].
connected_peers() ->
    try i2p_peer:connected_peers() of
        Hashes -> Hashes
    catch
        exit:_ -> []
    end.

%% subnet_of/1 — the peer's IPv4 /16, when it publishes one.
-spec subnet_of(i2p_crypto:hash()) -> {byte(), byte()} | undefined.
subnet_of(Hash) ->
    case i2p_netdb_srv:find(Hash) of
        {ok, RI} -> host_subnet(i2p_router_info:addresses(RI));
        not_found -> undefined
    end.

-spec host_subnet([map()]) -> {byte(), byte()} | undefined.
host_subnet([]) ->
    undefined;
host_subnet([#{options := Options} | Rest]) ->
    case maps:get(<<"host">>, Options, undefined) of
        Host when is_binary(Host) ->
            case inet:parse_ipv4strict_address(binary_to_list(Host)) of
                {ok, {A, B, _C, _D}} -> {A, B};
                {error, _} -> host_subnet(Rest)
            end;
        _ ->
            host_subnet(Rest)
    end;
host_subnet([_ | Rest]) ->
    host_subnet(Rest).

%% congestion_rank/1 — the peer's advertised congestion: 0 none, 1 `D`
%% (medium), 2 `E` (high), 3 `G` (reject all).
-spec congestion_rank(i2p_crypto:hash()) -> 0..3.
congestion_rank(Hash) ->
    case i2p_netdb_srv:find(Hash) of
        {ok, RI} -> caps_congestion(maps:get(<<"caps">>, i2p_router_info:options(RI), <<>>));
        not_found -> 0
    end.

-spec caps_congestion(binary()) -> 0..3.
caps_congestion(Caps) ->
    lists:foldl(
        fun({Letter, Rank}, Acc) ->
            case binary:match(Caps, Letter) of
                nomatch -> Acc;
                _ -> max(Acc, Rank)
            end
        end,
        0,
        [{<<$D>>, 1}, {<<$E>>, 2}, {<<$G>>, 3}]
    ).

-doc """
Order hop candidates for one tunnel path.

Three preferences, applied in this order: advertised congestion (a peer
carrying `G` - rejecting everything - sorts behind everyone; `E` and `D`
behind clean peers), a connected peer as the first hop (the build message is
handed to the first hop, so a live session avoids a cold dial and gives the
reply a path back), and path diversity (a hop whose IPv4 /16 is already taken
is skipped while alternatives remain, with skipped hops filling in only when
the path would otherwise be short).

Every rule is a preference, never a hard filter: a small NetDb still builds.

Exported for tests: the rules are pure, and the NetDb and peer lookups that
feed them stay in `f:select_hops/3`.
""".
-spec order_hops(
    [{i2p_crypto:hash(), boolean(), {byte(), byte()} | undefined, 0..3}], pos_integer()
) ->
    [i2p_crypto:hash()].
order_hops(Candidates, Len) ->
    ByCongestion = lists:sort(
        fun({_H1, _C1, _S1, R1}, {_H2, _C2, _S2, R2}) -> R1 =< R2 end, Candidates
    ),
    Ordered = connected_first(ByCongestion),
    {Picked, Skipped} = take_diverse(Ordered, Len, [], []),
    Remaining = max(0, Len - length(Picked)),
    [H || {H, _} <- lists:reverse(Picked)] ++
        lists:sublist([H || {H, _} <- lists:reverse(Skipped)], Remaining).

%% connected_first/1 — hoist the first connected peer to the head, keeping
%% every other candidate's order. Only the first hop's connectivity matters.
connected_first(Hops) ->
    case [C || C = {_H, true, _S, _R} <- Hops] of
        [Best | _] -> [Best | [C || C <- Hops, C =/= Best]];
        [] -> Hops
    end.

%% take_diverse/4 — walk the ordered hops, taking at most one per subnet.
take_diverse(_Ordered, 0, Picked, Skipped) ->
    {Picked, Skipped};
take_diverse([], _Len, Picked, Skipped) ->
    {Picked, Skipped};
take_diverse([{H, _Connected, Subnet, _Rank} | Rest], Len, Picked, Skipped) ->
    Used = [S || {_, S} <- Picked, S =/= undefined],
    case Subnet =:= undefined orelse not lists:member(Subnet, Used) of
        true -> take_diverse(Rest, Len - 1, [{H, Subnet} | Picked], Skipped);
        false -> take_diverse(Rest, Len, Picked, [{H, Subnet} | Skipped])
    end.

%% failed_hops/2 — the first hop of the pool's most recent timed-out build.
-spec failed_hops(pool(), i2p_tunnel_srv:tunnel_srv_state()) ->
    #{i2p_crypto:hash() => true}.
failed_hops(Pool, State) ->
    Entry = maps:get(Pool, maps:get(build_backoff, State, #{}), #{}),
    case maps:find(last_hop, Entry) of
        {ok, Hop} -> #{Hop => true};
        error -> #{}
    end.

%% usable_hop/1 — whether a router can actually be used as a tunnel hop: it
%% must carry no unreachable/hidden caps and publish at least one NTCP2 or
%% SSU2 address a peer can dial.
-spec usable_hop(i2p_crypto:hash()) -> boolean().
usable_hop(Hash) ->
    case i2p_netdb_srv:find(Hash) of
        {ok, RI} -> usable_router(RI);
        not_found -> false
    end.

%% usable_router/1 — router-level predicate behind `f:usable_hop/1`.
-spec usable_router(i2p_router_info:router_info()) -> boolean().
usable_router(RI) ->
    Caps = maps:get(<<"caps">>, i2p_router_info:options(RI), <<>>),
    case caps_unreachable(Caps) of
        true ->
            false;
        false ->
            has_published_ntcp2(RI) orelse has_published_ssu2(RI)
    end.

%% has_published_ntcp2/1 — at least one NTCP2 address carrying a host and not
%% marked unreachable at the address level.
-spec has_published_ntcp2(i2p_router_info:router_info()) -> boolean().
has_published_ntcp2(RI) ->
    lists:any(
        fun(Addr) ->
            maps:get(transport, Addr, undefined) =:= <<"NTCP2">> andalso
                maps:is_key(<<"host">>, maps:get(options, Addr, #{})) andalso
                not addr_caps_unreachable(maps:get(options, Addr, #{}))
        end,
        i2p_router_info:addresses(RI)
    ).

%% has_published_ssu2/1 — an SSU2 address reporting a published host/port.
-spec has_published_ssu2(i2p_router_info:router_info()) -> boolean().
has_published_ssu2(RI) ->
    case i2p_router_info:ssu2_address_options(RI) of
        {ok, #{published := true}} -> true;
        _ -> false
    end.

%% caps_unreachable/1 — router-level caps containing U or H.
-spec caps_unreachable(binary()) -> boolean().
caps_unreachable(Caps) ->
    binary:match(Caps, <<$U>>) =/= nomatch orelse
        binary:match(Caps, <<$H>>) =/= nomatch.

%% addr_caps_unreachable/1 — address-level caps containing U or H.
-spec addr_caps_unreachable(map()) -> boolean().
addr_caps_unreachable(Opts) ->
    Caps = maps:get(<<"caps">>, Opts, <<>>),
    caps_unreachable(Caps).

%% pick_reply_path/2 — the OBEP sends the OTBRM back through one of our
%% active inbound tunnels; its gateway hop and receive ID name the path.
%% Exploratory builds prefer an exploratory inbound tunnel so the lookup pool
%% stays self-contained, falling back to the client pool only when no
%% exploratory inbound is active. With no active inbound tunnel the first
%% attempts still fail so the caller builds the missing reply path; once the
%% pool has timed out `?BACKOFF_AFTER` times in a row, the reply goes straight
%% to our router (tunnel ID 0) instead. That bounded fallback keeps outbound
%% builds from being starved when every inbound build fails, at the price of
%% naming our router hash in the OBEP's record only after normal replies have
%% already proved unreliable.
-spec pick_reply_path(i2p_tunnel_srv:tunnel_srv_state(), pool()) ->
    {ok, {i2p_crypto:hash(), 0..16#FFFFFFFF}} | error.
pick_reply_path(#{local := Local} = State, Pool) ->
    OurHash = maps:get(hash, Local),
    InboundMap =
        case Pool of
            exploratory ->
                case maps:get(exploratory_in, State, #{}) of
                    M when map_size(M) > 0 ->
                        M;
                    _ ->
                        maps:get(inbound, State, #{})
                end;
            client ->
                maps:get(inbound, State, #{})
        end,
    case map_size(InboundMap) of
        0 ->
            case direct_reply_allowed(Pool, State) of
                true -> {ok, {OurHash, 0}};
                false -> error
            end;
        _ ->
            [Entry | _] = maps:values(InboundMap),
            #{router_hashes := [IbgwHash | _], tunnel_ids := [IbgwRecvID | _]} = Entry,
            {ok, {IbgwHash, IbgwRecvID}}
    end.

%% direct_reply_allowed/2 — whether a pool's consecutive-timeout streak has
%% reached the point where direct router delivery is preferable to another
%% inbound attempt. A successful build clears the streak, so the fallback
%% switches itself off as soon as an inbound reply path works again.
-spec direct_reply_allowed(pool(), i2p_tunnel_srv:tunnel_srv_state()) -> boolean().
direct_reply_allowed(Pool, State) ->
    Backoffs = maps:get(build_backoff, State, #{}),
    Entry = maps:get(Pool, Backoffs, #{failures => 0}),
    maps:get(failures, Entry, 0) >= ?BACKOFF_AFTER.

%% request_reply_peer/1 - ask the peer manager for a session with the hop
%% that must deliver a build reply to us. `i2p_peer:publish/1` is a cast whose
%% handler does the NetDb-aware demand dial, so this never blocks the tunnel
%% manager on the peer manager (which calls back into it). Counted so a live
%% run can tell whether the last-mile dial was even requested.
-spec request_reply_peer(i2p_crypto:hash()) -> ok.
request_reply_peer(Hash) ->
    i2p_counters:add(tunnel_build_reply_peer_requests, 1),
    i2p_peer:publish(Hash).

-spec do_build_outbound(
    [i2p_crypto:hash()],
    non_neg_integer(),
    {i2p_crypto:hash(), 0..16#FFFFFFFF},
    i2p_tunnel_srv:tunnel_srv_state(),
    pos_integer(),
    pool()
) -> i2p_tunnel_srv:tunnel_srv_state().
do_build_outbound(SelectedHashes, Base, {ReplyHash, ReplyTunID}, State, Len, Pool) ->
    #{pending := Pending} = State,
    TunnelIds = [Base + I || I <- lists:seq(0, Len - 1)],
    case extract_hop_descs(SelectedHashes) of
        {ok, HopDescs} ->
            MsgID = i2p_i2np:fresh_msg_id(),
            %% HopDescs comes back reversed (farthest hop first, the outbound
            %% gateway the STB is delivered to), so the records' next-hop
            %% chains must follow the same order: OBGW → … → OBEP.
            Plaintexts = build_plaintext_records(
                TunnelIds, lists:reverse(SelectedHashes), ReplyHash, ReplyTunID, Len, MsgID
            ),
            ObepPos = Len - 1,
            {EncRecords, CreatorHops} =
                i2p_ecies:encrypt_build_records(HopDescs, Plaintexts, ObepPos),
            STBMsg = i2p_i2np:short_tunnel_build(EncRecords),
            #{hop_pub := FirstPub, id_hash := FirstHash} = hd(HopDescs),
            GarlicClove = #{
                %% LOCAL, not {router, FirstHash}: see the inbound build's
                %% clove — i2pd's ECIES handler drops router-delivered cloves,
                %% so the STB would never reach the OBEP's build machinery.
                delivery => local,
                type => 25,
                msg_id => MsgID,
                expiration => erlang:system_time(millisecond) div 1000 + 60,
                data => maps:get(body, STBMsg)
            },
            GarlicMsg = i2p_garlic:wrap_router([GarlicClove], FirstPub),
            i2p_peer:send_when_ready(FirstHash, GarlicMsg),
            %% A direct reply path names our own router, so the endpoint
            %% record's hop (the OBEP, first in the distance-ordered list
            %% because the records are built reversed) is the one that must
            %% reach us. Same last-mile guarantee as the inbound build's
            %% nearest hop.
            ObepHash = hd(SelectedHashes),
            case ReplyHash =:= maps:get(hash, maps:get(local, State)) of
                true -> request_reply_peer(ObepHash);
                false -> ok
            end,
            TimerRef = erlang:send_after(?BUILD_TIMEOUT_MS, self(), {build_timeout, MsgID}),
            Build = #{
                tunnel_ids => TunnelIds,
                router_hashes => lists:reverse(SelectedHashes),
                hop_keys => CreatorHops,
                timer_ref => TimerRef,
                pool => Pool,
                reply_path => {ReplyHash, ReplyTunID},
                reply_hop => ObepHash
            },
            State#{
                pending := maps:put(MsgID, Build, Pending),
                next_tunnel_id := Base + Len
            };
        error ->
            State
    end.

-spec extract_hop_descs([i2p_crypto:hash()]) -> {ok, [i2p_ecies:hop_desc()]} | error.
extract_hop_descs(Hashes) ->
    lists:foldl(
        fun
            (_Hash, error) ->
                error;
            (Hash, {ok, Acc}) ->
                case i2p_netdb_srv:find(Hash) of
                    {ok, RI} ->
                        Identity = i2p_router_info:identity(RI),
                        HopPub = i2p_keys:public_key(Identity),
                        {_EphPub, EphPriv} = i2p_crypto:x25519_keygen(),
                        {ok, [
                            #{
                                eph_priv => EphPriv,
                                hop_pub => HopPub,
                                id_hash => i2p_router_info:hash(RI)
                            }
                            | Acc
                        ]};
                    not_found ->
                        error
                end
        end,
        {ok, []},
        Hashes
    ).

-doc """
The creator's plaintext tunnel-request records for an outbound tunnel of
`Len` remote hops: `TunnelIds` the tunnel's receive IDs, `HopHashes` the
hashes of the hops in tunnel order, `ReplyHash`/`ReplyTunID` the reply
address the endpoint record names, and `MsgID` the build message ID.

The tunnel's gateway record (the first, `I = 0`) carries the Prop168
build-options Mapping from `i2p_tunnel:build_options/1` — the creator's
capacity probe, so gateways reply with their capacity (`b`) and the
creator records the minimum reported value in the tunnel entry.
""".
-spec build_plaintext_records(
    [0..16#FFFFFFFF],
    [i2p_crypto:hash()],
    i2p_crypto:hash(),
    0..16#FFFFFFFF,
    pos_integer(),
    binary()
) ->
    [binary()].
build_plaintext_records(TunnelIds, HopHashes, ReplyHash, ReplyTunID, Len, MsgID) ->
    %% For hop i: RecvID = TunnelIds[i], NextID = TunnelIds[i+1], NextHash = HopHashes[i+1]
    %% Last hop (endpoint): NextID/NextHash name the reply path — the gateway
    %% of one of our active inbound tunnels (java: pairedTunnel peer(0) /
    %% receiveTunnelId(0)).
    lists:map(
        fun({I, {RecvID, _Hash}}) ->
            IsEndpoint = (I =:= Len - 1),
            %% The gateway record carries the Prop168 build options: the
            %% creator's capacity probe — `m` and `r` of 0, the tunnel asks
            %% gateways for their capacity (see the "Build Request Options"
            %% rule: "The participating router should include this if either
            %% 'm' or 'r' was specified") — so gateways reply with their
            %% `b` bandwidth figure and the creator records the minimum
            %% reported value in the tunnel entry.
            Opts =
                case I of
                    0 ->
                        #{options => i2p_tunnel:build_options(#{m => 0, r => 0})};
                    _ ->
                        #{}
                end,
            case IsEndpoint of
                true ->
                    i2p_tunnel:build_request_record(
                        RecvID,
                        ReplyTunID,
                        ReplyHash,
                        Opts#{endpoint => true, msg_id => MsgID}
                    );
                false ->
                    NextID = lists:nth(I + 2, TunnelIds),
                    NextHash = lists:nth(I + 2, HopHashes),
                    i2p_tunnel:build_request_record(RecvID, NextID, NextHash, Opts#{msg_id => MsgID})
            end
        end,
        lists:zip(lists:seq(0, Len - 1), lists:zip(TunnelIds, HopHashes))
    ).

-spec finish_build(
    i2p_tunnel_srv:pending_build(), [binary()], i2p_tunnel_srv:tunnel_srv_state()
) -> i2p_tunnel_srv:tunnel_srv_state().
finish_build(Build, Records, State) ->
    Pool = maps:get(pool, Build, client),
    {PoolMapKey, PoolMap} = pool_map(State, Pool, outbound),
    HopKeys = maps:get(hop_keys, Build),
    case i2p_tunnel:process_otbrm(Records, HopKeys) of
        {ok, Plains} ->
            Rets = [Ret || <<_:?REPLY_RET_OFFSET/binary, Ret:8>> <- Plains],
            Bandwidth = min_reply_bandwidth(Plains),
            case lists:all(fun(R) -> R =:= 0 end, Rets) of
                true ->
                    Entry = #{
                        tunnel_ids => maps:get(tunnel_ids, Build),
                        router_hashes => maps:get(router_hashes, Build),
                        layers =>
                            [
                                #{layer_key => LK, iv_key => IVK}
                             || #{layer_key := LK, iv_key := IVK} <- HopKeys
                            ],
                        bandwidth => Bandwidth,
                        built_at => erlang:system_time(second)
                    },
                    FirstTunID = hd(maps:get(tunnel_ids, Build)),
                    i2p_tunnel_outcome:built(
                        outbound, length(maps:get(router_hashes, Build))
                    ),
                    (clear_backoff(Pool, State))#{
                        PoolMapKey := maps:put(FirstTunID, Entry, PoolMap)
                    };
                false ->
                    %% At least one hop rejected or dropped silently; the
                    %% tunnel is unusable — drop the whole build.
                    RejectedHop = first_rejected_hop(Rets),
                    logger:info(
                        "tunnel build rejected: outbound hop ~p of ~p returned ~p",
                        [RejectedHop, length(Rets), lists:nth(RejectedHop, Rets)]
                    ),
                    i2p_tunnel_outcome:failed(outbound, rejected),
                    State
            end;
        error ->
            logger:info("tunnel build invalid: outbound reply decode failed"),
            i2p_tunnel_outcome:failed(outbound, invalid),
            State
    end.

%% build_inbound_plaintext_records/4 — records for an inbound tunnel of
%% `Len` remote hops.
%% Data path is IBGW (farthest) → … → nearest → us; the build travels the
%% same direction as the records' next pointers (toward us), so:
%%   hop 0 (IBGW):  gateway flag set, next = hop 1
%%   middle hops:   next = following hop
%%   last hop:      next = us (the creator) at our own receive ID `Base + Len`
%%                  — nonzero, as the spec requires (not tunnel ID 0)
%%   fake slot:     addressed to us by hash prefix only; contents arbitrary
-spec build_inbound_plaintext_records(
    [0..16#FFFFFFFF], [i2p_crypto:hash()], i2p_crypto:hash(), pos_integer(), binary()
) ->
    [binary()].
build_inbound_plaintext_records(TunnelIds, HopHashes, OurHash, Len, MsgID) ->
    RecvIds = lists:sublist(TunnelIds, Len),
    OurRecvID = lists:last(TunnelIds),
    lists:map(
        fun({I, RecvID}) ->
            Gateway = (I =:= 0),
            IsLast = (I =:= Len - 1),
            case IsLast of
                true ->
                    i2p_tunnel:build_request_record(RecvID, OurRecvID, OurHash, #{
                        gateway => Gateway,
                        msg_id => MsgID
                    });
                false ->
                    NextID = lists:nth(I + 2, TunnelIds),
                    NextHash = lists:nth(I + 2, HopHashes),
                    i2p_tunnel:build_request_record(RecvID, NextID, NextHash, #{
                        gateway => Gateway,
                        msg_id => MsgID
                    })
            end
        end,
        lists:zip(lists:seq(0, Len - 1), RecvIds)
    ) ++ [crypto:strong_rand_bytes(154)].

%% finish_inbound/3 — validate our returning STB: peel the real slots'
%% surviving relay layers, require all-zero ret codes, and open our fake
%% record (its Noise-N layers cancel pairwise, leaving our ciphertext).
-spec finish_inbound(
    i2p_tunnel_srv:pending_inbound(), [binary()], i2p_tunnel_srv:tunnel_srv_state()
) -> i2p_tunnel_srv:tunnel_srv_state().
finish_inbound(Build, Records, State) ->
    Pool = maps:get(pool, Build, client),
    {PoolMapKey, PoolMap} = pool_map(State, Pool, inbound),
    HopKeys = maps:get(hop_keys, Build),
    #{local := Local} = State,
    NumReal = length(HopKeys),
    case process_inbound_records(Records, NumReal, HopKeys, Local) of
        error ->
            logger:info("tunnel build invalid: inbound record processing failed"),
            i2p_tunnel_outcome:failed(inbound, invalid),
            State;
        ok ->
            OurRecvID = lists:last(maps:get(tunnel_ids, Build)),
            Entry = #{
                tunnel_ids => maps:get(tunnel_ids, Build),
                router_hashes => maps:get(router_hashes, Build),
                layers =>
                    [
                        #{layer_key => LK, iv_key => IVK}
                     || #{layer_key := LK, iv_key := IVK} <- HopKeys
                    ],
                frag_map => #{},
                built_at => erlang:system_time(second)
            },
            i2p_tunnel_outcome:built(inbound, NumReal),
            (clear_backoff(Pool, State))#{
                PoolMapKey := maps:put(OurRecvID, Entry, PoolMap)
            }
    end.

%% pool_map/3 — which state map a finished build activates in, tagged by
%% pool and direction: `client` → `tunnels` / `inbound`, `exploratory` →
%% `exploratory` / `exploratory_in`.
-spec pool_map(i2p_tunnel_srv:tunnel_srv_state(), pool(), outbound | inbound) ->
    {atom(), map()}.
pool_map(State, Pool, Direction) ->
    {Key, Map} =
        case {Pool, Direction} of
            {client, outbound} -> {tunnels, maps:get(tunnels, State, #{})};
            {client, inbound} -> {inbound, maps:get(inbound, State, #{})};
            {exploratory, outbound} -> {exploratory, maps:get(exploratory, State, #{})};
            {exploratory, inbound} -> {exploratory_in, maps:get(exploratory_in, State, #{})}
        end,
    {Key, Map}.

%% process_inbound_records/4 — peel + ret-check the real slots and Noise-open
%% the fake record. Any failure invalidates the whole build.
-spec process_inbound_records([binary()], non_neg_integer(), [i2p_ecies:hop_build_keys()], map()) ->
    ok | error.
process_inbound_records(Records, NumReal, _HopKeys, _Local) when
    NumReal > length(Records)
->
    error;
process_inbound_records(Records, NumReal, HopKeys, Local) ->
    {RealRecords, [FakeRecord]} = lists:split(NumReal, Records),
    case i2p_tunnel:process_otbrm(RealRecords, HopKeys) of
        error ->
            error;
        {ok, Plains} ->
            Rets = [Ret || <<_:?REPLY_RET_OFFSET/binary, Ret:8>> <- Plains],
            FakeOk =
                i2p_ecies:decrypt_build_request_record(
                    maps:get(static_priv, Local),
                    maps:get(static_pub, Local),
                    FakeRecord
                ),
            case {lists:all(fun(R) -> R =:= 0 end, Rets), FakeOk} of
                {true, {ok, _, _, _}} -> ok;
                _ -> error
            end
    end.

%% first_rejected_hop/1 — 1-based index of the first non-zero ret code in an
%% outbound build reply; `1` when none is non-zero (should not happen on the
%% rejected path, but keeps the index in range).
-spec first_rejected_hop([non_neg_integer()]) -> pos_integer().
first_rejected_hop(Rets) ->
    case lists:dropwhile(fun(R) -> R =:= 0 end, Rets) of
        [] -> 1;
        _ -> length(Rets) - length(lists:dropwhile(fun(R) -> R =:= 0 end, Rets)) + 1
    end.

%%%%%%% %%% Prop168: hop `b` figures from the reply records %%%%%%%

%% min_reply_bandwidth/1 — the Prop168 `b` (KBps) reported by the hops' reply
%% records, the minimum of the reported values: the tunnel is only as
%% available as its narrowest reporting hop. `undefined` when no hop
%% reported one.
-spec min_reply_bandwidth([binary()]) -> non_neg_integer() | undefined.
min_reply_bandwidth(Plains) ->
    Values = [B || B <- [parse_reply_bandwidth(P) || P <- Plains], B =/= undefined],
    case Values of
        [] -> undefined;
        _ -> lists:min(Values)
    end.

%% parse_reply_bandwidth/1 — the Prop168 `b` option (KBps, decimal string)
%% from a hop's reply-record plaintext (202 bytes), or `undefined` when the
%% hop replied without one. The Mapping sits at offset 0 of the plaintext
%% ("0-x Tunnel Build Reply Options (Mapping)").
-spec parse_reply_bandwidth(binary()) -> non_neg_integer() | undefined.
parse_reply_bandwidth(<<MapSize:16/big, Pairs:MapSize/binary, _Pad/binary>>) when MapSize =< 201 ->
    case parse_reply_mapping(Pairs, #{}) of
        #{<<"b">> := Bin} -> reply_b(Bin);
        _ -> undefined
    end;
parse_reply_bandwidth(_) ->
    undefined.

%% parse_reply_mapping/2 — the `k=v;` pair list of a reply-record Mapping;
%% same pair format as `m:i2p_router_info:encode_mapping_pair/2`.
-spec parse_reply_mapping(binary(), i2p_router_info:mapping()) -> i2p_router_info:mapping().
parse_reply_mapping(<<>>, Acc) ->
    Acc;
parse_reply_mapping(
    <<KeyLen:8, Key:KeyLen/binary, $=, ValLen:8, Val:ValLen/binary, $;, Rest/binary>>, Acc
) ->
    parse_reply_mapping(Rest, Acc#{Key => Val});
parse_reply_mapping(_, _) ->
    error(badarg).

%% reply_b/1 — the `b` value as a non_neg_integer; `undefined` when it is
%% not a well-formed decimal string. External input, so the one justified
%% catch.
-spec reply_b(binary()) -> non_neg_integer() | undefined.
reply_b(Bin) ->
    try
        case binary_to_integer(Bin) of
            B when B >= 0 -> B;
            _ -> undefined
        end
    catch
        _:_ -> undefined
    end.
