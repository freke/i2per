-module(i2p_ssu2_reachability).

-moduledoc """
The router's inbound-reachability decision for SSU2 (firewalled-mode input).

Two layers, answering two different questions:

**The coarse verdict** (`f:status/0,1`: `firewalled | reachable | unknown`) is
the hysteresis-smoothed operational decision that drives the published address
form and the reachability caps. It starts `unknown` until a peer test moves it: `allow_private_host` now means
only "bind to a private address", and a firewalled demotion takes one concluded
`introducer_only`/`unreachable` test. `peertest_promote_after` consecutive
`reachable` conclusions promote it. The asymmetry follows from which mistake
costs more: wrongly believing we are firewalled means we publish introducers
and peers relay through us — degraded but working; wrongly believing we are
reachable means we advertise a dialable address, peers try it, fail, and
**nobody thinks to use a Charlie at all**, so intros break outright.

**The measured detail** (`f:detail/0`) is the latest concluded test per family:
a rung of the reachability ladder (`unknown` · `testing` · `unreachable` ·
`introducer_only` · `reachable`) and, when the chain broke, the typed reason
naming where. It moves with every test and is the raw measurement the coarse
verdict smooths.

Both are fed by `{peertest_result, AddrType, {Rung, Reason}}` events on the
`m:i2p_events` bus — one per concluded test — and the rung also by the
driver's `f:test_started/1` announcement when a test goes in flight. External
address observations from ordinary SSU2 sessions arrive as
`observed_external_address` events and are forwarded to the peer manager only
after two distinct peers have reported the same endpoint inside a bounded
window (#CEAGAC5). The
driver (the peer manager) initiates tests on every newly established SSU2
session plus a periodic re-test, drawing a fresh Bob each round, and never
while `allow_private_host` is set — the operator's assertion is the
short-circuit, and the reason `own_config` is what a profile pinned that way
reports.

A demotion also drives the published caps and, when introducers are available,
the firewalled-mode address swap, with the same asymmetry: the measured
verdict is written to app env `measured_reachability` for
`f:i2p_identity:local_caps/0` to read at use time, and the swap runs through
`f:i2p_peer:advertise_introducers/1` — so the published address form and the
caps can never contradict each other. A promotion restores both. Until the
relay machinery issues tags, no introducers exist, so the swap holds off and
the caps alone follow the verdict.

The coarse decision is published as `{reachability, ssu2, Status}` events
whenever it changes. `Status` is the aggregate over the IPv4 and IPv6
families: `firewalled` if either family is firewalled, `unknown` while neither
family is decided, otherwise `reachable`.
""".

-behaviour(gen_server).

%% API
-export([
    start_link/0,
    status/0,
    status/1,
    detail/0,
    test_started/1,
    consider_external_observation/4
]).
%% gen_server
-export([init/1, handle_call/3, handle_cast/2, handle_info/2, terminate/2]).

-define(FAMILIES, [ipv4, ipv6]).
%% Ordinary-session Address blocks are hints, not reachability results. A
%% published endpoint must be corroborated by two different peers inside this
%% window, and the endpoint may move at most once per publish interval. Both
%% are policy bounds, not wire-format values; i2pd is more trusting here.
-define(EXTERNAL_OBSERVATION_WINDOW_MS, 300000).
-define(EXTERNAL_OBSERVATION_MAX_SOURCES, 16).
-define(EXTERNAL_PUBLISH_INTERVAL_MS, 60000).

-doc "Start the reachability manager, registered locally as `?MODULE`.".
-spec start_link() -> {ok, pid()} | {error, term()}.
start_link() ->
    gen_server:start_link({local, ?MODULE}, ?MODULE, [], []).

-doc """
The aggregate inbound-reachability coarse verdict: `firewalled` | `reachable` |
`unknown` (see the module doc for the aggregation rule).
""".
-spec status() -> firewalled | reachable | unknown.
status() ->
    gen_server:call(?MODULE, status).

-doc "The per-family inbound-reachability coarse verdict for `AddrType`.".
-spec status(i2p_peertest:address_type()) -> firewalled | reachable | unknown.
status(AddrType) ->
    gen_server:call(?MODULE, {status, AddrType}).

-doc """
The measured reachability detail: the latest concluded test per family.

Output: a map `Family => #{rung => Rung, reason => Reason}` — the ladder rung
(`t:i2p_peertest:rung/0`) and, when the chain broke, the typed reason
(`t:i2p_peertest:reason/0`); an `undefined` reason means the test succeeded.
While a test is in flight the rung reads `testing`. The coarse verdict
(`f:status/0`) smooths this with hysteresis; this is the raw measurement.
""".
-spec detail() ->
    #{
        i2p_peertest:address_type() => #{
            rung => i2p_peertest:rung() | undefined,
            reason => i2p_peertest:reason() | undefined
        }
    }.
detail() ->
    gen_server:call(?MODULE, detail).

-doc """
Announce that a peer test started for `AddrType`, moving the family's rung to
`testing`. Best-effort: an absent manager is a skip rather than a raise — the
same announce contract as `f:i2p_events:notify/1`.
""".
-spec test_started(i2p_peertest:address_type()) -> ok.
test_started(AddrType) when AddrType =:= ipv4; AddrType =:= ipv6 ->
    case whereis(?MODULE) of
        undefined -> ok;
        _Pid -> gen_server:cast(?MODULE, {test_started, AddrType})
    end.

-doc """
Fold one ordinary-session endpoint observation into the manager state.

Input: `{IpBytes, Port}` from an Address block, the observing peer's source
(hash, or the session pid when no hash is known), a monotonic timestamp in
milliseconds, and the manager state. Output: the updated state. The peer
manager is asked to publish only when two distinct sources reported the same
endpoint inside the observation window and the publish interval has elapsed.
Only the host is forwarded: an established session's view of our source port is
not the port the listener binds, so it must not replace the published SSU2 port
(#XMTWNYY). The peer-test message-7 path remains the one that can move the port.
Exported so the debounce arithmetic is testable without booting a router; the
call to `m:i2p_peer` is the same best-effort forward the event handler uses.
""".
-spec consider_external_observation(
    {binary(), 1024..65535}, binary() | pid(), integer(), map()
) -> map().
consider_external_observation(Endpoint, Source, Now, State) ->
    Observations0 = prune_external_observations(Now, maps:get(external_observations, State, #{})),
    Observations1 = add_external_source(Endpoint, Source, Now, Observations0),
    Published = maps:get(external_published, State, undefined),
    Sources = maps:get(Endpoint, Observations1),
    case map_size(Sources) >= 2 andalso publish_allowed(Endpoint, Published, Now) of
        true ->
            {Ip, _Port} = Endpoint,
            forward_external_address(Ip, undefined),
            State#{
                external_observations := Observations1,
                external_published := #{endpoint => Endpoint, at => Now}
            };
        false ->
            State#{external_observations := Observations1}
    end.

init([]) ->
    %% Subscribe to the bus so peer-test results keep the decision fresh.
    %% Through the published entry point (#WGV1SZ7), which is bounded: a bus
    %% wedged by a subscriber that never returns would otherwise park the
    %% supervisor's own `init/1` here, and the router would never finish
    %% starting. A refusal is deliberately not fatal — the reachability decision
    %% still answers, it just stops tracking new peer tests, and the alternative
    %% is a router that does not boot at all.
    _ = i2p_events:subscribe(self()),
    State0 = #{
        families => boot_families(),
        emitted => undefined,
        external_observations => #{},
        external_published => undefined
    },
    %% The private-host boot emits its firewalled coarse now instead of waiting
    %% for the first peer test; a non-private boot is undecided, and an
    %% undecided decision is not an event (the shipped rule: `undefined` never
    %% emits — the first test announces the first measurement).
    {ok, boot_emit(State0)}.

handle_call(status, _From, State) ->
    {reply, aggregate_coarse(families(State)), State};
handle_call({status, AddrType}, _From, State) ->
    {reply, family_coarse(AddrType, families(State)), State};
handle_call(detail, _From, State) ->
    {reply, family_details(families(State)), State};
handle_call(_Other, _From, State) ->
    {reply, ok, State}.

handle_cast({test_started, AddrType}, State) ->
    {noreply, test_in_flight(AddrType, State)};
handle_cast(_Other, State) ->
    {noreply, State}.

handle_info({event, {peertest_result, AddrType, {Rung, Reason}}}, State) ->
    logger:info("SSU2 peer test ~p: rung=~p reason=~p", [AddrType, Rung, Reason]),
    {noreply, fold_result(AddrType, Rung, Reason, State)};
handle_info({event, {external_address, _AddrType, {Ip, Port}}}, State) ->
    forward_external_address(Ip, Port),
    {noreply, State};
handle_info({event, {observed_external_address, _AddrType, Endpoint, Source}}, State) ->
    {noreply,
        consider_external_observation(Endpoint, Source, erlang:monotonic_time(millisecond), State)};
handle_info(_Other, State) ->
    {noreply, State}.

terminate(_Reason, _State) ->
    _ = i2p_events:unsubscribe(self()),
    ok.

%% ----------------------------------------------------------------------
%% Boot

%% The boot state per family. The coarse is `firewalled` when the host is
%% private/loopback — such a router provably cannot be dialed inbound — and
%% undecided otherwise, waiting on the first test. The measured rung is
%% `unknown` with reason `own_config` under `allow_private_host`: the operator
%% asserted inbound is impossible, so no test ran, and that is the honest
%% answer for the shipped profile. A non-private boot runs tests, so its
%% reason is undefined until the first conclusion names one.
%% `allow_private_host` no longer short-circuits the reachability decision:
%% it means "bind to a private address", not "inbound is impossible". Peer
%% tests run and the measured verdict (not the operator's assertion) decides
%% firewalled vs reachable, so a NATed router with a public published address
%% is no longer pinned to `own_config` (#JNJ3AB6).
boot_families() ->
    maps:from_keys(?FAMILIES, #{
        coarse => undefined,
        rung => unknown,
        reason => undefined,
        consecutive => 0,
        in_flight => 0
    }).

boot_emit(State = #{families := Families}) ->
    case aggregate_coarse(Families) of
        firewalled -> emit_coarse(firewalled, State);
        _ -> State
    end.

%% ----------------------------------------------------------------------
%% The hysteresis

%% Fold one concluded test into its family. A `reachable` conclusion adds to
%% the consecutive count and promotes the coarse at `promote_after/0`; an
%% `introducer_only` or `unreachable` conclusion demotes it immediately — one
%% is enough, because a punch that did not land is the firewall evidence and
%% wrongly believing we are reachable is the expensive mistake. An `unknown`
%% conclusion (nothing arrived, the introducer rejected) is no evidence about
%% our reachability and moves neither the coarse nor the count — so a peer
%% that cannot run the test at all never demotes us.
fold_result(AddrType, Rung, Reason, State) when AddrType =:= ipv4; AddrType =:= ipv6 ->
    Family = maps:get(AddrType, families(State)),
    Family1 = Family#{
        rung => Rung,
        reason => Reason,
        in_flight => test_done(Family)
    },
    case Rung of
        reachable ->
            Cons = maps:get(consecutive, Family) + 1,
            Family2 = Family1#{consecutive => Cons},
            case Cons >= promote_after() of
                true -> conclude_promotion(AddrType, Family2, State);
                false -> put_family(AddrType, Family2, State)
            end;
        Rung when Rung =:= introducer_only; Rung =:= unreachable ->
            conclude_demotion(AddrType, Family1#{consecutive => 0}, State);
        _ ->
            %% `unknown` and anything else unnamed carries no evidence, so it
            %% neither moves the promotion streak nor resets it — matches the
            %% module documentation.
            put_family(AddrType, Family1, State)
    end.

test_done(Family) ->
    max(maps:get(in_flight, Family, 0) - 1, 0).

%% A family promoted to `reachable`: the coarse moves, the measured verdict
%% reaches the caps, and the published address is restored.
conclude_promotion(AddrType, Family, State) ->
    Was = maps:get(coarse, Family),
    State1 = put_family(AddrType, Family#{coarse => reachable}, State),
    State2 = emit_coarse_change(State1),
    case Was of
        reachable -> State2;
        _ -> drive_reachable(State2)
    end.

%% A family demoted: the coarse moves, the caps follow, and the address swap
%% runs when introducers are available.
conclude_demotion(AddrType, Family, State) ->
    Was = maps:get(coarse, Family),
    State1 = put_family(AddrType, Family#{coarse => firewalled}, State),
    State2 = emit_coarse_change(State1),
    case Was of
        firewalled -> State2;
        _ -> drive_firewalled(State2)
    end.

%% A test went in flight: the rung reads `testing` until its conclusion. The
%% coarse is untouched — a test in flight is not a verdict about anything, and
%% the coarse is the hysteresis-smoothed decision, not the last event.
test_in_flight(AddrType, State) when AddrType =:= ipv4; AddrType =:= ipv6 ->
    Families = families(State),
    Family = maps:get(AddrType, Families),
    Family1 = Family#{
        rung => testing,
        in_flight => maps:get(in_flight, Family, 0) + 1
    },
    State#{families := Families#{AddrType => Family1}}.

%% How many consecutive `reachable` conclusions promote the coarse. App env
%% `peertest_promote_after` overrides; three is the default because one lucky
%% test promoting us is the expensive mistake and a rotating Bob makes each
%% conclusion an independent measurement.
promote_after() ->
    application:get_env(i2per, peertest_promote_after, 3).

%% ----------------------------------------------------------------------
%% The verdict's effects

%% The measured verdict reaches the published caps through app env
%% `measured_reachability`, read by `f:i2p_identity:local_caps/0` at use time —
%% the same shape as the coordinator switches, whose runtime state also lives
%% in the app env. An absent key means no test has yet contradicted the
%% operator's configured reachability, which is what `local_caps/0`'s static
%% rule already answers.
%%
%% The swap is best-effort like every announce: a boot with no identity runs no
%% peer manager, and the verdict's effects must never fail the verdict work —
%% the same contract as `f:i2p_events:notify/1`. Resolved by name per use.
drive_reachable(State) ->
    application:set_env(i2per, measured_reachability, reachable),
    drive_peer(restore_introducers()),
    State.

drive_firewalled(State) ->
    application:set_env(i2per, measured_reachability, firewalled),
    %% The address swap runs only with introducers in hand: a non-published
    %% address with no introducer options is an address nobody can reach us
    %% through, which is strictly worse than the current one. Until the relay
    %% machinery issues tags, this is always empty and the caps alone follow.
    drive_peer(introducers_to_advertise()),
    State.

introducers_to_advertise() ->
    case whereis(i2p_peer) of
        undefined ->
            none;
        _Peer ->
            case i2p_peer:relay_introducers() of
                [] -> none;
                Introducers -> {swap, Introducers}
            end
    end.

restore_introducers() ->
    case whereis(i2p_peer) of
        undefined -> none;
        _Peer -> {swap, []}
    end.

drive_peer(none) ->
    ok;
drive_peer({swap, Introducers}) ->
    i2p_peer:advertise_introducers(Introducers),
    ok.

%% A reachable peer test reported Charlie's view of our endpoint. The peer
%% manager owns the published RouterInfo, so hand it the observation rather
%% than rebuilding anything here. Best-effort by the same rule as every
%% announce: a boot with no peer manager has no RouterInfo to move.
forward_external_address(Ip, Port) ->
    case whereis(i2p_peer) of
        undefined -> ok;
        _Peer -> i2p_peer:apply_external_address(Ip, Port)
    end.

%% Drop sources that have gone quiet. A source older than the window is no
%% longer evidence that the endpoint is current, so a stale witness cannot be
%% combined with a fresh one to move the published address.
prune_external_observations(Now, Observations) ->
    maps:fold(
        fun(Endpoint, Sources, Acc) ->
            Fresh = maps:filter(
                fun(_Source, At) -> Now - At =< ?EXTERNAL_OBSERVATION_WINDOW_MS end,
                Sources
            ),
            case map_size(Fresh) of
                0 -> Acc;
                _ -> Acc#{Endpoint => Fresh}
            end
        end,
        #{},
        Observations
    ).

%% Keep the newest bounded set of witnesses per endpoint. A router can have
%% hundreds of sessions; the corroboration rule needs two, and an unbounded map
%% would be a memory leak driven by hostile peers rather than by local policy.
add_external_source(Endpoint, Source, Now, Observations) ->
    Sources0 = maps:get(Endpoint, Observations, #{}),
    Sources1 = Sources0#{Source => Now},
    Sources2 =
        case map_size(Sources1) > ?EXTERNAL_OBSERVATION_MAX_SOURCES of
            true ->
                Newest = lists:sublist(
                    lists:reverse(lists:keysort(2, maps:to_list(Sources1))),
                    ?EXTERNAL_OBSERVATION_MAX_SOURCES
                ),
                maps:from_list(Newest);
            false ->
                Sources1
        end,
    Observations#{Endpoint => Sources2}.

publish_allowed(_Endpoint, undefined, _Now) ->
    true;
publish_allowed(Endpoint, #{endpoint := Endpoint}, _Now) ->
    false;
publish_allowed(_Endpoint, #{at := At}, Now) ->
    Now - At >= ?EXTERNAL_PUBLISH_INTERVAL_MS.

%% ----------------------------------------------------------------------
%% Publishing

%% Emit `{reachability, ssu2, Aggregate}` only when the coarse changed, so
%% a one-family transition does not spam the bus with identical messages.
emit_coarse_change(State = #{families := Families, emitted := Prev}) ->
    Agg = aggregate_coarse(Families),
    case Agg of
        Prev -> State;
        _ -> emit_coarse(Agg, State)
    end.

emit_coarse(Agg, State) ->
    i2p_events:notify({reachability, ssu2, Agg}),
    i2p_log:debug(reachability, #{ssu2 => Agg}),
    State#{emitted => Agg}.

%% ----------------------------------------------------------------------
%% State access

families(#{families := Families}) ->
    Families.

put_family(AddrType, Family, State = #{families := Families}) ->
    State#{families := Families#{AddrType => Family}}.

family_coarse(AddrType, Families) ->
    case maps:get(AddrType, Families) of
        #{coarse := undefined} -> unknown;
        #{coarse := Coarse} -> Coarse
    end.

family_details(Families) ->
    maps:map(
        fun(_Family, #{rung := Rung, reason := Reason}) ->
            #{rung => Rung, reason => Reason}
        end,
        Families
    ).

aggregate_coarse(Families) ->
    Decided = [
        Coarse
     || Family <- ?FAMILIES, Coarse <- [family_coarse(Family, Families)], Coarse =/= unknown
    ],
    case {lists:member(firewalled, Decided), Decided} of
        {true, _} -> firewalled;
        {false, []} -> unknown;
        {false, _} -> reachable
    end.
