%% External-address observations from established SSU2 sessions.
%%
%% These are bus-level unit tests: the session function under test is called
%% directly with decoded Data blocks, and the collector asserts exactly which
%% observation event left the session. No listener, socket or router is needed.

-module(i2p_ssu2_conn_tests).

-include_lib("eunit/include/eunit.hrl").

-define(IP, <<198, 51, 100, 7>>).
-define(PORT, 49657).
-define(PEER, <<"peer-a">>).

observed_address_event_names_the_peer_test() ->
    with_bus(fun() ->
        add_collector(),
        try
            State = observe([{address, ?PORT, ?IP}], #{peer_hash => ?PEER}),
            ?assertEqual(
                {ipv4, ?IP, ?PORT},
                maps:get(endpoint, maps:get(external_observation, State))
            ),
            ?assertEqual(
                {observed_external_address, ipv4, {?IP, ?PORT}, ?PEER},
                next_event()
            )
        after
            delete_collector()
        end
    end).

%% A retransmitted Address block, or a second block in the same observation
%% window, must not turn into another event for the reachability manager to
%% arbitrate. The per-session dedupe is the first bound; the two-witness rule in
%% i2p_ssu2_reachability is the second.
repeat_observation_from_one_session_is_collapsed_test() ->
    with_bus(fun() ->
        add_collector(),
        try
            Blocks = [{address, ?PORT, ?IP}],
            State1 = observe(Blocks, #{peer_hash => ?PEER}),
            State2 = observe(Blocks, State1),
            ?assertEqual(
                {observed_external_address, ipv4, {?IP, ?PORT}, ?PEER},
                next_event()
            ),
            ?assertEqual(no_event, no_event()),
            ?assertEqual(
                maps:get(external_observation, State1), maps:get(external_observation, State2)
            )
        after
            delete_collector()
        end
    end).

%% Keepalive blocks carry no endpoint: the function must leave both the state
%% and the bus alone, or a path probe would look like address discovery.
no_address_block_emits_no_event_test() ->
    with_bus(fun() ->
        add_collector(),
        try
            State = observe([{path_challenge, <<1, 2, 3, 4, 5, 6, 7, 8>>}], #{}),
            ?assertEqual(no_event, no_event()),
            ?assertEqual(undefined, maps:get(external_observation, State, undefined))
        after
            delete_collector()
        end
    end).

observe(Blocks, State) ->
    i2p_ssu2_conn:maybe_observe_external_address(Blocks, State).

add_collector() ->
    ok = gen_event:add_handler(i2p_events, i2p_events_tests_collector, [self()]).

delete_collector() ->
    _ = gen_event:delete_handler(i2p_events, i2p_events_tests_collector, []),
    ok.

%% Events are delivered by the gen_event manager, so the assert of an expected
%% event waits for it. An absent event is sampled over a short window instead.
next_event() ->
    receive
        Event -> Event
    after 1000 ->
        timeout
    end.

no_event() ->
    receive
        Event -> Event
    after 50 ->
        no_event
    end.

flush_events() ->
    receive
        _Event -> flush_events()
    after 0 ->
        ok
    end.

%% Start the bus only when the app is not already running. EUnit modules run on
%% their own without the application, but a suite may have booted it first.
with_bus(Fun) ->
    Bus =
        case whereis(i2p_events) of
            undefined ->
                {ok, StartedPid} = i2p_events:start_link(),
                true = unlink(StartedPid),
                {started, StartedPid};
            Running ->
                {running, Running}
        end,
    flush_events(),
    try
        Fun()
    after
        case Bus of
            {started, StopPid} -> ok = gen_event:stop(StopPid);
            {running, _Running} -> ok
        end
    end.
