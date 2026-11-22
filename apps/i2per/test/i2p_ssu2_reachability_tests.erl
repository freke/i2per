%% Debounce tests for the ordinary-session external-address path in
%% m:i2p_ssu2_reachability. The rule is a policy, not wire behaviour: two
%% independent peers must report the same endpoint before the peer manager is
%% asked to republish, and an endpoint may move at most once per interval.

-module(i2p_ssu2_reachability_tests).

-include_lib("eunit/include/eunit.hrl").

-define(IP, <<203, 0, 113, 7>>).
-define(OTHER_IP, <<198, 51, 100, 7>>).
-define(PORT, 40000).
-define(ENDPOINT, {?IP, ?PORT}).
-define(OTHER_ENDPOINT, {?OTHER_IP, ?PORT}).

-define(STATE, #{
    external_observations => #{},
    external_published => undefined
}).

one_peer_is_not_enough_to_publish_test() ->
    {Result, State1} = capture_apply(fun() ->
        i2p_ssu2_reachability:consider_external_observation(?ENDPOINT, <<"peer-a">>, 1000, ?STATE)
    end),
    ?assertEqual(no_cast, Result),
    ?assertEqual(1, map_size(maps:get(?ENDPOINT, maps:get(external_observations, State1)))).

two_independent_peers_publish_once_test() ->
    {First, State1} = capture_apply(fun() ->
        i2p_ssu2_reachability:consider_external_observation(?ENDPOINT, <<"peer-a">>, 1000, ?STATE)
    end),
    ?assertEqual(no_cast, First),
    {Second, State2} = capture_apply(fun() ->
        i2p_ssu2_reachability:consider_external_observation(?ENDPOINT, <<"peer-b">>, 2000, State1)
    end),
    ?assertEqual({cast, {apply_external_address, ?IP, undefined}}, Second),
    ?assertEqual(
        #{endpoint => ?ENDPOINT, at => 2000},
        maps:get(external_published, State2)
    ),
    {Third, _State3} = capture_apply(fun() ->
        i2p_ssu2_reachability:consider_external_observation(?ENDPOINT, <<"peer-c">>, 3000, State2)
    end),
    ?assertEqual(no_cast, Third).

%% A move is still a move: even with two witnesses, a second endpoint cannot
%% republish until the interval since the last ordinary-session publication has
%% elapsed. This is what stops a peer set from flapping the RouterInfo.
a_new_endpoint_waits_for_the_publish_interval_test() ->
    {_, Published} = publish_two_witnesses(?ENDPOINT, <<"a">>, <<"b">>, 1000, 2000, ?STATE),
    {Early, EarlyState} = capture_apply(fun() ->
        i2p_ssu2_reachability:consider_external_observation(
            ?OTHER_ENDPOINT, <<"peer-c">>, 3000, Published
        )
    end),
    ?assertEqual(no_cast, Early),
    {LateOne, LateStateOne} = capture_apply(fun() ->
        i2p_ssu2_reachability:consider_external_observation(
            ?OTHER_ENDPOINT, <<"peer-c">>, 62001, EarlyState
        )
    end),
    ?assertEqual(no_cast, LateOne),
    {Late, LateState} = capture_apply(fun() ->
        i2p_ssu2_reachability:consider_external_observation(
            ?OTHER_ENDPOINT, <<"peer-d">>, 62002, LateStateOne
        )
    end),
    ?assertEqual({cast, {apply_external_address, ?OTHER_IP, undefined}}, Late),
    ?assertEqual(?OTHER_ENDPOINT, maps:get(endpoint, maps:get(external_published, LateState))).

%% A witness that went quiet outside the observation window is not independent
%% evidence any more, so it cannot combine with a fresh one to move the address.
stale_witnesses_do_not_count_test() ->
    {First, State1} = capture_apply(fun() ->
        i2p_ssu2_reachability:consider_external_observation(?ENDPOINT, <<"peer-a">>, 1000, ?STATE)
    end),
    ?assertEqual(no_cast, First),
    {Second, _State2} = capture_apply(fun() ->
        i2p_ssu2_reachability:consider_external_observation(
            ?ENDPOINT, <<"peer-b">>, 301001, State1
        )
    end),
    ?assertEqual(no_cast, Second).

publish_two_witnesses(Endpoint, Source1, Source2, Time1, Time2, State) ->
    {_, State1} = capture_apply(fun() ->
        i2p_ssu2_reachability:consider_external_observation(Endpoint, Source1, Time1, State)
    end),
    capture_apply(fun() ->
        i2p_ssu2_reachability:consider_external_observation(Endpoint, Source2, Time2, State1)
    end).

%% Borrow the `i2p_peer` name so the cast (or its absence) is observable without
%% starting a manager. The app's real manager, if present, is left alone.
capture_apply(Fun) ->
    case whereis(i2p_peer) of
        undefined ->
            true = register(i2p_peer, self()),
            try
                Result = Fun(),
                Cast =
                    receive
                        {'$gen_cast', Msg} -> {cast, Msg}
                    after 0 ->
                        no_cast
                    end,
                {Cast, Result}
            after
                true = unregister(i2p_peer)
            end;
        Pid ->
            {already_running, Pid}
    end.
