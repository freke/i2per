-module(i2p_identity_tests).

-moduledoc """
Unit tests for `m:i2p_identity`'s published-address rebuild.

A NATed router learns its public address after boot (today from the UPnP
gateway), so the RouterInfo has to be rebuilt over that address without
disturbing the identity, the router hash, or the socket-facing key material.
The transport set and the SSU2 switch are pinned per case so the address list
is decided by the test rather than by whatever the environment happens to say.
""".

-include_lib("eunit/include/eunit.hrl").

rebuild_with_published_host_moves_the_ntcp2_address_test() ->
    with_env(
        [{transports, [ntcp2]}, {ssu2, no_udp}],
        fun() ->
            Local = local(),
            Rebuilt = i2p_identity:rebuild_with_published_host(Local, <<"203.0.113.7">>),
            ?assertEqual(
                {ok, #{host => <<"203.0.113.7">>, port => 4668}},
                pick(i2p_router_info:ntcp2_connector(maps:get(ri, Rebuilt)))
            )
        end
    ).

rebuild_with_published_host_keeps_identity_and_keys_test() ->
    with_env(
        [{transports, [ntcp2]}, {ssu2, no_udp}],
        fun() ->
            #{ri := Before} = Local = local(),
            #{ri := After} =
                Rebuilt =
                i2p_identity:rebuild_with_published_host(Local, <<"203.0.113.7">>),
            ?assertEqual(i2p_router_info:hash(Before), i2p_router_info:hash(After)),
            ?assertEqual(i2p_router_info:identity(Before), i2p_router_info:identity(After)),
            %% The listener keeps binding where it did: only the published
            %% address changed, not the port or the static key the peers use.
            ?assertEqual(maps:get(port, Local), maps:get(port, Rebuilt)),
            ?assertEqual(maps:get(static_pub, Local), maps:get(static_pub, Rebuilt)),
            ?assertEqual(maps:get(iv, Local), maps:get(iv, Rebuilt))
        end
    ).

%% With SSU2 enabled the UDP address has to move too, otherwise the UPnP UDP
%% pinhole is published nowhere and only the TCP side is reachable.
rebuild_with_published_host_moves_the_ssu2_address_test() ->
    with_env(
        [{transports, [ntcp2, ssu2]}, {ssu2, enable_udp}],
        fun() ->
            Rebuilt =
                i2p_identity:rebuild_with_published_host(local(), <<"203.0.113.7">>),
            ?assertEqual(<<"203.0.113.7">>, host_of(<<"SSU2">>, maps:get(ri, Rebuilt))),
            ?assertEqual(<<"203.0.113.7">>, host_of(<<"NTCP2">>, maps:get(ri, Rebuilt))),
            ?assertMatch(
                #{options := #{<<"host">> := <<"203.0.113.7">>}}, maps:get(ssu2_addr, Rebuilt)
            )
        end
    ).

%% A peer test reports the port as well as the address. A NAT may rewrite the
%% port, so publishing only the host advertises an endpoint no peer can dial
%% (#7ZVJ155).
rebuild_with_published_address_moves_the_ssu2_port_test() ->
    with_env(
        [{transports, [ntcp2, ssu2]}, {ssu2, enable_udp}],
        fun() ->
            Rebuilt = i2p_identity:rebuild_with_published_address(
                local(), <<"203.0.113.7">>, 40000
            ),
            ?assertEqual(<<"203.0.113.7">>, host_of(<<"NTCP2">>, maps:get(ri, Rebuilt))),
            ?assertEqual(<<"203.0.113.7">>, host_of(<<"SSU2">>, maps:get(ri, Rebuilt))),
            ?assertEqual(<<"40000">>, port_of(<<"SSU2">>, maps:get(ri, Rebuilt))),
            ?assertEqual(<<"40000">>, addr_port(maps:get(ssu2_addr, Rebuilt)))
        end
    ).

%% An unspecified port means "the published port stands". A later UPnP IP
%% update must not undo a port a peer test discovered, or the address flips
%% back to the internal one and becomes unreachable again.
rebuild_with_published_host_keeps_a_discovered_ssu2_port_test() ->
    with_env(
        [{transports, [ntcp2, ssu2]}, {ssu2, enable_udp}],
        fun() ->
            Discovered = i2p_identity:rebuild_with_published_address(
                local(), <<"203.0.113.7">>, 40000
            ),
            Updated = i2p_identity:rebuild_with_published_host(Discovered, <<"203.0.113.8">>),
            ?assertEqual(<<"203.0.113.8">>, host_of(<<"SSU2">>, maps:get(ri, Updated))),
            ?assertEqual(<<"40000">>, port_of(<<"SSU2">>, maps:get(ri, Updated)))
        end
    ).

%% ----------------------------------------------------------------------------
%% Helpers
%% ----------------------------------------------------------------------------

local() ->
    #{identity := Id, sign_priv := Seed} = i2p_keys:generate_with_privkeys(),
    StaticPub = crypto:strong_rand_bytes(32),
    IV = crypto:strong_rand_bytes(16),
    Addr = i2p_router_info:ntcp2_address(<<"10.0.0.5">>, 4668, StaticPub, IV),
    RI = i2p_router_info:build(Id, erlang:system_time(millisecond), [Addr], #{}, Seed),
    #{
        ri => RI,
        static_priv => crypto:strong_rand_bytes(32),
        static_pub => StaticPub,
        iv => IV,
        intro_key => crypto:strong_rand_bytes(32),
        sign_seed => Seed,
        sign_pub => i2p_keys:signing_key(Id),
        port => 4668,
        hash => i2p_router_info:hash(RI)
    }.

host_of(Transport, RI) ->
    [Addr] = [
        A
     || A <- i2p_router_info:addresses(RI),
        maps:get(transport, A) =:= Transport
    ],
    maps:get(<<"host">>, maps:get(options, Addr)).

port_of(Transport, RI) ->
    [Addr] = [
        A
     || A <- i2p_router_info:addresses(RI),
        maps:get(transport, A) =:= Transport
    ],
    addr_port(Addr).

addr_port(Addr) ->
    maps:get(<<"port">>, maps:get(options, Addr)).

%% `ntcp2_connector/1` deliberately carries keys the test does not assert on,
%% so the match is narrowed to the fields that matter and returned as a map
%% the caller can `?assertEqual` whole.
pick({ok, Conn}) ->
    {ok, maps:with([host, port], Conn)};
pick(Other) ->
    Other.

with_env(Pairs, Fun) ->
    Saved = [{Key, application:get_env(i2per, Key)} || {Key, _} <- Pairs],
    try
        lists:foreach(fun({Key, Value}) -> ok = application:set_env(i2per, Key, Value) end, Pairs),
        Fun()
    after
        lists:foreach(fun restore/1, Saved)
    end.

restore({Key, undefined}) ->
    application:unset_env(i2per, Key);
restore({Key, {ok, Value}}) ->
    application:set_env(i2per, Key, Value).
