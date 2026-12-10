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
        lists:foreach(
            fun
                ({Key, undefined}) -> application:unset_env(i2per, Key);
                ({Key, Value}) -> ok = application:set_env(i2per, Key, Value)
            end,
            Pairs
        ),
        Fun()
    after
        lists:foreach(fun restore/1, Saved)
    end.

restore({Key, undefined}) ->
    application:unset_env(i2per, Key);
restore({Key, {ok, Value}}) ->
    application:set_env(i2per, Key, Value).

%%%%%%%%% SSU2 published vs non-published address form %%%%%%%%%

boot_private_host_publishes_nonpublished_ssu2_test() ->
    with_env(
        [{transports, [ntcp2, ssu2]}, {ssu2, enable_udp}, {published_host, undefined}],
        fun() ->
            Id = new_identity_file(),
            Local = i2p_identity:build_local(
                Id, <<"192.168.11.23">>, 39443, maps:get(sign_seed, Id)
            ),
            RI = maps:get(ri, Local),
            SSU2s = [
                A
             || A <- i2p_router_info:addresses(RI), maps:get(transport, A) =:= <<"SSU2">>
            ],
            ?assertMatch([_], SSU2s),
            [Addr] = SSU2s,
            ?assertEqual(15, maps:get(cost, Addr)),
            Opts = maps:get(options, Addr),
            ?assertEqual(undefined, maps:get(<<"host">>, Opts, undefined)),
            ?assertEqual(undefined, maps:get(<<"port">>, Opts, undefined)),
            LocalAddr = maps:get(ssu2_addr, Local),
            LocalOpts = maps:get(options, LocalAddr),
            ?assertEqual(undefined, maps:get(<<"host">>, LocalOpts, undefined)),
            ?assertEqual(undefined, maps:get(<<"port">>, LocalOpts, undefined))
        end
    ).

pinned_private_published_host_publishes_host_and_port_test() ->
    with_env(
        [
            {transports, [ntcp2, ssu2]},
            {ssu2, enable_udp},
            {published_host, <<"192.168.11.23">>},
            {allow_private_host, true}
        ],
        fun() ->
            Id = new_identity_file(),
            Local = i2p_identity:build_local(
                Id, <<"192.168.11.23">>, 39443, maps:get(sign_seed, Id)
            ),
            RI = maps:get(ri, Local),
            [Addr] = [
                A
             || A <- i2p_router_info:addresses(RI), maps:get(transport, A) =:= <<"SSU2">>
            ],
            Opts = maps:get(options, Addr),
            ?assertEqual(<<"192.168.11.23">>, maps:get(<<"host">>, Opts)),
            ?assertEqual(<<"39443">>, maps:get(<<"port">>, Opts))
        end
    ).

public_bind_host_publishes_host_and_port_test() ->
    with_env(
        [{transports, [ntcp2, ssu2]}, {ssu2, enable_udp}, {published_host, undefined}],
        fun() ->
            Id = new_identity_file(),
            Local = i2p_identity:build_local(Id, <<"203.0.113.7">>, 39443, maps:get(sign_seed, Id)),
            RI = maps:get(ri, Local),
            [Addr] = [
                A
             || A <- i2p_router_info:addresses(RI), maps:get(transport, A) =:= <<"SSU2">>
            ],
            Opts = maps:get(options, Addr),
            ?assertEqual(<<"203.0.113.7">>, maps:get(<<"host">>, Opts)),
            ?assertEqual(<<"39443">>, maps:get(<<"port">>, Opts))
        end
    ).

promotion_from_nonpublished_boot_address_test() ->
    with_env(
        [{transports, [ntcp2, ssu2]}, {ssu2, enable_udp}, {published_host, undefined}],
        fun() ->
            Id = new_identity_file(),
            Local = i2p_identity:build_local(
                Id, <<"192.168.11.23">>, 39443, maps:get(sign_seed, Id)
            ),
            Promoted = i2p_identity:rebuild_with_published_address(Local, <<"203.0.113.7">>, 40000),
            RI = maps:get(ri, Promoted),
            [Addr] = [
                A
             || A <- i2p_router_info:addresses(RI), maps:get(transport, A) =:= <<"SSU2">>
            ],
            Opts = maps:get(options, Addr),
            ?assertEqual(<<"203.0.113.7">>, maps:get(<<"host">>, Opts)),
            ?assertEqual(<<"40000">>, maps:get(<<"port">>, Opts)),
            ?assertEqual(
                <<"203.0.113.7">>,
                maps:get(<<"host">>, maps:get(options, maps:get(ssu2_addr, Promoted)))
            ),
            ?assertEqual(
                <<"40000">>, maps:get(<<"port">>, maps:get(options, maps:get(ssu2_addr, Promoted)))
            ),
            %% a later host-only discovery keeps the discovered port
            Updated = i2p_identity:rebuild_with_published_address(
                Promoted, <<"203.0.113.8">>, undefined
            ),
            [Addr2] = [
                A
             || A <- i2p_router_info:addresses(maps:get(ri, Updated)),
                maps:get(transport, A) =:= <<"SSU2">>
            ],
            Opts2 = maps:get(options, Addr2),
            ?assertEqual(<<"203.0.113.8">>, maps:get(<<"host">>, Opts2)),
            ?assertEqual(<<"40000">>, maps:get(<<"port">>, Opts2))
        end
    ).

%% After external-address discovery the address list must have i2pd's
%% published wire form: NTCP2 cost 3 with no `caps` option, SSU2 cost 8
%% (COST_SSU2_DIRECT) with caps `BC` (peer test + introducer). A regression here
%% is exactly what KG7ZZTZ exists to catch.
discovered_addresses_match_i2pd_published_form_test() ->
    with_env(
        [{transports, [ntcp2, ssu2]}, {ssu2, enable_udp}, {published_host, undefined}],
        fun() ->
            Id = new_identity_file(),
            Local = i2p_identity:build_local(
                Id, <<"192.168.11.23">>, 39443, maps:get(sign_seed, Id)
            ),
            Promoted = i2p_identity:rebuild_with_published_address(
                Local, <<"203.0.113.7">>, 40000
            ),
            RI = maps:get(ri, Promoted),
            [NTCP2] = [
                A
             || A <- i2p_router_info:addresses(RI), maps:get(transport, A) =:= <<"NTCP2">>
            ],
            ?assertMatch(#{cost := 3}, NTCP2),
            N = maps:get(options, NTCP2),
            ?assertEqual(<<"203.0.113.7">>, maps:get(<<"host">>, N)),
            ?assertEqual(<<"39443">>, maps:get(<<"port">>, N)),
            ?assertEqual(false, maps:is_key(<<"caps">>, N)),
            [SSU2] = [
                A
             || A <- i2p_router_info:addresses(RI), maps:get(transport, A) =:= <<"SSU2">>
            ],
            ?assertMatch(#{cost := 8}, SSU2),
            S = maps:get(options, SSU2),
            ?assertEqual(<<"203.0.113.7">>, maps:get(<<"host">>, S)),
            ?assertEqual(<<"40000">>, maps:get(<<"port">>, S)),
            ?assertEqual(<<"BC">>, maps:get(<<"caps">>, S))
        end
    ).

set_ssu2_introducers_toggles_address_form_test() ->
    with_env(
        [{transports, [ntcp2, ssu2]}, {ssu2, enable_udp}, {published_host, undefined}],
        fun() ->
            Id = new_identity_file(),
            Local = i2p_identity:build_local(
                Id, <<"192.168.11.23">>, 39443, maps:get(sign_seed, Id)
            ),
            Stored = maps:get(ssu2_addr, Local),
            Intro = [#{hash => crypto:strong_rand_bytes(32), tag => 1}],
            Swapped = i2p_identity:set_ssu2_introducers(Local, Intro),
            RI = maps:get(ri, Swapped),
            [Addr] = [
                A
             || A <- i2p_router_info:addresses(RI), maps:get(transport, A) =:= <<"SSU2">>
            ],
            ?assertEqual(15, maps:get(cost, Addr)),
            Opts = maps:get(options, Addr),
            ?assertEqual(undefined, maps:get(<<"host">>, Opts, undefined)),
            ?assertEqual(undefined, maps:get(<<"port">>, Opts, undefined)),
            ?assert(maps:is_key(<<"ih0">>, Opts)),
            Restored = i2p_identity:set_ssu2_introducers(Swapped, []),
            [RestoredAddr] = [
                A
             || A <- i2p_router_info:addresses(maps:get(ri, Restored)),
                maps:get(transport, A) =:= <<"SSU2">>
            ],
            ?assertEqual(Stored, RestoredAddr)
        end
    ).

new_identity_file() ->
    {StaticPub, StaticPriv} = i2p_crypto:x25519_keygen(),
    {SignPub, SignSeed} = i2p_crypto:ed25519_keygen(),
    IV = crypto:strong_rand_bytes(16),
    #{
        static_priv => StaticPriv,
        static_pub => StaticPub,
        sign_pub => SignPub,
        sign_seed => SignSeed,
        iv => IV,
        identity => i2p_keys:from_keys(StaticPub, SignPub)
    }.
