-module(i2p_transport_ssu2_tests).

-moduledoc """
EUnit checks for `m:i2p_transport_ssu2`, the SSU2 adapter of the
`m:i2p_transport` behaviour.

The interesting branch is `f:i2p_transport_ssu2:published_address/1`: whether
SSU2 is advertised at all follows the `ssu2` setting, and when it is, a
published endpoint and a firewalled introducer address are different shapes.
Each case pins one of those, plus the adapter's clean errors when its inputs
are absent.
""".

-include_lib("eunit/include/eunit.hrl").

name_test() ->
    ?assertEqual(ssu2, i2p_transport_ssu2:name()).

%% Missing required options are answered, not raised.
listen_without_options_test() ->
    ?assertEqual({error, not_available}, i2p_transport_ssu2:listen(#{}, #{})).

dial_without_options_test() ->
    ?assertEqual({error, not_available}, i2p_transport_ssu2:dial(#{}, #{})).

%% The available branch builds a directly dialable address from host/port.
published_address_test() ->
    with_ssu2_setting(enable_udp, fun() ->
        Local = local(),
        Address = i2p_transport_ssu2:published_address(Local),
        ?assertMatch(#{transport := <<"SSU2">>, options := _}, Address),
        Options = maps:get(options, Address),
        ?assertEqual(<<"127.0.0.1">>, maps:get(<<"host">>, Options)),
        ?assertEqual(<<"9151">>, maps:get(<<"port">>, Options))
    end).

%% The unpublished form is the introducer address: no host/port options.
unpublished_address_test() ->
    with_ssu2_setting(enable_udp, fun() ->
        Local = (local())#{ssu2_published => false, ssu2_introducers => []},
        Address = i2p_transport_ssu2:published_address(Local),
        ?assertMatch(#{transport := <<"SSU2">>, options := _}, Address),
        Options = maps:get(options, Address),
        ?assertNot(maps:is_key(<<"host">>, Options)),
        ?assertNot(maps:is_key(<<"port">>, Options))
    end).

%% With UDP off there is nothing to advertise.
published_address_when_ssu2_is_disabled_test() ->
    with_ssu2_setting(no_udp, fun() ->
        ?assertEqual(none, i2p_transport_ssu2:published_address(local()))
    end).

%% Missing keys are logged and answered with `none`, never raised.
published_address_missing_keys_test() ->
    ?assertEqual(none, i2p_transport_ssu2:published_address(#{})).

%% Reachability answers an atom whether or not the reachability service runs.
reachability_test() ->
    ?assert(lists:member(i2p_transport_ssu2:reachability(), [reachable, firewalled, unknown])).

%% ---- helpers ----

local() ->
    {StaticPub, _Priv} = i2p_crypto:x25519_keygen(),
    #{
        host => <<"127.0.0.1">>,
        port => 9150,
        ssu2_port => 9151,
        static_pub => StaticPub,
        intro_key => crypto:strong_rand_bytes(32),
        ssu2_published => true
    }.

with_ssu2_setting(Setting, Fun) ->
    Saved = application:get_env(i2per, ssu2),
    application:set_env(i2per, ssu2, Setting),
    try
        Fun()
    after
        restore_env(ssu2, Saved)
    end.

restore_env(Key, {ok, Value}) -> application:set_env(i2per, Key, Value);
restore_env(Key, undefined) -> application:unset_env(i2per, Key).
