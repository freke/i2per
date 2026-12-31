-module(i2p_transport_ntcp2_tests).

-moduledoc """
EUnit checks for `m:i2p_transport_ntcp2`, the NTCP2 adapter of the
`m:i2p_transport` behaviour.

The adapter is thin on purpose: it maps the behaviour callbacks onto the NTCP2
supervisor and the RouterInfo builders, and reports a clean error rather than
crashing when the supervisor or the caller's options are absent. These cases
pin every one of those mappings, including the failure branches a live router
rarely reaches.
""".

-include_lib("eunit/include/eunit.hrl").

%% A child spec whose start function is local to this module, so `dial/2` can
%% exercise both option shapes without opening a real connection.
-export([start_dummy/0]).

name_test() ->
    ?assertEqual(ntcp2, i2p_transport_ntcp2:name()).

reachability_test() ->
    ?assertEqual(not_applicable, i2p_transport_ntcp2:reachability()).

%% `listen/2` reports the supervisor when one runs and a plain error when none
%% does. The eunit VM usually has none, so this starts and stops one itself to
%% see both answers; if another module already runs it, only the running answer
%% is checked and its supervisor is left alone.
listen_test() ->
    case whereis(i2p_ntcp2_sup) of
        undefined ->
            ?assertEqual({error, not_started}, i2p_transport_ntcp2:listen(#{}, #{})),
            {ok, Sup} = i2p_ntcp2_sup:start_link(),
            try
                ?assertEqual({ok, Sup}, i2p_transport_ntcp2:listen(#{}, #{}))
            after
                ok = gen_server:stop(Sup)
            end;
        Sup ->
            ?assertEqual({ok, Sup}, i2p_transport_ntcp2:listen(#{}, #{}))
    end.

%% Both accepted option shapes reach the admission process, and the result is
%% the supervisor's own.
dial_test() ->
    with_ntcp2_sup(fun() ->
        {ok, Pid1} = i2p_transport_ntcp2:dial(#{}, #{spec => dummy_spec()}),
        ?assert(is_pid(Pid1)),
        {ok, Pid2} = i2p_transport_ntcp2:dial(#{}, #{child_spec => dummy_spec()}),
        ?assert(is_pid(Pid2))
    end).

%% No spec at all is a caller error, answered rather than raised.
dial_without_a_spec_test() ->
    ?assertEqual({error, not_available}, i2p_transport_ntcp2:dial(#{}, #{})).

published_address_test() ->
    {StaticPub, _Priv} = i2p_crypto:x25519_keygen(),
    IV = crypto:strong_rand_bytes(16),
    Local = #{
        host => <<"192.0.2.10">>,
        port => 9150,
        static_pub => StaticPub,
        iv => IV,
        published => true
    },
    Address = i2p_transport_ntcp2:published_address(Local),
    ?assertMatch(#{transport := <<"NTCP2">>, options := _}, Address),
    ?assertEqual(<<"192.0.2.10">>, maps:get(<<"host">>, maps:get(options, Address))).

%% `our_host` is the fallback key when `host` is absent.
published_address_uses_our_host_test() ->
    {StaticPub, _Priv} = i2p_crypto:x25519_keygen(),
    IV = crypto:strong_rand_bytes(16),
    Local = #{our_host => <<"192.0.2.11">>, port => 9150, static_pub => StaticPub, iv => IV},
    Address = i2p_transport_ntcp2:published_address(Local),
    ?assertEqual(<<"192.0.2.11">>, maps:get(<<"host">>, maps:get(options, Address))).

%% Unpublished addresses carry only the family cap, and the family is derived
%% from the host text: an IPv4 literal is `4`, anything else `6`.
unpublished_addresses_carry_the_family_cap_test() ->
    {StaticPub, _Priv} = i2p_crypto:x25519_keygen(),
    Base = #{port => 9150, static_pub => StaticPub, iv => crypto:strong_rand_bytes(16)},
    V4 = i2p_transport_ntcp2:published_address(
        Base#{host => <<"192.0.2.10">>, published => false}
    ),
    V6 = i2p_transport_ntcp2:published_address(
        Base#{host => <<"2001:db8::1">>, published => false}
    ),
    ?assertEqual(<<"4">>, maps:get(<<"caps">>, maps:get(options, V4))),
    ?assertEqual(<<"6">>, maps:get(<<"caps">>, maps:get(options, V6))).

%% Missing required keys are logged and answered with `none`, never raised.
published_address_missing_keys_returns_none_test() ->
    ?assertEqual(none, i2p_transport_ntcp2:published_address(#{})).

%% ---- helpers ----

with_ntcp2_sup(Fun) ->
    case whereis(i2p_ntcp2_sup) of
        undefined ->
            {ok, Sup} = i2p_ntcp2_sup:start_link(),
            try
                Fun()
            after
                ok = gen_server:stop(Sup)
            end;
        _Sup ->
            Fun()
    end.

dummy_spec() ->
    #{
        id => make_ref(),
        start => {?MODULE, start_dummy, []},
        restart => temporary,
        shutdown => 5000,
        type => worker,
        modules => [?MODULE]
    }.

-doc "Start a do-nothing worker: the child `dial/2` admits in these tests.".
-spec start_dummy() -> {ok, pid()}.
start_dummy() ->
    {ok,
        spawn(fun() ->
            receive
                stop -> ok
            end
        end)}.
