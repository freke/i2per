-module(i2p_netdb_raw_tests).

-include_lib("eunit/include/eunit.hrl").

netdb_type5_store_and_find_test() ->
    Store0 = i2p_netdb:new(),
    Key = rand_hash(),
    Bin = crypto:strong_rand_bytes(64),
    {ok, Store1, added} = i2p_netdb:store_ls_5_binary_at(Store0, Key, Bin, now_sec()),
    ?assertMatch({ok, Bin}, i2p_netdb:find_ls_5(Store1, Key)),
    ?assertEqual(error, i2p_netdb:find_ls_5(Store0, Key)).

netdb_type7_store_and_find_test() ->
    Store0 = i2p_netdb:new(),
    Key = rand_hash(),
    Bin = crypto:strong_rand_bytes(64),
    {ok, Store1, added} = i2p_netdb:store_ls_7_binary_at(Store0, Key, Bin, now_sec()),
    ?assertMatch({ok, Bin}, i2p_netdb:find_ls_7(Store1, Key)).

now_sec() ->
    erlang:system_time(second).

rand_hash() ->
    crypto:strong_rand_bytes(32).

netdb_type5_rejects_oversized_test() ->
    Store = i2p_netdb:new(),
    Key = rand_hash(),
    Bin = crypto:strong_rand_bytes(65537),
    ?assertEqual({error, too_large}, i2p_netdb:store_ls_5_binary_at(Store, Key, Bin, now_sec())),
    ?assertEqual(error, i2p_netdb:find_ls_5(Store, Key)).

netdb_type7_rejects_oversized_test() ->
    Store = i2p_netdb:new(),
    Key = rand_hash(),
    Bin = crypto:strong_rand_bytes(65537),
    ?assertEqual({error, too_large}, i2p_netdb:store_ls_7_binary_at(Store, Key, Bin, now_sec())),
    ?assertEqual(error, i2p_netdb:find_ls_7(Store, Key)).

%% A raw LeaseSet carries no published/expiry timestamp of its own, so the
%% store ages it out against a fixed 24 h insertion ceiling. One minute inside
%% the ceiling it is still there; one minute past it, gone.
raw_ls_24h_ceiling_test() ->
    T0 = now_sec(),
    Key5 = rand_hash(),
    Bin5 = crypto:strong_rand_bytes(64),
    Key7 = rand_hash(),
    Bin7 = crypto:strong_rand_bytes(64),
    Store0 = i2p_netdb:new(),
    {ok, Store1, added} = store_raw(5, Store0, Key5, Bin5, T0),
    {ok, Store2, added} = store_raw(7, Store1, Key7, Bin7, T0),

    Inside = T0 + 24 * 3600 - 60,
    {Store3, _} = i2p_netdb:remove_expired(Store2, Inside * 1000, Inside),
    ?assertEqual({ok, Bin5}, find_raw(5, Store3, Key5)),
    ?assertEqual({ok, Bin7}, find_raw(7, Store3, Key7)),

    %% The sweep mutates the store's shared table, so it runs again on the
    %% store the first sweep returned.
    Outside = T0 + 24 * 3600 + 60,
    {Store4, _} = i2p_netdb:remove_expired(Store3, Outside * 1000, Outside),
    ?assertEqual(error, find_raw(5, Store4, Key5)),
    ?assertEqual(error, find_raw(7, Store4, Key7)).

%% Raw LeaseSets share the router store's capacity bound and are evicted
%% least-recently-stored first, with an update promoting the key.
raw_ls_capacity_eviction_test() ->
    lists:foreach(fun assert_raw_ls_eviction/1, [5, 7]).

assert_raw_ls_eviction(Type) ->
    [K1, K2, K3, K4] = [rand_hash() || _ <- lists:seq(1, 4)],
    Bin = crypto:strong_rand_bytes(16),
    T0 = now_sec(),
    Store0 = i2p_netdb:new(2),
    {ok, Store1, added} = store_raw(Type, Store0, K1, Bin, T0),
    {ok, Store2, added} = store_raw(Type, Store1, K2, Bin, T0),
    {ok, Store3, added} = store_raw(Type, Store2, K3, Bin, T0),
    ?assertEqual(error, find_raw(Type, Store3, K1)),
    ?assertEqual({ok, Bin}, find_raw(Type, Store3, K2)),
    ?assertEqual({ok, Bin}, find_raw(Type, Store3, K3)),
    %% Re-storing K2 promotes it, so K3 is the least recent and goes next.
    {ok, Store4, updated} = store_raw(Type, Store3, K2, Bin, T0),
    {ok, Store5, added} = store_raw(Type, Store4, K4, Bin, T0),
    ?assertEqual({ok, Bin}, find_raw(Type, Store5, K2)),
    ?assertEqual(error, find_raw(Type, Store5, K3)),
    ?assertEqual({ok, Bin}, find_raw(Type, Store5, K4)).

store_raw(5, Store, Key, Bin, NowSec) ->
    i2p_netdb:store_ls_5_binary_at(Store, Key, Bin, NowSec);
store_raw(7, Store, Key, Bin, NowSec) ->
    i2p_netdb:store_ls_7_binary_at(Store, Key, Bin, NowSec).

find_raw(5, Store, Key) ->
    i2p_netdb:find_ls_5(Store, Key);
find_raw(7, Store, Key) ->
    i2p_netdb:find_ls_7(Store, Key).
