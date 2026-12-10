%% A localhost server supplies an SU3 file signed by an in-test key. The worker
%% fetches it through `i2p_reseed:run/2` and feeds the RouterInfos into the NetDb
%% through the peer manager. The worker is expected to exit normally; NetDb
%% writes are awaited with a deadline.
%%
%% This case failed under the full gate about one run in seventeen, and `#Q6NKB9P`
%% is why it is here rather than in a rerun: the loss was upstream of everything
%% below. `f:zip_ris/1` named each entry with the RouterInfo's **raw 32 hash bytes**
%% instead of the spec's I2P Base64, and `m:i2p_reseed`'s entry-name filter asked
%% `filename:extension/1`, which reads `/` as a directory separator. A hash whose
%% last byte was 47 produced the name `routerInfo-<31 bytes>/.dat`, the filter
%% answered `<<>>`, and `m:i2p_reseed` returned one RouterInfo for a bundle of two.
%% The second `learn_ri` cast was never sent, so the NetDb was one router short,
%% nothing refused anything, and the gate went red with no line to explain it.
%%
%% Both halves are fixed: the fixture names entries as
%% `f:i2p_ct_helpers:reseed_zip/1` (Base64, so no `/`, as a real mirror serves
%% them), and `m:i2p_reseed` matches the suffix itself rather than through a path
%% function -- the filter no longer depends on the name being path-safe, which is
%% the half that mattered. An entry it still cannot take is logged as
%% `reseed_routerinfo_skipped` instead of vanishing.
%%
%% **Do NOT fix a miss here by raising ?STORE_BUDGET_MS.** Measured across nine
%% full-gate runs the whole chain -- SU3 fetch, verify, unzip, the learn_ri cast,
%% the peer manager, and the netdb_srv write -- completes in 26..41 ms, a spread of
%% 15 ms against a 10 s budget, so the margin is roughly 240x and the latency is
%% effectively constant even under cover-instrumented load. A miss is categorical
%% rather than slow, and the category it was in had nothing to do with this budget.
%%
%% The per-RouterInfo latency is logged on every run precisely so the budget above
%% can be re-checked against observation, and `dump_miss/2` records the state that
%% discriminates the causes that remain: a netdb router count of 0 means no
%% learn_ri ever arrived, 1 means one of the two was lost, and 2 means both landed
%% and the lookup key is wrong.

-module(i2p_reseed_srv_SUITE).

-export([all/0, suite/0, init_per_testcase/2]).

%% How long to wait for a reseeded RouterInfo to reach the NetDb after the
%% worker has exited. The learn_ri casts traverse fetch -> session -> peer
%% manager -> netdb_srv, so this covers a whole chain, not one hop. Measured
%% latency is logged per RouterInfo so this number can be revisited against
%% observation rather than guesswork.
-define(STORE_BUDGET_MS, 10_000).

-export([reseed_worker_fills_netdb/1, reseed_runs_when_netdb_populated/1]).

all() ->
    [reseed_worker_fills_netdb, reseed_runs_when_netdb_populated].

%% Generous timetrap on purpose: the case's own budget can legitimately reach
%% 30s (10s waiting for the worker's normal exit, then a 10s poll per
%% RouterInfo), so a 30s timetrap would fire before the test exhausted its own
%% timeouts and report a misleading failure instead of the real timeout.
suite() ->
    [{timetrap, 60000}].

%% The case starts its own netdb_srv and peer manager standalone, so any i2per
%% app left running by a previous suite (which owns the same registered names)
%% is stopped first.
init_per_testcase(_Case, Config) ->
    _ = application:stop(i2per),
    Config.

reseed_worker_fills_netdb(_Config) ->
    {StaticPub, StaticPriv} = i2p_crypto:x25519_keygen(),
    {SignPub, Seed} = i2p_crypto:ed25519_keygen(),
    Identity = i2p_keys:from_keys(StaticPub, SignPub),
    IV = crypto:strong_rand_bytes(16),
    Addr = i2p_router_info:ntcp2_address(<<"127.0.0.1">>, 9150, StaticPub, IV),
    Opts = #{<<"netId">> => <<"2">>, <<"router.version">> => <<"0.9.74">>},
    Local = #{
        static_priv => StaticPriv,
        static_pub => StaticPub,
        iv => IV,
        sign_seed => Seed,
        identity => Identity,
        ri => i2p_router_info:build(Identity, erlang:system_time(millisecond), [Addr], Opts, Seed)
    },
    Ris = [remote_ri(4800), remote_ri(4801)],
    {Port, Su3Srv} = i2p_ct_helpers:serve_su3(sign(Ris)),
    {ok, NetDb} = i2p_netdb_srv:start_link(),
    {ok, Peer} = i2p_peer:start_link(Local, []),
    {ok, Worker} = i2p_reseed_srv:start_link(#{
        hosts => [url(Port)],
        trust_extra => #{<<"test-signer">> => element(2, keypair())}
    }),
    MRef = erlang:monitor(process, Worker),
    T0 = erlang:monotonic_time(millisecond),
    try
        receive
            {'DOWN', MRef, process, Worker, normal} -> ok
        after 10_000 ->
            error(worker_lingered)
        end,
        TWorker = erlang:monotonic_time(millisecond) - T0,
        %% learn_ri is a cast: wait on a deadline for both RouterInfos to land.
        lists:foreach(
            fun(RI) ->
                Hash = i2p_router_info:hash(RI),
                {ok, Elapsed} = await_stored(Hash, T0),
                ct:pal("reseed latency: worker=~pms ri=~pms", [TWorker, Elapsed])
            end,
            Ris
        ),
        2 = i2p_netdb_srv:count()
    after
        gen_server:stop(Peer),
        gen_server:stop(NetDb),
        i2p_ct_helpers:stop_su3_server(Su3Srv)
    end.

%% The pass runs on every boot: it does not skip when the NetDb already
%% holds `min_routers` routers, because the fresh fetch is the point of the
%% ticket (#BPAWEWC) — a steady-state router gets the latest bundle anyway.
reseed_runs_when_netdb_populated(_Config) ->
    {StaticPub, StaticPriv} = i2p_crypto:x25519_keygen(),
    {SignPub, Seed} = i2p_crypto:ed25519_keygen(),
    Identity = i2p_keys:from_keys(StaticPub, SignPub),
    IV = crypto:strong_rand_bytes(16),
    Addr = i2p_router_info:ntcp2_address(<<"127.0.0.1">>, 9150, StaticPub, IV),
    Opts = #{<<"netId">> => <<"2">>, <<"router.version">> => <<"0.9.74">>},
    Local = #{
        static_priv => StaticPriv,
        static_pub => StaticPub,
        iv => IV,
        sign_seed => Seed,
        identity => Identity,
        ri => i2p_router_info:build(Identity, erlang:system_time(millisecond), [Addr], Opts, Seed)
    },
    SeedRI = remote_ri(4900),
    Ris = [remote_ri(4800), remote_ri(4801)],
    {Port, Su3Srv} = i2p_ct_helpers:serve_su3(sign(Ris)),
    {ok, NetDb} = i2p_netdb_srv:start_link(),
    {ok, Peer} = i2p_peer:start_link(Local, []),
    %% Populate the NetDb at the threshold the old skip consulted.
    added = i2p_netdb_srv:store(SeedRI, erlang:system_time(millisecond)),
    {ok, Worker} = i2p_reseed_srv:start_link(#{
        hosts => [url(Port)],
        trust_extra => #{<<"test-signer">> => element(2, keypair())},
        min_routers => 1
    }),
    MRef = erlang:monitor(process, Worker),
    T0 = erlang:monotonic_time(millisecond),
    try
        receive
            {'DOWN', MRef, process, Worker, normal} -> ok
        after 10_000 ->
            error(worker_lingered)
        end,
        %% With the skip gone, the worker's two RIs must land in the NetDb even
        %% though the threshold was met before it started.
        lists:foreach(
            fun(RI) ->
                {ok, _} = await_stored(i2p_router_info:hash(RI), T0)
            end,
            Ris
        )
    after
        gen_server:stop(Peer),
        gen_server:stop(NetDb),
        i2p_ct_helpers:stop_su3_server(Su3Srv)
    end.

await_stored(Hash, T0) ->
    %% Deadline-based poll, no fixed iteration budget. Each of the two
    %% learn_ri casts traverses fetch -> session -> peer manager -> netdb_srv,
    %% and may take longer than a fixed 2s window under load.
    F = fun() ->
        case i2p_netdb_srv:find(Hash) of
            {ok, _} -> true;
            not_found -> false
        end
    end,
    try i2p_ct_helpers:await(F, ?STORE_BUDGET_MS) of
        ok ->
            {ok, erlang:monotonic_time(millisecond) - T0}
    catch
        error:timeout ->
            dump_miss(Hash, T0),
            error(timeout)
    end,
    {ok, erlang:monotonic_time(millisecond) - T0}.

%% Cold-path diagnostics for a RouterInfo that never reached the NetDb.
%%
%% `m:i2p_ct_helpers` `await/2` already reports whether the condition was merely
%% late or genuinely absent; this adds the subsystem state that discriminates
%% the causes. The router count is the decisive number: 0 means no learn_ri ever
%% reached this NetDb, 1 means one of the two landed and the other was lost, and
%% 2 means both landed and the lookup key is wrong. The liveness lines matter
%% because `i2p_peer` and `i2p_netdb_srv` are registered singletons, and
%% `i2p_netdb_srv:start_link/0` is a plain `{local, ...}` start rather than an
%% acquire-or-reuse -- so a previous suite's process would fail this case's
%% `{ok, NetDb}` match loudly rather than hand back a stale one, and a name that
%% is registered *here* is this case's own.
dump_miss(Hash, T0) ->
    Elapsed = erlang:monotonic_time(millisecond) - T0,
    ct:pal("reseed miss for hash ~0p after ~pms (budget ~pms)", [
        Hash, Elapsed, ?STORE_BUDGET_MS
    ]),
    ct:pal("  i2p_peer registered   = ~0p", [whereis(i2p_peer)]),
    ct:pal("  i2p_netdb_srv reg.    = ~0p", [whereis(i2p_netdb_srv)]),
    ct:pal("  netdb router count    = ~0p", [safe(fun() -> i2p_netdb_srv:count() end)]),
    ct:pal("  find(Hash)            = ~0p", [safe(fun() -> i2p_netdb_srv:find(Hash) end)]),
    ct:pal("  peer status           = ~0p", [safe(fun() -> i2p_peer:status() end)]),
    ok.

safe(Fun) ->
    try Fun() of
        Value -> Value
    catch
        _Class:_Reason -> unavailable
    end.

%% --------------------------------------------------------------------------
%% Fixtures
%% --------------------------------------------------------------------------

%% Shared with the other reseed-shaped suites and generated once per run. See
%% `i2p_ct_helpers:su3_keypair/0` for why the key is 4096 bits.
keypair() ->
    i2p_ct_helpers:su3_keypair().

sign(Ris) ->
    {Priv, _Cert} = keypair(),
    Zip = zip_ris(Ris),
    i2p_su3:encode(<<"1789000000">>, <<"test-signer">>, Zip, Priv).

zip_ris(Ris) ->
    i2p_ct_helpers:reseed_zip(Ris).

remote_ri(Port) ->
    {StaticPub, _StaticPriv} = i2p_crypto:x25519_keygen(),
    {SignPub, Seed} = i2p_crypto:ed25519_keygen(),
    Identity = i2p_keys:from_keys(StaticPub, SignPub),
    IV = crypto:strong_rand_bytes(16),
    Addr = i2p_router_info:ntcp2_address(<<"127.0.0.1">>, Port, StaticPub, IV),
    Opts = #{<<"netId">> => <<"2">>, <<"router.version">> => <<"0.9.74">>},
    i2p_router_info:build(Identity, erlang:system_time(millisecond), [Addr], Opts, Seed).

url(Port) ->
    lists:flatten(io_lib:format("http://127.0.0.1:~b/", [Port])).
