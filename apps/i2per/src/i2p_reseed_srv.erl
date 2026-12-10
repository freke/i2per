-module(i2p_reseed_srv).

-moduledoc """
Fresh reseed worker: at every router boot, downloads the latest signed SU3
reseed file and feeds the resulting RouterInfos into the NetDb via
`f:i2p_peer:learn_ri/1`.

Started by `m:i2per_sup` only when app env `i2per` -> `reseed` is enabled:

```erlang
application:set_env(i2per, reseed, #{
    enabled => true,          %% default: absent (off)
    hosts => [..],            %% optional host list override
    trust_extra => #{...}     %% optional extra signer certificates
})
```

The pass runs on every boot: `m:i2p_reseed`'s fetch is always a fresh HTTPS
request, and the threshold skip this module used to consult (`min_routers`)
is gone — a router that already holds a populated NetDb still downloads the
latest bundle at every run (#BPAWEWC). `min_routers` is still read from the
options map and round-trips through `m:i2p_config`, but nothing consults it
any more.

The worker exits normally after its one pass; `temporary` restart semantics
mean it never runs twice per boot, whether it succeeds or fails. A failed
bootstrap is logged and waits for the next router start; recovery lives above,
in the operator's boot cycle.
""".

-behaviour(gen_server).

-export([start_link/1]).
-export([init/1, handle_call/3, handle_cast/2, handle_info/2]).

-doc "Start one bootstrap pass. `Opts` — see the module doc.".
-spec start_link(map()) -> {ok, pid()} | {error, term()}.
start_link(Opts) ->
    gen_server:start_link({local, ?MODULE}, ?MODULE, Opts, []).

-spec init(map()) -> {ok, map(), 0}.
init(Opts) ->
    %% Timeout 0 = run on the next scheduler slot, so start_link returns
    %% before any network I/O happens.
    {ok, #{opts => Opts}, 0}.

-spec handle_call(term(), term(), map()) -> {reply, ok, map()}.
handle_call(_Request, _From, State) ->
    {reply, ok, State}.

-spec handle_cast(term(), map()) -> {noreply, map()}.
handle_cast(_Msg, State) ->
    {noreply, State}.

-spec handle_info(term(), map()) -> {stop, normal | shutdown, map()}.
handle_info(timeout, State) ->
    reseed(State);
handle_info(_Info, State) ->
    {stop, normal, State}.

%%%%%%% %%% Internal %%%%%%%

reseed(State) ->
    #{opts := Opts} = State,
    Hosts = maps:get(hosts, Opts, i2p_reseed:default_hosts()),
    TrustStore = maps:merge(i2p_reseed:load_trust_store(), maps:get(trust_extra, Opts, #{})),
    case i2p_reseed:run(Hosts, TrustStore) of
        {ok, Ris} ->
            logger:info("reseed succeeded: ~p RouterInfos", [length(Ris)]),
            lists:foreach(fun i2p_peer:learn_ri/1, Ris),
            ok = i2p_peer:discover(),
            %% Announce ourselves to the closest floodfills with reply tokens
            %% now that the NetDb holds the reseed bundle (#62EV35H).
            ok = i2p_peer:publish_floodfills(),
            {stop, normal, State};
        {error, Reason} ->
            %% Log-only. A reseed is out-of-band bootstrapping: there is no pending
            %% lookup and no store to be refused, so no event describes it.
            i2p_log:emit(reseed_failed, "reseed failed: ~0p", [Reason]),
            {stop, normal, State}
    end.
