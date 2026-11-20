-module(i2p_transport_ssu2).

-moduledoc "SSU2 adapter for the i2p_transport behaviour.".

-behaviour(i2p_transport).

-export([name/0, listen/2, dial/2, published_address/1, reachability/0]).

-doc "Transport name atom.".
-spec name() -> ssu2.
name() -> ssu2.

-doc "Start the SSU2 supervisor/listener if requested.".
-spec listen(map(), map()) -> {ok, pid()} | {error, term()}.
listen(Local, Opts) ->
    try
        Host = maps:get(host, Opts, maps:get(host, Local, <<"127.0.0.1">>)),
        Port = maps:get(port, Opts),
        LocalKeys = maps:get(local_keys, Opts),
        Owner = maps:get(owner, Opts, i2p_peer),
        i2p_ssu2_sup:start_link(Host, Port, LocalKeys, Owner)
    catch
        _:_ -> {error, not_available}
    end.

-doc "Dial via SSU2 connection.".
-spec dial(map(), map()) -> {ok, pid(), term()} | {error, term()}.
dial(_Peer, Opts) ->
    try
        i2p_ssu2_conn:connect(
            maps:get(local_keys, Opts),
            maps:get(remote_opts, Opts),
            maps:get(ri_block, Opts),
            maps:get(listener, Opts)
        )
    catch
        _:_ -> {error, not_available}
    end.

-doc """
Build the published SSU2 RouterAddress if SSU2 is available.

When `ssu2_published` is `true` (the default for legacy callers) the address
carries `host`/`port` and is directly dialable. When it is `false` the
non-published introducer form is built instead: no `host`/`port` options, the
non-published cost, and the caps family derived from `host` (which is never
published as an option by `i2p_router_info:ssu2_introducer_address/4`).
""".
-spec published_address(map()) -> map() | none.
published_address(Local) ->
    try
        case i2p_identity:ssu2_available() of
            true ->
                Host = maps:get(host, Local),
                Port = maps:get(ssu2_port, Local, maps:get(port, Local)),
                Pub = maps:get(static_pub, Local),
                Intro = maps:get(intro_key, Local),
                case maps:get(ssu2_published, Local, true) of
                    true ->
                        i2p_router_info:ssu2_address(Host, Port, Pub, Intro);
                    false ->
                        i2p_router_info:ssu2_introducer_address(
                            Host, Pub, Intro, maps:get(ssu2_introducers, Local, [])
                        )
                end;
            false ->
                none
        end
    catch
        Class:Reason:Stack ->
            logger:warning(
                "i2p_transport_ssu2:published_address failed: ~p:~p ~p",
                [Class, Reason, Stack]
            ),
            none
    end.

-doc "SSU2 reachability via the reachability service.".
-spec reachability() -> reachable | firewalled | unknown.
reachability() ->
    try
        i2p_ssu2_reachability:status()
    catch
        _:_ -> unknown
    end.
