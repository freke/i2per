-module(i2per_sup).

-moduledoc """
The top-level supervisor of the i2per application.

Holds the event bus, runtime configuration service, NetDb store, peer
reputation store, reachability decision, NTCP2 and SSU2 supervisors, peer
connection manager, tunnel manager, lookup service, address-book services, the
SAM v3 bridge supervisor, and — when the operator has enabled them — the two
SSU2 introducer coordinators (`m:i2p_relay_coord`, `m:i2p_peertest_coord`),
started in attach mode with no listener of their own. The `i2per_status` web
service is a separate application and is not started here.

In persistent operator mode, app env `i2per` -> `data_dir` selects the identity
directory and `seeds` supplies bootstrap RouterInfos. The NTCP2 supervisor
starts with a boot listener bound on the configured local port (owner
`m:i2p_peer`), so the router can accept inbound connections when its RouterInfo
publishes that endpoint. A firewalled boot still binds the local listener for
outbound handshakes but publishes the cost-14 non-published RouterInfo form.
When app env `i2per` -> `ssu2` serves UDP
(`f:i2p_identity:ssu2_available/0`), the SSU2 supervisor starts with a UDP boot
listener on the configured SSU2 port and the RouterInfo advertises the SSU2
address. In explicit test mode, app env `i2per` ->
`i2p_peer` supplies the identity and seeds directly, and no listener is bound
because the test owns its listeners.

The published `host` (app env `i2per` -> `host`, default `127.0.0.1`) is
validated: a non-public literal (loopback, private, link-local, multicast,
unspecified) or a hostname resolving to only non-public addresses is a config
error and raises the process, so we never publish an undialable RouterInfo on
the live network. Set app env `i2per` -> `allow_private_host = true` to opt
out (tests and local-only boots).

Both the peer manager and tunnel manager are started in one of two modes:

* **Explicit** — app env `i2per` -> `i2p_peer` carries `#{local, seeds}`.
* **Persistent** — app env `i2per` -> `data_dir` names a directory where
  `m:i2p_identity` stores the identity file; `seeds` carries bootstrap
  RouterInfos.

The `Local` identity map is computed once and shared between all managers.
""".

-behaviour(supervisor).

-export([start_link/0, init/1, apply_coordinator/2, apply_upnp/1, enable/1, disable/1]).

-spec start_link() -> {ok, pid()} | {error, term()}.
start_link() ->
    supervisor:start_link({local, ?MODULE}, ?MODULE, []).

init([]) ->
    LocalSeeds = resolve_local(),
    report_started_as(LocalSeeds),
    %% Build each domain group's child list, then wrap each non-empty (or always)
    %% group in its own supervisor. `i2per_sup` itself stays `one_for_one` and
    %% only holds the domain supervisors, so a crash in one domain restarts that
    %% domain's supervisor rather than the whole core.
    CoreChildren = [
        %% Counter home before the bus, deliberately. `i2p_events:start_link/0`
        %% samples the backlog gauge once before its first tick so the figure
        %% exists from boot rather than after one interval -- and that sample is
        %% a documented no-op while this process is absent. The other order left
        %% the read API carrying no backlog at all for the first tick, with an
        %% absent gauge indistinguishable from a sampler that had died.
        counters_child(),
        events_child(),
        config_srv_child(),
        peer_rep_child(),
        reachability_child()
    ],
    NetDbChildren = netdb_children(),
    {PeerChildren, TunnelChildren, ClientChildren, OptionalChildren} =
        domain_children(LocalSeeds),
    TransportChildren = transport_children(LocalSeeds),
    Children = [
        domain_sup_spec(i2p_core_sup, i2p_core_sup, CoreChildren),
        domain_sup_spec(i2p_netdb_sup, i2p_netdb_sup, NetDbChildren),
        domain_sup_spec(i2p_peer_sup, i2p_peer_sup, PeerChildren),
        domain_sup_spec(i2p_tunnel_sup, i2p_tunnel_sup, TunnelChildren),
        domain_sup_spec(i2p_transport_sup, i2p_transport_sup, TransportChildren),
        domain_sup_spec(i2p_client_sup, i2p_client_sup, ClientChildren),
        domain_sup_spec(i2p_optional_sup, i2p_optional_sup, OptionalChildren)
    ],
    {ok, {#{strategy => one_for_one, intensity => 10, period => 10}, Children}}.

%% Split the manager/coordinator/upnp/reseed children into their domain groups.
%% `error` (no identity) keeps every identity-dependent group empty, matching
%% the previous `manager_children(error) -> []` behaviour.
-spec domain_children(local_seeds()) ->
    {[supervisor:child_spec()], [supervisor:child_spec()], [supervisor:child_spec()], [
        supervisor:child_spec()
    ]}.
domain_children({ok, Local, Seeds, Listen}) ->
    PeerChildren = [
        peer_child_spec(Local, Seeds),
        lookup_srv_child_spec(Local)
    ],
    TunnelChildren =
        [
            tunnel_srv_child_spec(Local)
        ] ++ server_tunnels_children(),
    ClientChildren =
        [
            sam_sup_child_spec(Local, Listen),
            addressbook_child_spec(),
            i2p_ratchet_srv:child_spec([])
        ] ++ subs_children() ++ addressbook_pub_children(),
    OptionalChildren =
        coordinator_children({ok, Local, Seeds, Listen}) ++
            upnp_children() ++ reseed_children(),
    {PeerChildren, TunnelChildren, ClientChildren, OptionalChildren};
domain_children(error) ->
    {[], [], [], upnp_children()}.

%% Config-driven transport children (Z2DRRT5): only the transports listed in
%% app env `i2per` -> `transports` (default [ntcp2, ssu2]) are brought up.
-spec transport_children(local_seeds()) -> [supervisor:child_spec()].
transport_children(LocalSeeds) ->
    Registered = i2p_transport:configured(),
    Ntcp2 =
        case lists:member(ntcp2, Registered) of
            true -> ntcp2_sup_children(LocalSeeds);
            false -> []
        end,
    Ssu2 =
        case lists:member(ssu2, Registered) of
            true -> ssu2_sup_children(LocalSeeds);
            false -> []
        end,
    Ntcp2 ++ Ssu2.

-spec domain_sup_spec(atom(), module(), [supervisor:child_spec()]) -> supervisor:child_spec().
domain_sup_spec(Id, Module, Children) ->
    #{
        id => Id,
        start => {Module, start_link, [Children]},
        restart => permanent,
        shutdown => infinity,
        type => supervisor,
        modules => [Module]
    }.

%% ADR 0002's "it started and I don't know with what".
%%
%% Reported from here rather than from `m:i2per_app` because this is where the
%% answers are computed: `f:resolve_local/0` is what turns a data directory into a
%% seed count and a listening address, and asking for them again from outside
%% would either run the identity path twice or restate its defaults here. Both are
%% worse than reporting the values this function already has.
%%
%% Before the children start, for the same reason the configuration line is: a
%% router that dies coming up has still told the operator what it was trying to be.
-spec report_started_as(local_seeds()) -> ok.
report_started_as({ok, Local, Seeds, Listen}) ->
    i2p_log:emit(
        started_as,
        "i2per started as: ~s",
        [render_started_as(Local, Seeds, Listen)]
    );
report_started_as(error) ->
    i2p_log:emit(
        started_as,
        "i2per started as: ~s",
        ["(no identity and no seed list; running without a listener)"]
    ).

%% The listen address is read off the RouterInfo rather than off the environment,
%% because the RouterInfo is what the network will be told and the environment is
%% only what the router was asked for. They agree today; reporting the published
%% one means the line stays true if they ever stop agreeing.
%%
%% The address map is in wire shape -- binary keys, and a port carried as its
%% decimal string -- so the values are interpolated as strings rather than decoded.
%% That is the port as the RouterInfo writes it, which is what the operator would
%% find in a RouterInfo dump, and decoding it would mean a second copy of the
%% `resolve_local_from_disk/0` defaults or a fallback for a non-numeric port.
-spec render_started_as(term(), list(), term()) -> string().
render_started_as(Local, Seeds, Listen) ->
    lists:flatten(
        io_lib:format(
            "version=~s ~s data_dir=~s live=~p seeds=~p ~s",
            [
                vsn(),
                render_listen(Local, Listen),
                render_data_dir(),
                live_network_enabled(),
                length(Seeds),
                render_distribution()
            ]
        )
    ).

-spec render_listen(term(), term()) -> string().
render_listen(_Local, no_listen) ->
    %% The explicit-identity mode: no listener is bound, so there is no address to
    %% report. `sam_port` is still reported, because it is a *configured* value and
    %% the answer to "did the operator ask for one" is the same either way.
    lists:flatten(
        io_lib:format("listen=none sam_port=~s", [render_opt(application:get_env(i2per, sam_port))])
    );
render_listen(Local, listen) ->
    SamPort = render_opt(application:get_env(i2per, sam_port)),
    case published_address(Local) of
        {ok, Host, Port} ->
            lists:flatten(io_lib:format("listen=~s:~s sam_port=~s", [Host, Port, SamPort]));
        none ->
            %% A listener *is* bound; what is missing is the published address,
            %% because the configured host is not reachable and
            %% `m:i2p_identity:validate_host/1` therefore refuses to put one in the
            %% RouterInfo. Reported as `unpublished` rather than `none` because the
            %% two mean opposite things to an operator deciding whether the router is
            %% working, and `none` here would read as "nothing is listening", which
            %% is false and would send them looking in the wrong place.
            lists:flatten(io_lib:format("listen=unpublished sam_port=~s", [SamPort]))
    end.

%% The NTCP2 address out of the published set, with its host and port.
%%
%% A RouterInfo can publish several addresses, so a UDP-serving boot carries an
%% NTCP2 and an SSU2 one and the list is not length one. NTCP2 is named
%% specifically: it is the transport `listen` means here, and an operator reading
%% "listen=" wants the transport the router dials peers over, not the peer-test one.
%%
%% Returns `none` rather than raising when the address carries no host or port,
%% which is what an unreachable configured host produces -- `m:i2p_identity`'s host
%% validation leaves the address in place and omits the pair, rather than dropping
%% the address. See `f:render_listen/2` for what the line says in that case.
-spec published_address(i2p_peer:local_keys()) -> {ok, binary(), binary()} | none.
published_address(Local) ->
    Addresses = i2p_router_info:addresses(maps:get(ri, Local)),
    Ntcp2 = [
        Address
     || Address <- Addresses,
        maps:get(transport, Address, undefined) =:= <<"NTCP2">>
    ],
    case Ntcp2 of
        [Address | _] -> address_host_port(Address);
        [] -> none
    end.

-spec address_host_port(map()) -> {ok, binary(), binary()} | none.
address_host_port(Address) ->
    Options = maps:get(options, Address),
    case {maps:find(<<"host">>, Options), maps:find(<<"port">>, Options)} of
        {{ok, Host}, {ok, Port}} -> {ok, Host, Port};
        _ -> none
    end.

%% `data_dir` is absent in the explicit-identity mode, which is the test and
%% embedded-boot mode. Reported as `none` rather than omitted so the line keeps the
%% same shape in both modes, and a reader is not left guessing whether the field
%% was absent or empty.
-spec render_data_dir() -> string().
render_data_dir() ->
    render_opt(application:get_env(i2per, data_dir)).

-spec render_opt({ok, term()} | undefined) -> string().
render_opt({ok, Value}) -> lists:flatten(io_lib:format("~0p", [Value]));
render_opt(undefined) -> "none".

%% The distribution posture, as the running node can actually observe it.
%%
%% `dist=on` with the node name is the part an operator needs: the name is what
%% `bin/i2per rpc` is given. `dist_range` is `kernel`'s configured
%% `inet_dist_listen_min`/`max`, which is the release's choice and the number a
%% firewall rule is written against.
%%
%% **What this line deliberately does not say: whether the node is listening.**
%% There is no reliable way to ask from inside the VM on this OTP. `net_kernel:info/0`
%% and `net_kernel:info/1` do not exist, `net_adm:local_port/0` does not exist, and
%% `erlang:system_info(dist_ctrl)` returns `[]` whether the node was started with
%% `-sname` or with `-dist_listen false` -- all four checked rather than assumed,
%% because a boot line that guesses at this would be reporting a firewall
%% question it has no access to. `vm.args` and the operator's firewall are where
%% that is answered; ADR 0002's release default keeps `-dist_listen false`.
%%
%% The cookie is never named. It is the secret, and this line is read by anybody who
%% can read the log.
-spec render_distribution() -> string().
render_distribution() ->
    case node() of
        nonode@nohost ->
            "dist=off";
        Node ->
            lists:flatten(
                io_lib:format("node=~p dist=on dist_range=~s", [Node, dist_range()])
            )
    end.

-spec dist_range() -> string().
dist_range() ->
    case
        {
            application:get_env(kernel, inet_dist_listen_min),
            application:get_env(kernel, inet_dist_listen_max)
        }
    of
        {{ok, Min}, {ok, Max}} -> lists:flatten(io_lib:format("~p-~p", [Min, Max]));
        _ -> "default"
    end.

-spec vsn() -> string().
vsn() ->
    case application:get_key(i2per, vsn) of
        {ok, Vsn} -> lists:flatten(io_lib:format("~s", [Vsn]));
        undefined -> "unknown"
    end.

%% The status event bus every other component announces on. Early, and ahead of
%% everything that subscribes: `m:i2p_ssu2_reachability` attaches in its `init/1`,
%% so a bus that is not yet up would block the supervisor rather than delay a
%% subscription.
events_child() ->
    #{
        id => i2p_events,
        start => {i2p_events, start_link, []},
        restart => permanent,
        shutdown => 5000,
        type => worker,
        modules => [i2p_events]
    }.

%% First child: the counter home. Nothing blocks on it — `i2p_counters:add/2` and
%% `i2p_counters:set_gauge/2` are no-ops while it is absent — but the counters a
%% transport increments on its first packet should not be the ones lost to a start
%% order, and the bus samples its backlog gauge once at startup.
counters_child() ->
    #{
        id => i2p_counters,
        start => {i2p_counters, start_link, []},
        restart => permanent,
        shutdown => 5000,
        type => worker,
        modules => [i2p_counters]
    }.

%% Validated runtime configuration front door (`m:i2p_config_srv`).
config_srv_child() ->
    #{
        id => i2p_config_srv,
        start => {i2p_config_srv, start_link, []},
        restart => permanent,
        shutdown => 5000,
        type => worker,
        modules => [i2p_config_srv]
    }.

%% The NetDb and its writer, in that order.
%%
%% The writer is a child of the same supervisor rather than spawned on demand
%% because a save that needs a process to exist first is a save that can fail to
%% happen. `permanent` because the writer is what puts the store on disk.
%%
%% Order matters only for shutdown, and only mildly: `one_for_one` stops children
%% in reverse start order, so the writer stops first and the NetDb's `f:terminate/2`
%% saves in-process. See `m:i2p_netdb_srv:f:terminate/2` for why that is the
%% arrangement it wants anyway.
netdb_children() ->
    [
        #{
            id => i2p_netdb_srv,
            start => {i2p_netdb_srv, start_link, []},
            restart => permanent,
            shutdown => 5000,
            type => worker,
            modules => [i2p_netdb_srv]
        },
        #{
            id => i2p_netdb_writer,
            start => {i2p_netdb_writer, start_link, []},
            restart => permanent,
            shutdown => 5000,
            type => worker,
            modules => [i2p_netdb_writer]
        }
    ].

%% The per-peer reliability store (`m:i2p_peer_rep`). Like the NetDb process it
%% is always up (memory-only without a data dir) so every component can query
%% `f:i2p_peer_rep:avoided/1` without registration races.
peer_rep_child() ->
    #{
        id => i2p_peer_rep,
        start => {i2p_peer_rep, start_link, []},
        restart => permanent,
        shutdown => 5000,
        type => worker,
        modules => [i2p_peer_rep]
    }.

%% The SSU2 inbound-reachability decision (`m:i2p_ssu2_reachability`) starts
%% before peer tests so `status/0,1` is available from boot. Private-host boots
%% also publish their firewalled decision before handling peer-test results.
reachability_child() ->
    #{
        id => i2p_ssu2_reachability,
        start => {i2p_ssu2_reachability, start_link, []},
        restart => permanent,
        shutdown => 5000,
        type => worker,
        modules => [i2p_ssu2_reachability]
    }.

ntcp2_sup_child() ->
    #{
        id => i2p_ntcp2_sup,
        start => {i2p_ntcp2_sup, start_link, []},
        restart => permanent,
        shutdown => infinity,
        type => supervisor,
        modules => [i2p_ntcp2_sup]
    }.

%% The NTCP2 supervisor: plain (no listener) except in the persistent boot,
%% where a boot listener bound on the configured local port accepts inbound
%% connections on behalf of the peer manager. The port is carried in the local
%% map so a non-published RouterInfo does not prevent the listener from starting.
ntcp2_sup_children({ok, Local, _Seeds, listen}) ->
    Port = maps:get(port, Local),
    [
        #{
            id => i2p_ntcp2_sup,
            start => {i2p_ntcp2_sup, start_link, [Port, Local, i2p_peer]},
            restart => permanent,
            shutdown => infinity,
            type => supervisor,
            modules => [i2p_ntcp2_sup]
        }
    ];
ntcp2_sup_children(_LocalSeeds) ->
    [ntcp2_sup_child()].

%% The SSU2 supervisor: a plain supervisor child unless the setting *serves* UDP
%% (app env `i2per` -> `ssu2`, see `f:i2p_identity:ssu2_available/0`), and in the
%% persistent boot it
%% additionally binds a UDP listener on the published SSU2 port (owner
%% `m:i2p_peer`) that accepts inbound sessions. The supervisor remains a child
%% when SSU2 is disabled so the session registry ETS tables exist for code
%% paths that consult them. The listener and outbound selection come online
%% only when enabled.
ssu2_sup_children(_LocalSeeds = {ok, Local, _Seeds, listen}) ->
    case i2p_identity:ssu2_available() of
        true ->
            Port =
                case i2p_router_info:ssu2_address_options(maps:get(ri, Local)) of
                    {ok, #{port := P}} when is_integer(P), P >= 1, P =< 65535 -> P;
                    _ -> i2p_identity:ssu2_port(maps:get(port, Local, 0))
                end,
            %% Bind the UDP listener on `listen_host` (defaulting to all
            %% interfaces) rather than on the published address, so a router
            %% that publishes a loopback or NATed address can still receive on
            %% every interface. The published address in the RouterInfo is
            %% unchanged. (#JNJ3AB6)
            BindHost =
                case application:get_env(i2per, listen_host) of
                    {ok, BH} when is_binary(BH) -> BH;
                    {ok, BH} when is_list(BH) -> list_to_binary(BH);
                    _ -> <<"0.0.0.0">>
                end,
            [
                #{
                    id => i2p_ssu2_sup,
                    start =>
                        {i2p_ssu2_sup, start_link, [BindHost, Port, ssu2_local(Local), i2p_peer]},
                    restart => permanent,
                    shutdown => infinity,
                    type => supervisor,
                    modules => [i2p_ssu2_sup]
                }
            ];
        false ->
            [ssu2_sup_child()]
    end;
ssu2_sup_children(_LocalSeeds) ->
    [ssu2_sup_child()].

ssu2_sup_child() ->
    #{
        id => i2p_ssu2_sup,
        start => {i2p_ssu2_sup, start_link, []},
        restart => permanent,
        shutdown => infinity,
        type => supervisor,
        modules => [i2p_ssu2_sup]
    }.

%% The SSU2 session local map: static keys + intro key (from the peer local
%% map) plus the signing material and RouterInfo needed by the SSU2 peer-test
%% Charlie/Bob roles (message 2 -> 3 responder and introducer relay).
ssu2_local(Local) ->
    #{
        static_priv => maps:get(static_priv, Local),
        static_pub => maps:get(static_pub, Local),
        intro_key => maps:get(intro_key, Local),
        sign_seed => maps:get(sign_seed, Local),
        sign_pub => maps:get(sign_pub, Local),
        hash => maps:get(hash, Local),
        ri => maps:get(ri, Local)
    }.

%% The local map the introducer coordinators route with, in attach mode.
%% Deliberately not `f:ssu2_local/1`: that carries `intro_key`, which only a
%% listener needs, and an attach-mode coordinator binds no listener — it sends
%% through the running router's sessions. Building the SSU2 map here would
%% crash every NTCP2-only boot (whose local map carries no intro key) while
%% building a spec nothing asked for. What a coordinator routes with is its own
%% RouterInfo, hash and signing material, plus the static keys
%% `f:dial_charlie/3`'s outbound dial needs; the intro key joins when the boot
%% serves UDP, which is when an SSU2 dial can exist at all.
coord_local_of(Local) ->
    Base =
        #{
            static_priv => maps:get(static_priv, Local),
            static_pub => maps:get(static_pub, Local),
            sign_seed => maps:get(sign_seed, Local),
            sign_pub => maps:get(sign_pub, Local),
            hash => maps:get(hash, Local),
            ri => maps:get(ri, Local)
        },
    case maps:find(intro_key, Local) of
        {ok, Intro} -> Base#{intro_key => Intro};
        error -> Base
    end.

%% (manager_children/1 folded into domain_children/1)
%% reseed_children/0 — the one-shot bootstrap worker (`m:i2p_reseed_srv`)
%% when app env `i2per` -> `reseed` is enabled. The NetDb threshold is
%% checked by the worker itself: supervisor specs are built before any child
%% runs, so querying `f:i2p_netdb_srv:count/0` here would always fail.
lookup_srv_child_spec(Local) ->
    #{
        id => i2p_lookup_srv,
        start => {i2p_lookup_srv, start_link, [maps:get(hash, Local)]},
        restart => permanent,
        shutdown => 5000,
        type => worker,
        modules => [i2p_lookup_srv]
    }.

%% addressbook_child_spec/0 - the hostname book; persists to
%% <data_dir>/hosts.txt when a data dir is configured, memory-only otherwise.
addressbook_child_spec() ->
    DataDir =
        case application:get_env(i2per, data_dir) of
            {ok, Dir} -> Dir;
            undefined -> undefined
        end,
    #{
        id => i2p_addressbook,
        start => {i2p_addressbook, start_link, [i2p_addressbook:hosts_file_for(DataDir)]},
        restart => permanent,
        shutdown => 5000,
        type => worker,
        modules => [i2p_addressbook]
    }.

%% subs_children/0 - the hosts.txt subscription fetcher when subscriptions
%% are configured via app env `i2per` -> `addressbook`.
subs_children() ->
    case application:get_env(i2per, live_network) of
        {ok, false} ->
            [];
        _ ->
            Opts =
                case application:get_env(i2per, addressbook) of
                    {ok, Value = #{subscriptions := [_ | _]}} -> Value;
                    _ -> #{}
                end,
            [subs_child_spec(Opts) || maps:is_key(subscriptions, Opts)]
    end.

subs_child_spec(Opts) ->
    #{
        id => i2p_addressbook_subs,
        start => {i2p_addressbook_subs, start_link, [Opts]},
        restart => permanent,
        shutdown => 5000,
        type => worker,
        modules => [i2p_addressbook_subs]
    }.

%% server_tunnels_children/0 - one server-tunnel child per service declared
%% via app env `i2per` -> `server_tunnels` (programmatic) plus the parsed
%% `tunnels.conf` entries (`server_tunnels_file`, built by `m:i2p_config`);
%% both feed `m:i2p_server_tunnel`.
server_tunnels_children() ->
    [i2p_server_tunnel:child_spec(Decl) || Decl <- i2p_server_tunnel_decls()].

i2p_server_tunnel_decls() ->
    app_env_decls() ++ file_decls().

app_env_decls() ->
    case application:get_env(i2per, server_tunnels) of
        {ok, Decls} when is_list(Decls) ->
            Decls;
        _ ->
            []
    end.

file_decls() ->
    case application:get_env(i2per, server_tunnels_file) of
        {ok, Decls} when is_list(Decls) ->
            Decls;
        _ ->
            []
    end.

reseed_children() ->
    %% Live reseeding is opt-in. A normal local boot leaves it disabled unless
    %% `live_network = true` or `reseed.enabled = true` is selected. The worker
    %% runs a fresh pass at every boot (`m:i2p_reseed_srv`); the populated-NetDb
    %% skip is gone (#BPAWEWC).
    case reseed_enabled() of
        true -> [reseed_child_spec(default_reseed_opts())];
        false -> []
    end.

reseed_enabled() ->
    case application:get_env(i2per, reseed) of
        {ok, #{enabled := false}} -> false;
        {ok, #{enabled := true}} -> true;
        _ -> live_network_enabled()
    end.

live_network_enabled() ->
    case application:get_env(i2per, live_network) of
        {ok, true} -> true;
        _ -> false
    end.

default_reseed_opts() ->
    case application:get_env(i2per, reseed) of
        {ok, Opts} when is_map(Opts) -> maps:remove(enabled, Opts);
        _ -> #{}
    end.

reseed_child_spec(Opts) ->
    #{
        id => i2p_reseed_srv,
        start => {i2p_reseed_srv, start_link, [Opts]},
        %% Temporary: never restarted — a finished or failed bootstrap waits
        %% for the next router boot.
        restart => temporary,
        shutdown => 5000,
        type => worker,
        modules => [i2p_reseed_srv]
    }.

%% The SSU2 introducer coordinators (`m:i2p_relay_coord`, `m:i2p_peertest_coord`),
%% when the operator has enabled them. Both default off: the shipped profile is a
%% local client, and the relay coordinator in particular begins issuing relay
%% tags and emitting unsolicited datagrams to third-party addresses, so it is
%% gated on `live_network` in addition to its own key — the resolved decision on
%% the Charlie/introducer role.
%%
%% The gate is re-evaluated here, at every supervisor (re)start, rather than
%% consulted once at boot: the hot keys are runtime keys, so a value set through
%% `m:i2p_config_srv` lives in the application environment and survives a
%% supervisor crash — meaning the coordinators a hot set started come back with
%% the router. Boot, restart, and a hot set therefore all consult one predicate.
coordinator_children({ok, Local, _Seeds, _Listen}) ->
    %% Inlined in the comprehension, not computed here: the
    %% comprehension evaluates its expression only when the gate is
    %% true, which is what makes inlining the guard — a boot with both
    %% coordinators disabled must not build a spec nothing asked for.
    [
        coordinator_child(i2p_peertest_coord, coord_local_of(Local))
     || i2p_peertest_coord:enabled()
    ] ++
        [
            coordinator_child(i2p_relay_coord, coord_local_of(Local))
         || i2p_relay_coord:enabled()
        ].

coordinator_child(Module, CoordLocal) ->
    #{
        id => Module,
        start => {Module, start_attach, [CoordLocal]},
        restart => permanent,
        shutdown => 5000,
        type => worker,
        modules => [Module]
    }.

%% Apply a coordinator enable change at runtime — called by
%% `m:i2p_config_srv` when one of the two coordinator keys is set, the same
%% shape as `log_level` routing through `m:i2p_log:set_level/1`. An accepted
%% `true` starts the coordinator; an accepted `false` stops it and removes the
%% child, so a following set does not find a stopped-but-present child.
%%
%% The start path re-resolves the local map rather than holding it from `init/1`,
%% because a supervisor has no state to hold it in and the hot set is a rare
%% operator event: in the persistent boot that is one identity load from disk,
%% and in the explicit (test) boot an application-environment read.
-spec apply_coordinator(relay_coord | peertest_coord, boolean()) -> ok | {error, term()}.
apply_coordinator(Key, true) ->
    case coord_local() of
        {ok, CoordLocal} -> start_coord(Key, coordinator_child(coord_id(Key), CoordLocal));
        error -> {error, no_identity}
    end;
apply_coordinator(Key, false) ->
    stop_coord(Key).

coord_local() ->
    case resolve_local() of
        {ok, Local, _Seeds, _Listen} -> {ok, coord_local_of(Local)};
        error -> error
    end.

start_coord(Key, Spec) ->
    case supervisor:start_child(i2p_optional_sup, Spec) of
        {ok, _Pid} ->
            application:set_env(i2per, Key, true),
            ok;
        {error, {already_started, _Pid}} ->
            application:set_env(i2per, Key, true),
            ok;
        {error, already_present} ->
            _ = supervisor:delete_child(i2p_optional_sup, coord_id(Key)),
            case supervisor:start_child(i2p_optional_sup, Spec) of
                {ok, _Pid} ->
                    application:set_env(i2per, Key, true),
                    ok;
                {error, Reason} ->
                    {error, Reason}
            end;
        {error, Reason} ->
            {error, Reason}
    end.

stop_coord(Key) ->
    Id = coord_id(Key),
    case supervisor:terminate_child(i2p_optional_sup, Id) of
        ok ->
            _ = supervisor:delete_child(i2p_optional_sup, Id),
            application:set_env(i2per, Key, false),
            ok;
        {error, not_found} ->
            application:set_env(i2per, Key, false),
            ok;
        {error, Reason} ->
            {error, Reason}
    end.

%% Apply a UPnP enable change at runtime. Same shape as `apply_coordinator/2`,
%% but the service needs no identity and no coordinator seed, so the start path
%% is just the child spec. An env write happens only on success, so a failed
%% start leaves the setting and the running state in agreement.
-spec apply_upnp(boolean()) -> ok | {error, term()}.
apply_upnp(true) ->
    Prev = application:get_env(i2per, upnp),
    application:set_env(i2per, upnp, true),
    Result =
        case supervisor:start_child(i2p_optional_sup, upnp_child()) of
            {ok, _Pid} ->
                ok;
            {error, {already_started, _Pid}} ->
                ok;
            {error, already_present} ->
                _ = supervisor:delete_child(i2p_optional_sup, i2p_upnp_srv),
                case supervisor:start_child(i2p_optional_sup, upnp_child()) of
                    {ok, _Pid} -> ok;
                    {error, Reason} -> {error, Reason}
                end;
            {error, Reason} ->
                {error, Reason}
        end,
    case Result of
        ok ->
            ok;
        {error, _} = Err ->
            case Prev of
                {ok, V} -> application:set_env(i2per, upnp, V);
                undefined -> application:unset_env(i2per, upnp)
            end,
            Err
    end;
apply_upnp(false) ->
    case supervisor:terminate_child(i2p_optional_sup, i2p_upnp_srv) of
        ok ->
            _ = supervisor:delete_child(i2p_optional_sup, i2p_upnp_srv),
            application:set_env(i2per, upnp, false),
            ok;
        {error, not_found} ->
            application:set_env(i2per, upnp, false),
            ok;
        {error, Reason} ->
            {error, Reason}
    end.

%% Generic enable/disable entry points. Today only the coordinator and UPnP
%% switches are hot; other components are boot-time. These delegate to the
%% existing apply_* paths so callers have one shape regardless of component.
-spec enable(term()) -> ok | {error, term()}.
enable(relay_coord) -> apply_coordinator(relay_coord, true);
enable(peertest_coord) -> apply_coordinator(peertest_coord, true);
enable(upnp) -> apply_upnp(true);
enable(_) -> {error, not_supported}.

-spec disable(term()) -> ok | {error, term()}.
disable(relay_coord) -> apply_coordinator(relay_coord, false);
disable(peertest_coord) -> apply_coordinator(peertest_coord, false);
disable(upnp) -> apply_upnp(false);
disable(_) -> {error, not_supported}.

%% The supervisor child id each enable key drives. The key and the id are
%% different atoms — `relay_coord` names the setting, `i2p_relay_coord` names
%% the child — and a stop that looked up the child by the setting's name would
%% answer `not_found`, update the environment, and leave the coordinator
%% running: a switch that reports off and did nothing.
coord_id(relay_coord) -> i2p_relay_coord;
coord_id(peertest_coord) -> i2p_peertest_coord.

%% Resolve our NTCP2 identity. Two modes:
%%
%% 1. Test/explicit: application env `i2per` -> `i2p_peer` carries
%%    `#{local := Local, seeds := Seeds}`.
%% 2. Persistent: application env `i2per` -> `data_dir` points at a
%%    directory where `m:i2p_identity` stores the identity file; `seeds`
%%    carries the bootstrap RouterInfos and `host` / `port` name the
%%    listening address.
%% The identity we resolved, the bootstrap seeds, and whether that identity has a
%% listener bound to it.
%%
%% Named rather than written out twice: `f:resolve_local/0` and the boot-line
%% reporter both need it, and a return type restated at each use is two places to
%% edit when the shape moves.
-type local_seeds() ::
    {ok, i2p_peer:local_keys(), [i2p_router_info:router_info()], listen | no_listen}
    | error.

-spec resolve_local() -> local_seeds().
resolve_local() ->
    case application:get_env(i2per, i2p_peer) of
        {ok, #{local := Local, seeds := Seeds}} ->
            {ok, Local, Seeds, no_listen};
        _ ->
            resolve_local_from_disk()
    end.

resolve_local_from_disk() ->
    case {application:get_env(i2per, data_dir), application:get_env(i2per, seeds)} of
        {{ok, Dir}, {ok, Seeds}} ->
            {ok, Id} = i2p_identity:ensure_identity(Dir),
            Host = application:get_env(i2per, host, <<"127.0.0.1">>),
            Port = application:get_env(i2per, port, 9150),
            {ok, Host1} = validate_host(Host),
            %% Validate a separately configured published host, if any, so a
            %% NATed profile fails loudly on a bad value (#JNJ3AB6).
            _ =
                case application:get_env(i2per, published_host) of
                    {ok, PH} when is_binary(PH) ->
                        {ok, _} = validate_host(PH);
                    _ ->
                        ok
                end,
            Local = i2p_identity:build_local(Id, Host1, Port, maps:get(sign_seed, Id)),
            {ok, Local, Seeds, listen};
        _ ->
            error
    end.

%% Reject non-public hosts so we never publish a private/loopback RouterInfo
%% on the live network (i2pd's `reservedrange` check would refuse it, and a
%% loopback RouterInfo is undialable). `allow_private_host = true` opts out —
%% tests and local-only boots use it. DNS hostnames resolve and must map to at
%% least one public address. Any invalid host raises the process (config error).
validate_host(Host) ->
    AllowPrivate =
        case application:get_env(i2per, allow_private_host) of
            {ok, true} -> true;
            _ -> false
        end,
    case {AllowPrivate, inet:parse_address(binary_to_list(Host))} of
        {true, _} ->
            {ok, Host};
        {false, {ok, Addr}} ->
            case i2p_addr_policy:public(Addr) of
                true -> {ok, Host};
                false -> exit({config_error, {non_public_host, Host}})
            end;
        {false, {error, _}} ->
            %% Not an IP literal: treat as a hostname and resolve it.
            case inet:getaddrs(binary_to_list(Host), inet) of
                {ok, Addrs} ->
                    case lists:any(fun(A) -> i2p_addr_policy:public(A) end, Addrs) of
                        true -> {ok, Host};
                        false -> exit({config_error, {non_public_host, Host}})
                    end;
                {error, _} ->
                    exit({config_error, {unresolvable_host, Host}})
            end
    end.

peer_child_spec(Local, Seeds) ->
    #{
        id => i2p_peer,
        start => {i2p_peer, start_link, [Local, Seeds]},
        restart => permanent,
        shutdown => 5000,
        type => worker,
        modules => [i2p_peer]
    }.

tunnel_srv_child_spec(Local) ->
    #{
        id => i2p_tunnel_srv,
        start => {i2p_tunnel_srv, start_link, [Local]},
        restart => permanent,
        shutdown => 5000,
        type => worker,
        modules => [i2p_tunnel_srv]
    }.

%% In the persistent boot (`listen`) the SAM supervisor starts with a
%% listener bound on the configured `sam_port`; in the explicit (test) mode it
%% starts empty and the test owns its listeners.
sam_sup_child_spec(Local, listen) ->
    #{
        id => i2p_sam_sup,
        start => {i2p_sam_sup, start_link, [Local]},
        restart => permanent,
        shutdown => infinity,
        type => supervisor,
        modules => [i2p_sam_sup]
    };
sam_sup_child_spec(_Local, no_listen) ->
    #{
        id => i2p_sam_sup,
        start => {i2p_sam_sup, start_link, []},
        restart => permanent,
        shutdown => infinity,
        type => supervisor,
        modules => [i2p_sam_sup]
    }.

%% upnp_children/0 - the UPnP port-mapping service, off unless the operator
%% turned it on. The service is bounded and hot-switchable like a coordinator,
%% but it needs no identity, so its child spec is a plain worker.
-spec upnp_children() -> [supervisor:child_spec()].
upnp_children() ->
    case i2p_upnp_srv:enabled() of
        true -> [upnp_child()];
        false -> []
    end.

upnp_child() ->
    #{
        id => i2p_upnp_srv,
        start => {i2p_upnp_srv, start_link, []},
        restart => permanent,
        shutdown => 5000,
        type => worker,
        modules => [i2p_upnp_srv]
    }.

%% addressbook_pub_children/0 - publish merged book when configured via
%% app env `i2per` -> `addressbook` => #{hosts_file => Path}.
-spec addressbook_pub_children() -> [supervisor:child_spec()].
addressbook_pub_children() ->
    case application:get_env(i2per, addressbook) of
        {ok, Opts} when is_map(Opts) ->
            case maps:find(hosts_file, Opts) of
                {ok, Path} when is_binary(Path); is_list(Path) ->
                    BaseOpts = #{
                        hosts_file =>
                            case is_binary(Path) of
                                true -> Path;
                                false -> unicode:characters_to_binary(Path)
                            end
                    },
                    Opts1 =
                        case maps:find(interval_ms, Opts) of
                            {ok, Interval} -> BaseOpts#{interval_ms => Interval};
                            error -> BaseOpts
                        end,
                    [addressbook_pub_child_spec(Opts1)];
                _ ->
                    []
            end;
        _ ->
            []
    end.

addressbook_pub_child_spec(Opts) ->
    #{
        id => i2p_addressbook_pub,
        start => {i2p_addressbook_pub, start_link, [Opts]},
        restart => transient,
        shutdown => 5000,
        type => worker,
        modules => [i2p_addressbook_pub]
    }.
