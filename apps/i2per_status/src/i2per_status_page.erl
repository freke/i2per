-module(i2per_status_page).

-moduledoc """
Cowboy handler for `GET /`: an HTML dashboard of the observed
router's state.

Renders the offline notice, with status 503, when the router is unreachable.
The notice was already what the body said; 503 makes the code agree with it,
so a consumer that only reads the status is not told a dead router is healthy.
The snapshot server being unavailable is answered the same way — the same
operational fact, and answerable, so it is answered rather than left to crash
into a 500.
""".

-export([init/2, html/1]).

init(Req0, State) ->
    Req =
        case i2per_status_state:fetch() of
            {ok, Snap} ->
                reply(status(Snap), html(Snap), Req0);
            {error, Reason} ->
                logger:warning("status page: no snapshot available: ~0p", [Reason]),
                reply(503, html(offline()), Req0)
        end,
    {ok, Req, State}.

%% 200 only when the router is actually there. The body already said so; the
%% code now agrees with it, so a monitoring consumer is not told a dead router
%% is healthy.
status(#{online := true}) -> 200;
status(_) -> 503.

reply(Status, Body, Req0) ->
    cowboy_req:reply(
        Status,
        #{<<"content-type">> => <<"text/html; charset=utf-8">>},
        Body,
        Req0
    ).

-doc """
Render the complete HTML dashboard from a `t:i2per_status_state:snapshot/0`.

Input: the snapshot returned by `i2per_status_state:snapshot/0`. Output: an
iolist; the offline branch renders the "router offline" notice. Exported so
the pure rendering can be unit-tested without a live Cowboy request.
""".
-spec html(map()) -> iolist().

%% The snapshot to render when there is no snapshot at all. Shaped like the
%% others, so the offline branch of `f:html/1` stays the only place that decides
%% what an answer with no router looks like.
offline() ->
    #{online => false}.
html(#{online := true} = Snap) ->
    [
        <<
            "<!DOCTYPE html><html><head><title>i2per status</title></head><body>"
            "<h1>i2per router</h1>"
            "<p>identity: <code>"
        >>,
        maps:get(identity, Snap, <<"-">>),
        <<
            "</code></p>"
            "<table border=\"1\">"
            "<tr><th>metric</th><th>value</th></tr>"
        >>,
        rows(Snap),
        <<"</table>">>,
        diagnoses(Snap),
        <<"</body></html>">>
    ];
html(_Snap) ->
    [
        <<
            "<!DOCTYPE html><html><head><title>i2per status</title></head><body>"
            "<h1>i2per router</h1><p><b>router offline</b></p></body></html>"
        >>
    ].

%% Why a stock profile shows zeros, stated in the operator's own words so the
%% dashboard says which switch is off instead of leaving the zero to speak for
%% itself (#YDE94Z4).
diagnoses(Snap) ->
    Config = maps:get(config, Snap, #{}),
    Tunnels = maps:get(tunnels, Snap, #{}),
    Ssu2Sessions =
        case maps:get(ssu2, Snap, undefined) of
            #{sessions := N} when is_integer(N) -> N;
            _ -> 0
        end,
    Connected =
        case maps:get(peers, Snap, undefined) of
            #{connected := M} when is_integer(M) -> M;
            _ -> 0
        end,
    Reasons = diagnosis_reasons(Config, Tunnels, Ssu2Sessions, Connected),
    [[<<"<p class=\"reason\">">>, R, <<"</p>">>] || R <- Reasons].

diagnosis_reasons(Config, Tunnels, Ssu2Sessions, Connected) ->
    Out = maps:get(outbound, Tunnels, 0),
    In = maps:get(inbound, Tunnels, 0),
    Transit = maps:get(transit, Tunnels, 0),
    Live = maps:get(live_network, Config, false),
    Ssu2 = maps:get(ssu2, Config, undefined),
    TunnelPool = maps:get(tunnel_pool, Config, undefined),
    LiveReason =
        case Live of
            true -> [];
            _ -> [<<"live: live_network=false, reseed disabled">>]
        end,
    Ssu2Reason =
        case {Ssu2, Ssu2Sessions} of
            {no_udp, _} -> [<<"ssu2: disabled by ssu2=no_udp">>];
            {undefined, 0} -> [<<"ssu2: disabled by ssu2=no_udp">>];
            _ -> []
        end,
    TunnelsReason =
        case {Out + In + Transit, TunnelPool} of
            {0, undefined} ->
                [<<"tunnels: no demand configured (set tunnel_pool or open a SAM session)">>];
            {0, #{}} ->
                [<<"tunnels: no demand configured (set tunnel_pool or open a SAM session)">>];
            {0, []} ->
                [<<"tunnels: no demand configured (set tunnel_pool or open a SAM session)">>];
            _ ->
                []
        end,
    PeersReason =
        case {Connected, Live} of
            {0, false} -> [<<"peers: live_network=false, no reseed">>];
            _ -> []
        end,
    LiveReason ++ Ssu2Reason ++ TunnelsReason ++ PeersReason.

rows(Snap) ->
    Flat =
        [
            {"peers connected", count(Snap, peers, connected)},
            {"tunnels outbound", count(Snap, tunnels, outbound)},
            {"tunnels inbound", count(Snap, tunnels, inbound)},
            {"transit tunnels", count(Snap, tunnels, transit)},
            {"tunnels created", tunnels_created(Snap)},
            {"peers dialed", count(Snap, peers, dialed)},
            {"peers detail", map_count(Snap, peers, detail)},
            {"tunnels detail", map_count(Snap, tunnels, detail)},
            {"tunnel demands", map_count(Snap, tunnels, demands)},
            {"netdb router infos", count(Snap, netdb, ri)},
            {"netdb leasesets", count(Snap, netdb, ls)},
            {"netdb lease sets detail", list_count(Snap, netdb, lease_sets_detail)},
            {"netdb saves", count(Snap, netdb, saves)},
            {"netdb loads", count(Snap, netdb, loads)},
            {"netdb expired sweeps", count(Snap, netdb, expired_sweeps)},
            {"netdb routers expired", count(Snap, netdb, routers_expired)},
            {"netdb leasesets expired", count(Snap, netdb, ls_expired)},
            {"config keys", map_count_top(Snap, config)},
            {"SAM session hashes", list_count_top(Snap, sam_sessions)},
            {"SAM sessions", sessions(Snap)},
            {"NTCP2 (TCP)", ntcp2_transport(Snap)},
            {"SSU2 (UDP)", ssu2_transport(Snap)},
            {"SSU2 dials UDP first", ssu2_preferred(Snap)},
            {"SSU2 sessions", ssu2_sessions(Snap)},
            {"SSU2 RTT (ms)", ssu2_rtt(Snap)},
            {"SSU2 cwnd (bytes)", ssu2_cwnd(Snap)}
        ] ++
            [
                {"reachability", reachability(Snap)},
                {"reachability events", reachability_events(Snap)}
            ] ++ derived_rows(Snap),
    [
        ["<tr><td>", K, "</td><td>", V, "</td></tr>"]
     || {K, V} <- Flat
    ].

%% The router's current inbound-reachability verdict, or `n/a` before it has
%% announced one. The single number that says whether anyone can reach this
%% router, and the reason the `reachability` event is counted at all.
reachability(Snap) ->
    case maps:find(last_reachability, Snap) of
        {ok, Verdict} when is_atom(Verdict) -> atom_to_binary(Verdict, utf8);
        _ -> <<"n/a">>
    end.

%% How many times each verdict has been announced, so the operator can see whether
%% the current one is settled or the verdict is still moving.
reachability_events(Snap) ->
    Events = maps:get(events, Snap, #{}),
    case
        [
            {atom_to_binary(V, utf8), maps:get({reachability, V}, Events, 0)}
         || V <- [reachable, firewalled, unknown]
        ]
    of
        [] ->
            <<"n/a">>;
        Pairs ->
            iolist_to_binary(
                lists:join(", ", [
                    <<K/binary, " ", (integer_to_binary(N))/binary>>
                 || {K, N} <- Pairs
                ])
            )
    end.

%% The derived block is absent until the first successful poll, and `undefined`
%% before that, so every reader here tolerates both and says so rather than
%% showing a zero an operator would read as "no traffic".
derived_block(Snap) ->
    case maps:find(derived, Snap) of
        {ok, Derived} when is_map(Derived) -> Derived;
        _ -> undefined
    end.

derived_rows(Snap) ->
    case derived_block(Snap) of
        undefined ->
            [
                {"transfer rate", <<"n/a">>},
                {"tunnel success", <<"n/a">>},
                {"rate window", <<"no reading yet">>}
            ];
        Derived ->
            [
                {"transfer rate", bps(maps:get(total, maps:get(transfer_bps, Derived)))},
                {"tunnel success", ratio(maps:get(tunnel_success_ratio, Derived))},
                {"tunnels built", count_or_na(maps:get(tunnels_built, Derived))},
                {"tunnels failed", count_or_na(maps:get(tunnels_failed, Derived))},
                {"rate window", window_note(Derived)},
                {"last reading", last_reading_note(Derived)},
                %% On the page, not only in the source: a reader comparing this
                %% with another router's monitor should not have to guess whether
                %% the figures are maintained averages or differences of two
                %% samples.
                {"figures", <<"derived by this client from cumulative counters">>}
            ]
    end.

%% The three discard reasons are distinct failures, and collapsing them into "n/a"
%% would hide the one that matters: a router that restarted is a different problem
%% from a router that has not been sampled twice yet.
window_note(Derived) ->
    case maps:get(window_status, Derived) of
        ok ->
            case maps:get(window_ms, Derived) of
                undefined -> <<"n/a">>;
                Ms -> <<(integer_to_binary(Ms))/binary, " ms">>
            end;
        no_previous_sample ->
            <<"one reading so far -- a rate needs two">>;
        router_restarted ->
            <<"discarded: the router restarted, so the counters went backwards">>;
        counter_went_backwards ->
            <<"discarded: a counter decreased within one boot">>;
        zero_window ->
            <<"discarded: both readings have the same uptime">>
    end.

%% An operator reading a rate needs to know when it was taken, in a form they can
%% match against a log file. UTC, so it does not depend on the client's idea of
%% where it is.
last_reading_note(Derived) ->
    case maps:get(sampled_at, Derived, undefined) of
        undefined -> <<"n/a">>;
        Ms -> unix_ms_to_utc(Ms)
    end.

unix_ms_to_utc(Ms) ->
    {{Y, Mo, D}, {H, Mi, Se}} =
        calendar:system_time_to_universal_time(Ms div 1000, second),
    iolist_to_binary(
        io_lib:format("~4..0b-~2..0b-~2..0b ~2..0b:~2..0b:~2..0bZ", [Y, Mo, D, H, Mi, Se])
    ).

bps(undefined) ->
    <<"n/a">>;
bps(N) when is_integer(N) ->
    <<(integer_to_binary(N))/binary, " B/s">>.

ratio(undefined) ->
    <<"n/a">>;
ratio(R) when is_float(R) ->
    <<(integer_to_binary(round(R * 100)))/binary, "%">>.

count_or_na(undefined) ->
    <<"n/a">>;
count_or_na(N) when is_integer(N) ->
    integer_to_binary(N).

count(Snap, Section, Key) ->
    case maps:find(Section, Snap) of
        {ok, Sub} -> integer_to_binary(maps:get(Key, Sub, 0));
        error -> <<"n/a">>
    end.

tunnels_created(Snap) ->
    case maps:find(counters, Snap) of
        {ok, C} when is_map(C) ->
            integer_to_binary(
                maps:get(tunnels_built_inbound, C, 0) + maps:get(tunnels_built_outbound, C, 0)
            );
        _ ->
            <<"n/a">>
    end.

map_count(Snap, Section, Key) ->
    case maps:find(Section, Snap) of
        {ok, Sub} ->
            case maps:find(Key, Sub) of
                {ok, M} when is_map(M) -> integer_to_binary(maps:size(M));
                _ -> <<"n/a">>
            end;
        error ->
            <<"n/a">>
    end.

list_count(Snap, Section, Key) ->
    case maps:find(Section, Snap) of
        {ok, Sub} ->
            case maps:find(Key, Sub) of
                {ok, L} when is_list(L) -> integer_to_binary(length(L));
                _ -> <<"n/a">>
            end;
        error ->
            <<"n/a">>
    end.

map_count_top(Snap, Key) ->
    case maps:find(Key, Snap) of
        {ok, M} when is_map(M) -> integer_to_binary(maps:size(M));
        _ -> <<"n/a">>
    end.

list_count_top(Snap, Key) ->
    case maps:find(Key, Snap) of
        {ok, L} when is_list(L) -> integer_to_binary(length(L));
        _ -> <<"n/a">>
    end.

sessions(Snap) ->
    case maps:find(sessions, Snap) of
        {ok, N} when is_integer(N) -> integer_to_binary(N);
        _ -> <<"n/a">>
    end.

ssu2_preferred(Snap) ->
    case maps:find(ssu2_preferred, Snap) of
        {ok, true} -> <<"yes">>;
        {ok, false} -> <<"no">>;
        _ -> <<"n/a">>
    end.

ssu2_sessions(Snap) ->
    case maps:find(ssu2, Snap) of
        {ok, #{sessions := N}} when is_integer(N) -> integer_to_binary(N);
        _ -> <<"n/a">>
    end.

ssu2_rtt(Snap) ->
    case maps:find(ssu2, Snap) of
        {ok, #{rtt_ms := N}} when is_integer(N) -> integer_to_binary(N);
        _ -> <<"n/a">>
    end.

ssu2_cwnd(Snap) ->
    case maps:find(ssu2, Snap) of
        {ok, #{cwnd := N}} when is_integer(N) -> integer_to_binary(N);
        _ -> <<"n/a">>
    end.

ntcp2_transport(Snap) ->
    transport_summary(Snap, ntcp2).

ssu2_transport(Snap) ->
    transport_summary(Snap, ssu2).

transport_summary(Snap, Name) ->
    case maps:find(transports, Snap) of
        {ok, Ts} when is_map(Ts) ->
            case maps:find(Name, Ts) of
                {ok, T} when is_map(T) ->
                    Serving =
                        case maps:get(serving, T, false) of
                            true -> <<"serving">>;
                            false -> <<"not serving">>
                        end,
                    HostBin = host_bin(maps:get(host, T, undefined)),
                    PortBin = port_bin(maps:get(port, T, undefined)),
                    ActiveBin = int_bin(maps:get(active, T, 0)),
                    LimitBin = port_bin(maps:get(limit, T, undefined)),
                    <<Serving/binary, " ", HostBin/binary, ":", PortBin/binary, " (",
                        ActiveBin/binary, "/", LimitBin/binary, ")">>;
                _ ->
                    <<"n/a">>
            end;
        _ ->
            <<"n/a">>
    end.

host_bin(undefined) -> <<"n/a">>;
host_bin(B) when is_binary(B) -> B;
host_bin(L) when is_list(L) -> list_to_binary(L);
host_bin(V) -> iolist_to_binary(io_lib:format("~p", [V])).

port_bin(undefined) -> <<"n/a">>;
port_bin(V) when is_integer(V) -> integer_to_binary(V);
port_bin(V) when is_binary(V) -> V;
port_bin(V) -> iolist_to_binary(io_lib:format("~p", [V])).

int_bin(V) when is_integer(V) -> integer_to_binary(V);
int_bin(V) -> iolist_to_binary(io_lib:format("~p", [V])).
