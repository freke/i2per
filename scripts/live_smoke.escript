#!/usr/bin/env escript
%%! -pa _build/default/lib/i2per/ebin -pa _build/default/lib/telemetry/ebin

%% Live-network smoke: boot a throwaway i2per router and emit a JSON report of
%% the four observables that tell an operator whether the instance is really
%% on the network:
%%
%%   peers                     outbound peers connected at the end of the window
%%   dialed                    live inbound sessions (routers that dialed us)
%%   netdb_router_info_growth local NetDb router-info growth after reseed
%%   floodfill_store_accepts  deprecated alias; not remote acceptance proof
%%   transit_relayed_tunnels   transit tunnels handled (0 unless a public addr)
%%
%% Hermetic by default (deterministic, fully offline): the router reseeds
%% nothing and its only seed is *itself* — the boot floodfill-discovery kick
%% fires at t=0 and dials our own NTCP2 listener. Pass `--live` for a real
%% network join: no self seed is supplied, the reseed worker fetches RouterInfos
%% over HTTPS (network must be reachable — `default_hosts/0`), and the command
%% exits non-zero unless a non-self peer connects and lookup-driven NetDb
%% growth is observed after reseed.
%%
%% Usage:
%%   escript scripts/live_smoke.escript [--live] [--window N] [--port N]
%%
%% The router writes its ephemeral identity under /tmp and is stopped after
%% the report.
%%
%% **`telemetry` is on the `%%!` path explicitly.** An escript's code path does
%% not pick up a release's dependencies, so this one listed only `i2per/ebin` and
%% worked until `telemetry` joined `i2per.app.src`'s `applications` (#VH7Z0KJ):
%% `application:ensure_all_started/1` then failed with
%% `{error, {telemetry, {"no such file or directory", "telemetry.app"}}}`.
%% `scripts/soak.escript` needs the same entry.

main(Args) ->
    Opts = parse(args_to_bin(Args), #{window => 15, live => false, profile => firewalled}),
    Dir = filename:join("/tmp", "i2per-smoke-" ++ os:getpid()),
    ok = filelib:ensure_dir(filename:join(Dir, "identity")),
    Rep = i2p_smoke:report(#{
        window_ms => maps:get(window, Opts) * 1000,
        data_dir => Dir,
        port => maps:get(port, Opts, 39443),
        live => maps:get(live, Opts),
        profile => maps:get(profile, Opts, firewalled)
    }),
    io:format("~ts~n", [json:encode(Rep)]),
    case maps:get(live, Opts) of
        true -> live_gate(maps:get(profile, Opts, firewalled), Rep);
        false -> ok
    end.

live_gate(firewalled, Rep) ->
    %% Firewalled baseline: a NATed router participates but is rarely a transit
    %% hop and dials almost nobody. Pass on peer count + NetDb growth + no crash;
    %% dialed/tunnels/transit are reported but not required.
    Peers = maps:get(<<"peers">>, Rep, 0),
    Growth = maps:get(<<"netdb_router_info_growth">>, Rep, 0),
    case Peers > 0 andalso Growth > 0 of
        true ->
            io:format(
                standard_error,
                "live smoke (firewalled): peers=~p netdb_router_info_growth=~p (pass)~n",
                [Peers, Growth]
            ),
            ok;
        false ->
            io:format(
                standard_error,
                "live smoke (firewalled) failed: peers=~p netdb_router_info_growth=~p (need both > 0)~n",
                [Peers, Growth]
            ),
            halt(1)
    end;
live_gate(reachable, Rep) ->
    %% Reachable profile: the router publishes a dialable address, so it must
    %% report reachable, accept inbound sessions, build tunnels, and participate
    %% in transit.
    Reachability = maps:get(<<"reachability">>, Rep, <<>>),
    Peers = maps:get(<<"peers">>, Rep, 0),
    Growth = maps:get(<<"netdb_router_info_growth">>, Rep, 0),
    Dialed = maps:get(<<"dialed">>, Rep, 0),
    Tunnels = maps:get(<<"tunnels_built">>, Rep, 0),
    Transit = maps:get(<<"transit_relayed_tunnels">>, Rep, 0),
    case
        Reachability =:= <<"reachable">> andalso Peers > 0 andalso Growth > 0 andalso
            Dialed > 0 andalso Tunnels > 0 andalso Transit > 0
    of
        true ->
            io:format(
                standard_error,
                "live smoke (reachable): reachability=~s peers=~p growth=~p dialed=~p tunnels=~p transit=~p (pass)~n",
                [Reachability, Peers, Growth, Dialed, Tunnels, Transit]
            ),
            ok;
        false ->
            io:format(
                standard_error,
                "live smoke (reachable) failed: reachability=~s peers=~p growth=~p dialed=~p tunnels=~p transit=~p~n",
                [Reachability, Peers, Growth, Dialed, Tunnels, Transit]
            ),
            halt(1)
    end;

live_gate(published_private, Rep) ->
    %% Published-private profile: publishes a (possibly private) address like
    %% i2pd on a LAN, so it is held to the reachable gate — reachability,
    %% inbound sessions, tunnel builds, transit.
    live_gate(reachable, Rep).

parse([], Acc) ->
    Acc;
parse([<<"--live">> | T], Acc) ->
    parse(T, Acc#{live => true});
parse([<<"--window">>, N | T], Acc) ->
    parse(T, Acc#{window => binary_to_integer(N)});
parse([<<"--port">>, N | T], Acc) ->
    parse(T, Acc#{port => binary_to_integer(N)});
parse([<<"--profile">>, P | T], Acc) ->
    parse(T, Acc#{profile => binary_to_atom(P)});
parse([_ | T], Acc) ->
    parse(T, Acc).

args_to_bin(Args) ->
    [list_to_binary(A) || A <- Args].
