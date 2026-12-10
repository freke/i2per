-module(i2p_upnp_srv).

-moduledoc """
UPnP port-mapping service.

Discovers an Internet Gateway Device via SSDP, fetches its device description,
and installs (and periodically renews) port mappings for the router's NTCP2
(TCP) and SSU2 (UDP) listen ports, so a router behind NAT can be reached at
the gateway's external address when its published RouterAddress names it.

After installing the mapping the service asks the gateway for its external
address (`GetExternalIPAddress`) and hands it to `m:i2p_peer`, which rebuilds
and republishes the router's RouterInfo over that address. A NATed router
therefore becomes reachable without the operator setting a `published_host`.
An explicit `published_host` always wins: the discovered address is recorded
in `status/0` but does not replace it. `ntcp2_published` is not changed here;
an operator who has set it to `false` still publishes no NTCP2 address.

Discovery and mapping are attempted whenever `upnp` is enabled, even if a
`published_host` is configured: the gateway may still need port mappings, and
the discovered external IP remains visible in `status/0` for diagnosis. When no
gateway responds, or description/mapping/external-IP steps fail, the failure is
recorded in `status/0` (`last_error`) and surfaced via counters and events.

Discovery queries several SSDP service types (InternetGatewayDevice v1/v2,
`upnp:rootdevice`, `ssdp:all`) because many gateways answer only one of them,
and every responding gateway's location is tried in turn until one yields a
usable WAN connection service. A router on a network with no UPnP-capable
gateway (or with SSDP blocked) therefore reports `last_error = no_gateway`;
in that case reachability must be established manually by setting
`published_host` to the router's public address (or, on a LAN, a published
private address with `allow_private_host = true`), which always takes
precedence over any discovered address.

Bounded and off by default, like transit and floodfill: a router must be able
to run with no UPnP traffic at all, and the switch is hot. Instrumentation
lands with the behaviour: mapping discovered, renewed, lost, refused.

Config: app env `i2per` -> `upnp` (boolean, default false), `upnp_name`
(string, default "I2Pd"). Tests point discovery at a local fake gateway with
`upnp_ssdp_addr`, `upnp_ssdp_port` and `upnp_discover_timeout_ms`; the defaults
are the IGD multicast address, port 1900, and a five-second window.
""".

-behaviour(gen_server).

-include_lib("kernel/include/logger.hrl").

-export([start_link/0, stop/0, enabled/0, status/0, external_ip/0]).
-export([init/1, handle_call/3, handle_cast/2, handle_info/2, terminate/2, code_change/3]).
-export([parse_locations/1, parse_external_ip/1, do_mapping/1, fetch_and_map/1]).
-export([ssdp_service_types/0, ssdp_search/0, ssdp_search/1, ssdp_searches/0]).

-define(SSDP_ADDR, {239, 255, 255, 250}).
-define(SSDP_PORT, 1900).
-define(DISCOVER_TIMEOUT_MS, 5000).
-define(RENEW_INTERVAL_MS, 20 * 60 * 1000).
-define(MAX_RAW, 65536).

-record(state, {
    enabled = false :: boolean(),
    name = "I2Pd" :: string(),
    socket = undefined :: gen_udp:socket() | undefined,
    locations = [] :: [binary()],
    control_url = undefined :: string() | undefined,
    %% Control URL of the gateway where mappings were successfully created.
    %% Kept separately from the discovery cache so shutdown can still remove
    %% them after a later renew loses or rediscovers the gateway.
    mapping_control_url = undefined :: string() | undefined,
    service_type = "urn:schemas-upnp-org:service:WANIPConnection:1" :: string(),
    internal_ip = undefined :: string() | undefined,
    ports = [] :: [{pos_integer(), string()}],
    timer = undefined :: reference() | undefined,
    discovered = false :: boolean(),
    external_ip = undefined :: string() | undefined,
    last_error = undefined :: term()
}).

-spec enabled() -> boolean().
enabled() ->
    case application:get_env(i2per, upnp) of
        {ok, true} -> true;
        _ -> false
    end.

-spec start_link() -> {ok, pid()} | {error, term()}.
start_link() ->
    gen_server:start_link({local, ?MODULE}, ?MODULE, [], []).

-spec stop() -> ok.
stop() ->
    case whereis(?MODULE) of
        undefined -> ok;
        Pid -> gen_server:stop(Pid)
    end.

-spec status() -> map().
status() ->
    case whereis(?MODULE) of
        undefined -> #{enabled => enabled(), running => false};
        Pid -> gen_server:call(Pid, status)
    end.

-spec external_ip() -> string() | undefined.
external_ip() ->
    maps:get(external_ip, status(), undefined).

-spec init([]) -> {ok, #state{}}.
init([]) ->
    _ = inets:start(),
    Name =
        case application:get_env(i2per, upnp_name) of
            {ok, V} when is_list(V) -> V;
            {ok, V} when is_binary(V) -> binary_to_list(V);
            _ -> "I2Pd"
        end,
    Ports = configured_ports(),
    St0 = #state{enabled = enabled(), name = Name, ports = Ports},
    case enabled() of
        true ->
            St1 = discover(St0),
            {ok, St1};
        false ->
            {ok, St0}
    end.

-spec handle_call(term(), gen_server:from(), #state{}) ->
    {reply, term(), #state{}}.
handle_call(status, _From, St) ->
    {reply,
        #{
            running => true,
            enabled => St#state.enabled,
            discovered => St#state.discovered,
            control_url => St#state.control_url,
            mapping_control_url => St#state.mapping_control_url,
            external_ip => St#state.external_ip,
            ports => St#state.ports,
            last_error => St#state.last_error
        },
        St};
handle_call(_Req, _From, St) ->
    {reply, ok, St}.

-spec handle_cast(term(), #state{}) -> {noreply, #state{}}.
handle_cast(_Msg, St) ->
    {noreply, St}.

-spec handle_info(term(), #state{}) -> {noreply, #state{}}.
handle_info({udp, _Sock, _IP, _Port, Bin}, St) ->
    Locs = parse_locations(Bin),
    %% Deduplicate while preserving the order in which gateways answered.
    Merged = St#state.locations ++ [L || L <- Locs, not lists:member(L, St#state.locations)],
    {noreply, St#state{locations = Merged}};
handle_info(discover_timeout, St) ->
    _ =
        case St#state.socket of
            undefined -> ok;
            Sock -> gen_udp:close(Sock)
        end,
    St2 = St#state{socket = undefined},
    St3 =
        case St2#state.locations of
            [] ->
                catch i2p_counters:add(upnp_mapping_lost, 1),
                catch i2p_events:notify({upnp_mapping_lost, no_gateway}),
                logger:warning(
                    "UPnP discovery found no gateway (SSDP timeout) after querying ~p service types",
                    [length(ssdp_service_types())]
                ),
                St2#state{
                    discovered = false,
                    control_url = undefined,
                    external_ip = undefined,
                    last_error = no_gateway
                };
            Locs ->
                logger:info("UPnP discovery found ~p gateway location(s)", [length(Locs)]),
                fetch_and_map(St2)
        end,
    TRef = erlang:send_after(?RENEW_INTERVAL_MS, self(), renew),
    {noreply, St3#state{timer = TRef}};
handle_info(renew, St) ->
    case St#state.control_url of
        undefined ->
            %% The first discovery found no gateway, or a later mapping lost it.
            %% Re-run discovery; its timeout schedules the next renewal, so a
            %% router that boots before the gateway is up keeps trying.
            {noreply, discover(St#state{timer = undefined})};
        _ ->
            St2 = do_mapping(St),
            TRef = erlang:send_after(?RENEW_INTERVAL_MS, self(), renew),
            {noreply, St2#state{timer = TRef}}
    end;
handle_info(_Info, St) ->
    {noreply, St}.

-spec terminate(term(), #state{}) -> ok.
terminate(_Reason, St) ->
    %% The discovery cache is cleared when a renew loses the gateway. Keep the
    %% last gateway that accepted a mapping so its rows are still removed.
    CleanupUrl =
        case St#state.control_url of
            undefined -> St#state.mapping_control_url;
            Url -> Url
        end,
    case CleanupUrl of
        undefined -> ok;
        _ -> delete_mappings(St#state{control_url = CleanupUrl})
    end,
    case St#state.socket of
        undefined -> ok;
        Sock -> gen_udp:close(Sock)
    end,
    _ =
        case St#state.timer of
            undefined -> ok;
            TRef -> erlang:cancel_timer(TRef)
        end,
    ok.

-spec code_change(term(), #state{}, term()) -> {ok, #state{}}.
code_change(_Old, St, _Extra) ->
    {ok, St}.

%% ---- internal ----

configured_ports() ->
    Ports = [],
    Ports1 =
        case application:get_env(i2per, port) of
            {ok, P} when is_integer(P), P > 0 -> [{P, "TCP"} | Ports];
            _ -> Ports
        end,
    SSU2Port =
        case application:get_env(i2per, ssu2_port) of
            {ok, P2} when is_integer(P2), P2 > 0 -> P2;
            _ ->
                case application:get_env(i2per, port) of
                    {ok, P3} when is_integer(P3), P3 > 0 -> P3;
                    _ -> 0
                end
        end,
    case SSU2Port of
        P4 when is_integer(P4), P4 > 0 -> [{P4, "UDP"} | Ports1];
        _ -> Ports1
    end.

discover(St) ->
    case gen_udp:open(0, [binary, {active, true}]) of
        {ok, Sock} ->
            {Addr, Port} = ssdp_target(),
            %% Query several service types: many gateways answer only one of
            %% them, so a single M-SEARCH would miss them (C2XSEV1).
            _ = [gen_udp:send(Sock, Addr, Port, Msg) || Msg <- ssdp_searches()],
            erlang:send_after(discover_timeout_ms(), self(), discover_timeout),
            St#state{socket = Sock, last_error = undefined};
        {error, Reason} ->
            catch i2p_counters:add(upnp_mapping_refused, 1),
            logger:warning("UPnP discovery socket open failed: ~p", [Reason]),
            TRef = erlang:send_after(?RENEW_INTERVAL_MS, self(), renew),
            St#state{timer = TRef, last_error = {discover_socket, Reason}}
    end.

%% The SSDP target and discovery window are app-env overridable so a test can
%% drive the whole wire path against a fake responder on loopback. Defaults are
%% the IGD multicast group, port 1900, and the five-second search window.
ssdp_target() ->
    Addr = application:get_env(i2per, upnp_ssdp_addr, ?SSDP_ADDR),
    Port = application:get_env(i2per, upnp_ssdp_port, ?SSDP_PORT),
    {Addr, Port}.

discover_timeout_ms() ->
    application:get_env(i2per, upnp_discover_timeout_ms, ?DISCOVER_TIMEOUT_MS).

ssdp_service_types() ->
    [
        "urn:schemas-upnp-org:device:InternetGatewayDevice:1",
        "urn:schemas-upnp-org:device:InternetGatewayDevice:2",
        "upnp:rootdevice",
        "ssdp:all"
    ].

ssdp_search() ->
    ssdp_search("urn:schemas-upnp-org:device:InternetGatewayDevice:1").

-spec ssdp_search(string()) -> binary().
ssdp_search(St) when is_list(St) ->
    iolist_to_binary([
        "M-SEARCH * HTTP/1.1\r\n",
        "HOST: 239.255.255.250:1900\r\n",
        "MAN: \"ssdp:discover\"\r\n",
        "MX: 3\r\n",
        "ST: ",
        St,
        "\r\n",
        "\r\n"
    ]).

ssdp_searches() ->
    [ssdp_search(St) || St <- ssdp_service_types()].

-doc "Extract Location header values from an SSDP/HTTP response. Field names are case-insensitive.".
-spec parse_locations(binary()) -> [binary()].
parse_locations(Bin) ->
    case
        re:run(Bin, "Location:[ \t]*([^ \t\r\n]+)", [
            caseless, global, {capture, all_but_first, binary}
        ])
    of
        {match, Ms} -> [L || [L] <- Ms];
        nomatch -> []
    end.

fetch_and_map(St) ->
    try_locations(St, St#state.locations).

try_locations(St, []) ->
    catch i2p_counters:add(upnp_mapping_refused, 1),
    catch i2p_events:notify({upnp_mapping_lost, no_usable_gateway}),
    logger:warning("UPnP: no usable gateway among ~p discovered location(s)", [
        length(St#state.locations)
    ]),
    St#state{
        discovered = false,
        control_url = undefined,
        external_ip = undefined,
        last_error = no_usable_gateway
    };
try_locations(St, [Loc | Rest]) ->
    case fetch_description(Loc) of
        {ok, ControlUrl, SvcType} ->
            catch i2p_counters:add(upnp_mapping_discovered, 1),
            catch i2p_events:notify({upnp_mapping_discovered, Loc}),
            St2 = St#state{
                control_url = ControlUrl,
                service_type = SvcType,
                discovered = true,
                last_error = undefined
            },
            St3 = do_mapping(St2),
            discover_external_ip(St3);
        {error, Reason} ->
            logger:debug("UPnP gateway description fetch failed for ~s: ~p", [Loc, Reason]),
            try_locations(St, Rest)
    end.

fetch_description(Location) ->
    %% `httpc` and `uri_string` both take a URL as a string here, so the binary
    %% captured from SSDP is converted at this one boundary.
    Url = binary_to_list(Location),
    case httpc:request(get, {Url, []}, [{timeout, 5000}], []) of
        {ok, {{_, 200, _}, _Headers, Body}} ->
            parse_control_url(Url, Body);
        {ok, {{_, Code, _}, _, _}} ->
            {error, {http_status, Code}};
        {error, Reason} ->
            {error, Reason}
    end.

parse_control_url(Base, Body) ->
    %% Walk the service blocks instead of the first controlURL in the document:
    %% an InternetGatewayDevice description lists several services, and the first
    %% controlURL is often WANCommonInterfaceConfig, not the connection service.
    case
        re:run(Body, "<service>(.*?)</service>", [global, dotall, {capture, all_but_first, list}])
    of
        %% One capture group per match, so each block arrives wrapped: unwrap
        %% before handing a block to the service-type matcher.
        {match, Blocks} ->
            pick_wan_service(Base, [Block || [Block] <- Blocks]);
        nomatch ->
            {error, no_wan_service}
    end.

pick_wan_service(_Base, []) ->
    {error, no_wan_service};
pick_wan_service(Base, [Block | Rest]) ->
    case
        re:run(
            Block,
            "urn:schemas-upnp-org:service:(WANIPConnection|WANPPPConnection):([0-9]+)",
            [{capture, all_but_first, list}]
        )
    of
        {match, [Svc, Ver]} ->
            case
                re:run(Block, "<controlURL>([^<]+)</controlURL>", [{capture, all_but_first, list}])
            of
                {match, [CU]} ->
                    {ok, resolve_url(Base, string:trim(CU)),
                        "urn:schemas-upnp-org:service:" ++ Svc ++ ":" ++ Ver};
                nomatch ->
                    {error, no_control_url}
            end;
        nomatch ->
            pick_wan_service(Base, Rest)
    end.

resolve_url(Base, Rel) ->
    case uri_string:parse(Rel) of
        #{scheme := _} ->
            Rel;
        _ ->
            try uri_string:resolve(Rel, Base) of
                Resolved when is_binary(Resolved) -> binary_to_list(Resolved);
                Resolved when is_list(Resolved) -> Resolved
            catch
                _:_ -> Rel
            end
    end.

do_mapping(St) ->
    CU = St#state.control_url,
    ST = St#state.service_type,
    IP =
        case St#state.internal_ip of
            undefined ->
                case internal_ip() of
                    {ok, S} -> S;
                    _ -> "127.0.0.1"
                end;
            V ->
                V
        end,
    St2 = St#state{internal_ip = IP},
    {Failed, AnySucceeded, LastReason} =
        lists:foldl(
            fun({Port, Proto}, {AccFailed, AccSucceeded, AccReason}) ->
                Body = add_port_mapping_body(Port, Proto, IP, St#state.name, ST),
                Action = ST ++ "#AddPortMapping",
                case soap_request(CU, Action, Body) of
                    {ok, _} ->
                        catch i2p_counters:add(upnp_mapping_renewed, 1),
                        catch i2p_events:notify({upnp_mapping_renewed, Port, Proto}),
                        {AccFailed, true, AccReason};
                    {error, Reason} ->
                        catch i2p_counters:add(upnp_mapping_refused, 1),
                        catch i2p_events:notify({upnp_mapping_refused, Port, Proto, Reason}),
                        logger:warning(
                            "UPnP AddPortMapping refused for ~p/~s: ~p",
                            [Port, Proto, Reason]
                        ),
                        {true, AccSucceeded, {mapping_refused, Port, Proto, Reason}}
                end
            end,
            {false, false, undefined},
            St#state.ports
        ),
    St3 =
        case AnySucceeded of
            true -> St2#state{mapping_control_url = CU};
            false -> St2
        end,
    case Failed of
        true when AnySucceeded =:= false ->
            %% No mapping could be created; drop cached discovery so next renew
            %% rediscovers from scratch.
            St3#state{
                control_url = undefined,
                locations = [],
                discovered = false,
                internal_ip = undefined,
                last_error = LastReason
            };
        true ->
            %% Partial failure: keep the successful mappings/control URL but
            %% record the last refusal for diagnosis.
            St3#state{last_error = LastReason};
        false ->
            St3
    end.

discover_external_ip(St) ->
    CU = St#state.control_url,
    ST = St#state.service_type,
    case CU of
        undefined ->
            St;
        _ ->
            Body = get_external_ip_body(ST),
            Action = ST ++ "#GetExternalIPAddress",
            Headers = [
                {"SOAPAction", "\"" ++ Action ++ "\""},
                {"Content-Type", "text/xml; charset=\"utf-8\""}
            ],
            case httpc:request(post, {CU, Headers, "text/xml", Body}, [{timeout, 5000}], []) of
                {ok, {{_, Code, _}, _, Resp}} when Code >= 200, Code < 300 ->
                    case parse_external_ip(Resp) of
                        {ok, IP} ->
                            %% Learn the gateway's external address into the
                            %% running router's published RouterInfo when the
                            %% operator has not pinned one (i2pd parity). The
                            %% renew tick runs every 20 minutes; an unchanged
                            %% address has nothing to rebuild, and a changed one
                            %% must move the published address with it.
                            St2 =
                                case St#state.external_ip of
                                    IP ->
                                        St;
                                    _ ->
                                        _ = (catch i2p_peer:apply_upnp_external_ip(IP)),
                                        St#state{external_ip = IP}
                                end,
                            case St2#state.last_error of
                                {external_ip, _} -> St2#state{last_error = undefined};
                                _ -> St2
                            end;
                        error ->
                            logger:warning(
                                "UPnP GetExternalIPAddress response missing NewExternalIPAddress",
                                #{}
                            ),
                            St#state{last_error = {external_ip, missing_field}}
                    end;
                {ok, {{_, Code, _}, _, _Resp}} ->
                    logger:warning("UPnP GetExternalIPAddress failed with HTTP ~p", [Code]),
                    St#state{last_error = {external_ip, {http_status, Code}}};
                {error, Reason} ->
                    logger:warning("UPnP GetExternalIPAddress request failed: ~p", [Reason]),
                    St#state{last_error = {external_ip, Reason}}
            end
    end.

-doc "Extract `NewExternalIPAddress` from a `GetExternalIPAddress` SOAP response.".
-spec parse_external_ip(binary() | string()) -> {ok, string()} | error.
parse_external_ip(Body) ->
    case
        re:run(Body, "<NewExternalIPAddress>([^<]+)</NewExternalIPAddress>", [
            {capture, all_but_first, list}
        ])
    of
        %% One match, one capture: `re:run/3` returns the captures flat unless
        %% `global` is set, and the same shape whether `Body` is a binary or a
        %% string as `httpc` returns it.
        {match, [IP]} -> {ok, string:trim(IP)};
        _ -> error
    end.

get_external_ip_body(ServiceType) ->
    iolist_to_binary([
        "<?xml version=\"1.0\"?>",
        "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">",
        "<s:Body>",
        "<u:GetExternalIPAddress xmlns:u=\"",
        ServiceType,
        "\">",
        "</u:GetExternalIPAddress>",
        "</s:Body>",
        "</s:Envelope>"
    ]).

add_port_mapping_body(Port, Proto, IP, Name, ServiceType) ->
    iolist_to_binary([
        "<?xml version=\"1.0\"?>",
        "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">",
        "<s:Body>",
        "<u:AddPortMapping xmlns:u=\"",
        ServiceType,
        "\">",
        "<NewRemoteHost></NewRemoteHost>",
        "<NewExternalPort>",
        integer_to_list(Port),
        "</NewExternalPort>",
        "<NewProtocol>",
        Proto,
        "</NewProtocol>",
        "<NewInternalPort>",
        integer_to_list(Port),
        "</NewInternalPort>",
        "<NewInternalClient>",
        IP,
        "</NewInternalClient>",
        "<NewEnabled>1</NewEnabled>",
        "<NewPortMappingDescription>",
        Name,
        "</NewPortMappingDescription>",
        "<NewLeaseDuration>0</NewLeaseDuration>",
        "</u:AddPortMapping>",
        "</s:Body>",
        "</s:Envelope>"
    ]).

soap_request(Url, Action, Body) ->
    Headers = [
        {"SOAPAction", "\"" ++ Action ++ "\""},
        {"Content-Type", "text/xml; charset=\"utf-8\""}
    ],
    case httpc:request(post, {Url, Headers, "text/xml", Body}, [{timeout, 5000}], []) of
        {ok, {{_, Code, _}, _, _Resp}} when Code >= 200, Code < 300 ->
            {ok, Code};
        {ok, {{_, Code, _}, _, Resp}} ->
            {error, {http_status, Code, Resp}};
        {error, Reason} ->
            {error, Reason}
    end.

delete_mappings(St) ->
    CU = St#state.control_url,
    ST = St#state.service_type,
    _ = [
        begin
            Body = delete_port_mapping_body(Port, Proto, ST),
            Action = ST ++ "#DeletePortMapping",
            _ = soap_request(CU, Action, Body)
        end
     || {Port, Proto} <- St#state.ports
    ],
    ok.

delete_port_mapping_body(Port, Proto, ServiceType) ->
    iolist_to_binary([
        "<?xml version=\"1.0\"?>",
        "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">",
        "<s:Body>",
        "<u:DeletePortMapping xmlns:u=\"",
        ServiceType,
        "\">",
        "<NewRemoteHost></NewRemoteHost>",
        "<NewExternalPort>",
        integer_to_list(Port),
        "</NewExternalPort>",
        "<NewProtocol>",
        Proto,
        "</NewProtocol>",
        "</u:DeletePortMapping>",
        "</s:Body>",
        "</s:Envelope>"
    ]).

internal_ip() ->
    case inet:getifaddrs() of
        {ok, Ifs} ->
            find_ip(Ifs);
        _ ->
            error
    end.

find_ip([]) ->
    error;
find_ip([{_Name, Opts} | Rest]) ->
    case lists:keyfind(addr, 1, Opts) of
        {addr, {A, B, C, D}} when A =/= 127 ->
            {ok, lists:flatten(io_lib:format("~b.~b.~b.~b", [A, B, C, D]))};
        _ ->
            find_ip(Rest)
    end.
