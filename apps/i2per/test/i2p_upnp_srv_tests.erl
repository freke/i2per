-module(i2p_upnp_srv_tests).

-moduledoc """
Unit tests for the UPnP service's switch and status/failure surface, plus a
hermetic wire-path exercise against a fake SSDP responder and a fake SOAP
gateway on loopback: discovery, AddPortMapping (and renewal),
GetExternalIPAddress, DeletePortMapping on shutdown, and the external-address
hand-off to `m:i2p_peer`.
""".

-include_lib("eunit/include/eunit.hrl").

enabled_reads_app_env_test() ->
    Old = application:get_env(i2per, upnp),
    try
        ok = application:unset_env(i2per, upnp),
        ?assertNot(i2p_upnp_srv:enabled()),
        ok = application:set_env(i2per, upnp, true),
        ?assert(i2p_upnp_srv:enabled()),
        ok = application:set_env(i2per, upnp, false),
        ?assertNot(i2p_upnp_srv:enabled())
    after
        restore(Old)
    end.

status_when_not_running_test() ->
    case whereis(i2p_upnp_srv) of
        undefined ->
            ?assertMatch(
                #{running := false},
                i2p_upnp_srv:status()
            );
        _Pid ->
            ok
    end.

status_when_running_disabled_reports_idle_state_test() ->
    OldUpnp = application:get_env(i2per, upnp),
    WasRunning = whereis(i2p_upnp_srv),
    try
        ok = stop_if_running(),
        ok = application:set_env(i2per, upnp, false),
        {ok, _Pid} = i2p_upnp_srv:start_link(),
        Status = i2p_upnp_srv:status(),
        ?assertMatch(
            #{
                running := true,
                enabled := false,
                discovered := false,
                control_url := undefined,
                external_ip := undefined,
                last_error := undefined
            },
            Status
        ),
        ?assert(maps:is_key(mapping_control_url, Status)),
        ?assert(maps:is_key(ports, Status))
    after
        ok = stop_if_running(),
        restore_env(upnp, OldUpnp),
        case WasRunning of
            undefined -> ok;
            Pid when is_pid(Pid) -> ok
        end
    end.

stop_if_running() ->
    case whereis(i2p_upnp_srv) of
        undefined ->
            ok;
        _Pid ->
            try i2p_upnp_srv:stop() of
                ok -> ok
            catch
                _:_ -> ok
            end
    end.

restore_env(Key, undefined) ->
    application:unset_env(i2per, Key);
restore_env(Key, {ok, Value}) ->
    application:set_env(i2per, Key, Value).

parse_locations_case_insensitive_test() ->
    Bin = <<
        "HTTP/1.1 200 OK\r\nLOCATION: http://192.168.1.1:49152/gateway.xml\r\n"
        "Location: http://192.168.1.2:49152/gateway.xml\r\n"
        "location: http://192.168.1.3:49152/gateway.xml\r\n"
    >>,
    ?assertEqual(
        [
            <<"http://192.168.1.1:49152/gateway.xml">>,
            <<"http://192.168.1.2:49152/gateway.xml">>,
            <<"http://192.168.1.3:49152/gateway.xml">>
        ],
        i2p_upnp_srv:parse_locations(Bin)
    ).

parse_locations_empty_test() ->
    ?assertEqual(
        [], i2p_upnp_srv:parse_locations(<<"HTTP/1.1 200 OK\r\nST: upnp:rootdevice\r\n">>)
    ).

parse_external_ip_test() ->
    Body = <<
        "<?xml version=\"1.0\"?>"
        "<s:Envelope><s:Body><u:GetExternalIPAddressResponse>"
        "<NewExternalIPAddress>203.0.113.7</NewExternalIPAddress>"
        "</u:GetExternalIPAddressResponse></s:Body></s:Envelope>"
    >>,
    ?assertEqual({ok, "203.0.113.7"}, i2p_upnp_srv:parse_external_ip(Body)).

%% A gateway that answers without the field (an error envelope, or a firmware
%% that omits it) must leave the previous value untouched rather than be read
%% as an empty address.
parse_external_ip_without_the_field_test() ->
    ?assertEqual(
        error,
        i2p_upnp_srv:parse_external_ip(<<"<s:Envelope><s:Body/></s:Envelope>">>)
    ).

ssdp_service_types_nonempty_test() ->
    Types = i2p_upnp_srv:ssdp_service_types(),
    ?assert(is_list(Types)),
    ?assert(length(Types) >= 2),
    ?assert(lists:member("upnp:rootdevice", Types)),
    ?assert(lists:member("ssdp:all", Types)).

ssdp_search_contains_service_type_test() ->
    Msg = i2p_upnp_srv:ssdp_search("upnp:rootdevice"),
    ?assert(is_binary(Msg)),
    ?assert(binary:match(Msg, <<"ST: upnp:rootdevice">>) =/= nomatch),
    ?assert(binary:match(Msg, <<"M-SEARCH">>) =/= nomatch).

ssdp_searches_are_binaries_test() ->
    Msgs = i2p_upnp_srv:ssdp_searches(),
    ?assert(is_list(Msgs)),
    ?assert(length(Msgs) =:= length(i2p_upnp_srv:ssdp_service_types())),
    ?assert(lists:all(fun is_binary/1, Msgs)).

%% --------------------------------------------------------------------------
%% Wire path against a fake gateway. The SSDP responder and the SOAP endpoint
%% are real sockets on loopback, so discovery, the description fetch, mapping,
%% renewal and teardown all run through the same code as against a router.
%% --------------------------------------------------------------------------

-define(APP, i2per).
-define(TCP_PORT, 41001).
-define(UDP_PORT, 41002).
-define(EXTERNAL_IP, "203.0.113.7").
-define(ENV_KEYS, [
    upnp,
    upnp_name,
    upnp_ssdp_addr,
    upnp_ssdp_port,
    upnp_discover_timeout_ms,
    port,
    ssu2_port
]).

discovery_maps_ports_and_hands_external_ip_to_peer_test() ->
    with_fake_gateway(fun(GatewayPort) ->
        with_peer_spy(fun(Spy) ->
            {ok, _Pid} = start_service(),
            assert_ssdp_search(),
            {_Raw, <<>>} =
                await_gateway(<<"GET">>, <<"/gateway.xml">>),
            % The first add carries the fully qualified SOAPAction, so a wrong
            % service type is caught before the body is read.
            {RawAdd, Add1} = await_action(<<"AddPortMapping">>),
            ?assertNotEqual(
                nomatch,
                binary:match(
                    RawAdd, <<"urn:schemas-upnp-org:service:WANIPConnection:1#AddPortMapping">>
                )
            ),
            {_RawAdd2, Add2} = await_action(<<"AddPortMapping">>),
            assert_mapping(Add1, ?UDP_PORT, <<"UDP">>),
            assert_mapping(Add2, ?TCP_PORT, <<"TCP">>),
            _ = await_action(<<"GetExternalIPAddress">>),
            case Spy of
                true ->
                    receive
                        {'$gen_cast', {apply_upnp_external_ip, IP}} ->
                            ?assertEqual(<<"203.0.113.7">>, IP)
                    after 2000 ->
                        error(peer_never_received_the_discovered_address)
                    end;
                false ->
                    ok
            end,
            Status = i2p_upnp_srv:status(),
            ?assertMatch(
                #{
                    discovered := true,
                    external_ip := ?EXTERNAL_IP,
                    last_error := undefined
                },
                Status
            ),
            Expected = "http://127.0.0.1:" ++ integer_to_list(GatewayPort) ++ "/control",
            ?assertEqual(Expected, maps:get(control_url, Status)),
            ?assertEqual(Expected, maps:get(mapping_control_url, Status)),
            ok = i2p_upnp_srv:stop()
        end)
    end).

renew_reinstalls_both_mappings_test() ->
    with_fake_gateway(fun(_GatewayPort) ->
        {ok, Pid} = start_service(),
        _ = await_action(<<"AddPortMapping">>),
        _ = await_action(<<"AddPortMapping">>),
        _ = await_action(<<"GetExternalIPAddress">>),
        Pid ! renew,
        {_RawRenew1, Renew1} = await_action(<<"AddPortMapping">>),
        {_RawRenew2, Renew2} = await_action(<<"AddPortMapping">>),
        assert_mapping(Renew1, ?UDP_PORT, <<"UDP">>),
        assert_mapping(Renew2, ?TCP_PORT, <<"TCP">>)
    end).

stop_deletes_both_mappings_test() ->
    with_fake_gateway(fun(_GatewayPort) ->
        {ok, _Pid} = start_service(),
        _ = await_action(<<"AddPortMapping">>),
        _ = await_action(<<"AddPortMapping">>),
        _ = await_action(<<"GetExternalIPAddress">>),
        ok = i2p_upnp_srv:stop(),
        {_RawDelete1, Delete1} = await_action(<<"DeletePortMapping">>),
        {_RawDelete2, Delete2} = await_action(<<"DeletePortMapping">>),
        assert_mapping(Delete1, ?UDP_PORT, <<"UDP">>),
        assert_mapping(Delete2, ?TCP_PORT, <<"TCP">>)
    end).

start_service() ->
    ok = stop_if_running(),
    i2p_upnp_srv:start_link().

assert_ssdp_search() ->
    receive
        {ssdp_search, Msg} ->
            ?assertNotEqual(nomatch, binary:match(Msg, <<"M-SEARCH">>)),
            ?assertNotEqual(nomatch, binary:match(Msg, <<"ST: ">>))
    after 5000 ->
        error(no_ssdp_search_arrived)
    end.

await_gateway(Method, Path) ->
    receive
        {gateway_request, Method, Path, RawAction, _Action, Body} ->
            {RawAction, Body}
    after 5000 ->
        error({no_gateway_request, Method, Path})
    end.

await_action(Action) ->
    receive
        {gateway_request, _Method, _Path, RawAction, Action, Body} ->
            {RawAction, Body}
    after 5000 ->
        error({no_gateway_action, Action})
    end.

assert_mapping(Body, Port, Proto) ->
    ?assertNotEqual(
        nomatch,
        binary:match(
            Body, <<"<NewExternalPort>", (integer_to_binary(Port))/binary, "</NewExternalPort>">>
        )
    ),
    ?assertNotEqual(
        nomatch, binary:match(Body, <<"<NewProtocol>", Proto/binary, "</NewProtocol>">>)
    ).

with_peer_spy(Fun) ->
    case whereis(i2p_peer) of
        undefined ->
            true = register(i2p_peer, self()),
            try
                Fun(true)
            after
                unregister(i2p_peer)
            end;
        _Pid ->
            Fun(false)
    end.

with_fake_gateway(Fun) ->
    Self = self(),
    Gateway = spawn(fun() -> gateway_start(Self) end),
    GatewayPort =
        receive
            {gateway_port, Gateway, P} -> P
        after 5000 ->
            error(fake_gateway_did_not_start)
        end,
    Ssdp = spawn(fun() -> ssdp_start(Self, GatewayPort) end),
    SsdpPort =
        receive
            {ssdp_port, Ssdp, P2} -> P2
        after 5000 ->
            error(fake_ssdp_did_not_start)
        end,
    Saved = [{Key, application:get_env(?APP, Key)} || Key <- ?ENV_KEYS],
    ok = set_envs([
        {upnp, true},
        {upnp_ssdp_addr, {127, 0, 0, 1}},
        {upnp_ssdp_port, SsdpPort},
        {upnp_discover_timeout_ms, 300},
        {port, ?TCP_PORT},
        {ssu2_port, ?UDP_PORT}
    ]),
    try
        Fun(GatewayPort)
    after
        ok = stop_if_running(),
        ok = restore_envs(Saved),
        exit(Gateway, kill),
        exit(Ssdp, kill)
    end.

set_envs([]) ->
    ok;
set_envs([{Key, Value} | Rest]) ->
    ok = application:set_env(?APP, Key, Value),
    set_envs(Rest).

restore_envs([]) ->
    ok;
restore_envs([{Key, Value} | Rest]) ->
    ok = restore_env(Key, Value),
    restore_envs(Rest).

%% ---- fake SOAP gateway ----

gateway_start(Parent) ->
    {ok, Listen} = gen_tcp:listen(0, [
        binary, {active, false}, {reuseaddr, true}, {ip, {127, 0, 0, 1}}
    ]),
    {ok, Port} = inet:port(Listen),
    Parent ! {gateway_port, self(), Port},
    gateway_accept(Listen, Parent).

gateway_accept(Listen, Parent) ->
    {ok, Sock} = gen_tcp:accept(Listen),
    gateway_serve(Sock, Parent),
    gen_tcp:close(Sock),
    gateway_accept(Listen, Parent).

gateway_serve(Sock, Parent) ->
    {Method, Path, Headers, Body} = recv_request(Sock),
    RawAction = maps:get(<<"soapaction">>, Headers, undefined),
    Action = action_name(RawAction),
    Parent ! {gateway_request, Method, Path, RawAction, Action, Body},
    {Code, Resp} =
        case {Method, Path, Action} of
            {<<"GET">>, <<"/gateway.xml">>, _} ->
                {200, gateway_description()};
            {<<"POST">>, <<"/control">>, <<"AddPortMapping">>} ->
                {200, soap_response(<<"AddPortMappingResponse">>)};
            {<<"POST">>, <<"/control">>, <<"DeletePortMapping">>} ->
                {200, soap_response(<<"DeletePortMappingResponse">>)};
            {<<"POST">>, <<"/control">>, <<"GetExternalIPAddress">>} ->
                {200, external_ip_response(?EXTERNAL_IP)};
            _ ->
                {500, <<>>}
        end,
    send_response(Sock, Code, Resp).

recv_request(Sock) ->
    {HeaderBin, Rest} = recv_until(Sock, <<>>, <<"\r\n\r\n">>),
    [RequestLine | HeaderLines] = binary:split(HeaderBin, <<"\r\n">>, [global]),
    [Method, Path | _] = binary:split(RequestLine, <<" ">>, [global]),
    Headers = parse_headers(HeaderLines),
    Length = binary_to_integer(maps:get(<<"content-length">>, Headers, <<"0">>)),
    {Method, Path, Headers, recv_exact(Sock, Rest, Length)}.

recv_until(Sock, Acc, Sep) ->
    case binary:split(Acc, Sep) of
        [Before, Rest] ->
            {Before, Rest};
        [_] ->
            {ok, Data} = gen_tcp:recv(Sock, 0, 5000),
            recv_until(Sock, <<Acc/binary, Data/binary>>, Sep)
    end.

recv_exact(_Sock, Acc, Len) when byte_size(Acc) >= Len ->
    binary:part(Acc, 0, Len);
recv_exact(Sock, Acc, Len) ->
    {ok, Data} = gen_tcp:recv(Sock, 0, 5000),
    recv_exact(Sock, <<Acc/binary, Data/binary>>, Len).

parse_headers(Lines) ->
    lists:foldl(
        fun(Line, Acc) ->
            case binary:split(Line, <<":">>) of
                [Key, Value] -> Acc#{string:lowercase(string:trim(Key)) => string:trim(Value)};
                _ -> Acc
            end
        end,
        #{},
        Lines
    ).

action_name(undefined) ->
    undefined;
action_name(Header) ->
    case binary:split(Header, <<"#">>) of
        [_Type, Action] -> string:trim(Action, both, "\"");
        _ -> undefined
    end.

send_response(Sock, Code, Body) ->
    Response = [
        "HTTP/1.1 ",
        integer_to_list(Code),
        " ",
        http_reason(Code),
        "\r\n",
        "Content-Type: text/xml; charset=\"utf-8\"\r\n",
        "Content-Length: ",
        integer_to_list(byte_size(Body)),
        "\r\n",
        "Connection: close\r\n",
        "\r\n",
        Body
    ],
    ok = gen_tcp:send(Sock, Response).

http_reason(200) -> "OK";
http_reason(500) -> "Internal Server Error";
http_reason(_) -> "Error".

gateway_description() ->
    <<
        "<?xml version=\"1.0\"?>"
        "<root xmlns=\"urn:schemas-upnp-org:device-1-0\">"
        "<specVersion><major>1</major><minor>0</minor></specVersion>"
        "<device>"
        "<deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>"
        "<serviceList>"
        "<service>"
        "<serviceType>urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1</serviceType>"
        "<controlURL>/common</controlURL>"
        "</service>"
        "<service>"
        "<serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>"
        "<controlURL>/control</controlURL>"
        "</service>"
        "</serviceList>"
        "</device>"
        "</root>"
    >>.

soap_response(Action) ->
    iolist_to_binary([
        "<?xml version=\"1.0\"?>",
        "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\">",
        "<s:Body><u:",
        Action,
        " xmlns:u=\"urn:schemas-upnp-org:service:WANIPConnection:1\">",
        "</u:",
        Action,
        "></s:Body></s:Envelope>"
    ]).

external_ip_response(IP) ->
    iolist_to_binary([
        "<?xml version=\"1.0\"?>",
        "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\">",
        "<s:Body>",
        "<u:GetExternalIPAddressResponse xmlns:u=\"urn:schemas-upnp-org:service:WANIPConnection:1\">",
        "<NewExternalIPAddress>",
        IP,
        "</NewExternalIPAddress>",
        "</u:GetExternalIPAddressResponse>",
        "</s:Body></s:Envelope>"
    ]).

%% ---- fake SSDP responder ----

ssdp_start(Parent, GatewayPort) ->
    {ok, Sock} = gen_udp:open(0, [binary, {active, false}, {ip, {127, 0, 0, 1}}]),
    {ok, Port} = inet:port(Sock),
    Parent ! {ssdp_port, self(), Port},
    Location = "http://127.0.0.1:" ++ integer_to_list(GatewayPort) ++ "/gateway.xml",
    ssdp_loop(Sock, Location, Parent).

ssdp_loop(Sock, Location, Parent) ->
    case gen_udp:recv(Sock, 0, 5000) of
        {ok, {Addr, Port, Msg}} ->
            Parent ! {ssdp_search, Msg},
            Resp = [
                "HTTP/1.1 200 OK\r\n",
                "CACHE-CONTROL: max-age=120\r\n",
                "ST: upnp:rootdevice\r\n",
                "USN: uuid:fake-igd::upnp:rootdevice\r\n",
                "Location: ",
                Location,
                "\r\n",
                "\r\n"
            ],
            ok = gen_udp:send(Sock, Addr, Port, Resp),
            ssdp_loop(Sock, Location, Parent);
        {error, _Reason} ->
            ssdp_loop(Sock, Location, Parent)
    end.

restore(undefined) ->
    application:unset_env(i2per, upnp);
restore({ok, Value}) ->
    application:set_env(i2per, upnp, Value).
