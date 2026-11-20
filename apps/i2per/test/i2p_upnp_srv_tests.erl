-module(i2p_upnp_srv_tests).

-moduledoc """
Unit tests for the UPnP service's switch and status/failure surface. The
protocol path needs a gateway and is exercised by hand against a real router;
these tests pin the bounded, off-by-default contract and observable failure
state without network access.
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

restore(undefined) ->
    application:unset_env(i2per, upnp);
restore({ok, Value}) ->
    application:set_env(i2per, upnp, Value).
