-module(i2per_proxy_socks_tests).

-include_lib("eunit/include/eunit.hrl").

%% See `i2per_proxy_http_tests`: force the SAM fallback instead of allowing the
%% handler to reach a local core node first.
-define(DEAD_NODE, 'i2per_proxy_socks_test@host-invalid').

socks5_handshake_test_() ->
    {"SOCKS5 CONNECT completes against a mock SAM server",
        {timeout, 30, fun() ->
            Mock = i2per_proxy_mock_sam:start(fun(_StreamSock) -> ok end),
            {_, SamPort, _} = Mock,
            application:set_env(i2per_proxy, sam_port, SamPort),
            application:set_env(i2per_proxy, sam_host, <<"127.0.0.1">>),
            application:set_env(i2per_proxy, router_node, ?DEAD_NODE),
            {ok, Pid} = i2per_proxy_listener:start_link(#{protocol => socks, port => 0}),
            try
                BoundPort = i2per_proxy_listener:port(Pid),
                {ok, ClientSock} = gen_tcp:connect(
                    "127.0.0.1", BoundPort, [binary, {packet, raw}, {active, false}], 5000
                ),
                %% greeting: VER=5, NMETHODS=1, method 0
                ok = gen_tcp:send(ClientSock, <<5, 1, 0>>),
                {ok, <<5, 0>>} = gen_tcp:recv(ClientSock, 2, 5000),
                %% request: VER=5, CMD=1(CONNECT), RSV=0, ATYP=3(domain), len, host, port
                Host = <<"peer.i2p">>,
                Port = 80,
                Req = <<5, 1, 0, 3, (byte_size(Host)):8, Host/binary, Port:16>>,
                ok = gen_tcp:send(ClientSock, Req),
                {ok, Reply} = gen_tcp:recv(ClientSock, 10, 5000),
                ?assertEqual(<<5, 0, 0, 1, 0, 0, 0, 0, 0, 0>>, Reply),
                gen_tcp:close(ClientSock)
            after
                i2per_proxy_listener:stop(Pid),
                i2per_proxy_mock_sam:stop(Mock),
                application:unset_env(i2per_proxy, sam_port),
                application:unset_env(i2per_proxy, sam_host),
                application:unset_env(i2per_proxy, router_node)
            end
        end}}.

socks4a_handshake_test_() ->
    {"SOCKS4a CONNECT completes against a mock SAM server",
        {timeout, 30, fun() ->
            Mock = i2per_proxy_mock_sam:start(fun(_StreamSock) -> ok end),
            {_, SamPort, _} = Mock,
            application:set_env(i2per_proxy, sam_port, SamPort),
            application:set_env(i2per_proxy, sam_host, <<"127.0.0.1">>),
            application:set_env(i2per_proxy, router_node, ?DEAD_NODE),
            {ok, Pid} = i2per_proxy_listener:start_link(#{protocol => socks, port => 0}),
            try
                BoundPort = i2per_proxy_listener:port(Pid),
                {ok, ClientSock} = gen_tcp:connect(
                    "127.0.0.1", BoundPort, [binary, {packet, raw}, {active, false}], 5000
                ),
                %% VER=4, CMD=1(CONNECT), port, IP=0.0.0.1 (SOCKS4a), user id, host
                ok = gen_tcp:send(ClientSock, <<4, 1, 80:16, 0, 0, 0, 1, 0, "peer.i2p", 0>>),
                {ok, Reply} = gen_tcp:recv(ClientSock, 8, 5000),
                ?assertEqual(<<0, 90, 80:16, 0, 0, 0, 1>>, Reply),
                gen_tcp:close(ClientSock)
            after
                i2per_proxy_listener:stop(Pid),
                i2per_proxy_mock_sam:stop(Mock),
                application:unset_env(i2per_proxy, sam_port),
                application:unset_env(i2per_proxy, sam_host),
                application:unset_env(i2per_proxy, router_node)
            end
        end}}.

%% ---- protocol edge cases ----

%% A version byte that is neither SOCKS5 nor SOCKS4a ends the connection.
socks_unsupported_version_test_() ->
    {"an unknown SOCKS version closes the connection",
        {timeout, 30, fun() ->
            with_socks(down, fun(Sock) ->
                ok = gen_tcp:send(Sock, <<3, 0, 0, 0>>),
                ?assertEqual({error, closed}, gen_tcp:recv(Sock, 0, 5000))
            end)
        end}}.

%% The greeting is negotiated in two reads; a client that stops after the
%% version byte is answered by a close, not a crash.
socks5_greeting_cut_short_test_() ->
    {"a SOCKS5 greeting cut short closes the connection",
        {timeout, 30, fun() ->
            with_socks(down, fun(Sock) ->
                ok = gen_tcp:send(Sock, <<5>>),
                ok = gen_tcp:shutdown(Sock, write),
                ?assertEqual({error, closed}, gen_tcp:recv(Sock, 0, 5000))
            end)
        end}}.

%% ATYP 1: the IPv4 address is formatted back into a host name for SAM.
socks5_ipv4_target_test_() ->
    {"SOCKS5 CONNECT with an IPv4 target",
        {timeout, 30, fun() ->
            Mock = i2per_proxy_mock_sam:start(fun(_StreamSock) -> ok end),
            {_, SamPort, _} = Mock,
            try
                with_socks(SamPort, fun(Sock) ->
                    ok = gen_tcp:send(Sock, <<5, 1, 0>>),
                    {ok, <<5, 0>>} = gen_tcp:recv(Sock, 2, 5000),
                    ok = gen_tcp:send(Sock, <<5, 1, 0, 1, 127, 0, 0, 1, 80:16>>),
                    {ok, Reply} = gen_tcp:recv(Sock, 10, 5000),
                    ?assertEqual(<<5, 0, 0, 1, 0, 0, 0, 0, 0, 0>>, Reply)
                end)
            after
                i2per_proxy_mock_sam:stop(Mock)
            end
        end}}.

%% ATYP 4: the 16-byte address is rendered with inet:ntoa/1 and the reply
%% carries an IPv6-shaped bound address.
socks5_ipv6_target_test_() ->
    {"SOCKS5 CONNECT with an IPv6 target",
        {timeout, 30, fun() ->
            Mock = i2per_proxy_mock_sam:start(fun(_StreamSock) -> ok end),
            {_, SamPort, _} = Mock,
            try
                with_socks(SamPort, fun(Sock) ->
                    ok = gen_tcp:send(Sock, <<5, 1, 0>>),
                    {ok, <<5, 0>>} = gen_tcp:recv(Sock, 2, 5000),
                    Ip = <<0:112, 1:16>>,
                    ok = gen_tcp:send(Sock, <<5, 1, 0, 4, Ip/binary, 80:16>>),
                    {ok, Reply} = gen_tcp:recv(Sock, 22, 5000),
                    ?assertEqual(<<5, 0, 0, 4, 0:128, 0:16>>, Reply)
                end)
            after
                i2per_proxy_mock_sam:stop(Mock)
            end
        end}}.

%% BIND and UDP ASSOCIATE are refused with reply code 7, not attempted.
socks5_unsupported_command_test_() ->
    {"a SOCKS5 BIND request is refused",
        {timeout, 30, fun() ->
            with_socks(down, fun(Sock) ->
                ok = gen_tcp:send(Sock, <<5, 1, 0>>),
                {ok, <<5, 0>>} = gen_tcp:recv(Sock, 2, 5000),
                ok = gen_tcp:send(Sock, <<5, 2, 0, 1, 0, 0, 0, 0, 0, 80>>),
                {ok, Reply} = gen_tcp:recv(Sock, 10, 5000),
                ?assertEqual(<<5, 7, 0, 1, 0, 0, 0, 0, 0, 0>>, Reply)
            end)
        end}}.

%% The failure reply keeps the ATYP the client asked for: an IPv4-shaped one
%% for ATYP 1 ...
socks5_failure_reply_ipv4_test_() ->
    {"SOCKS5 failure reply for an IPv4 target is IPv4-shaped",
        {timeout, 30, fun() ->
            with_socks(down, fun(Sock) ->
                ok = gen_tcp:send(Sock, <<5, 1, 0>>),
                {ok, <<5, 0>>} = gen_tcp:recv(Sock, 2, 5000),
                ok = gen_tcp:send(Sock, <<5, 1, 0, 1, 127, 0, 0, 1, 80:16>>),
                {ok, Reply} = gen_tcp:recv(Sock, 10, 5000),
                ?assertEqual(<<5, 4, 0, 1, 0, 0, 0, 0, 0, 0>>, Reply)
            end)
        end}}.

%% ... and an IPv6-shaped one for ATYP 4.
socks5_failure_reply_ipv6_test_() ->
    {"SOCKS5 failure reply for an IPv6 target is IPv6-shaped",
        {timeout, 30, fun() ->
            with_socks(down, fun(Sock) ->
                ok = gen_tcp:send(Sock, <<5, 1, 0>>),
                {ok, <<5, 0>>} = gen_tcp:recv(Sock, 2, 5000),
                Ip = <<0:112, 1:16>>,
                ok = gen_tcp:send(Sock, <<5, 1, 0, 4, Ip/binary, 80:16>>),
                {ok, Reply} = gen_tcp:recv(Sock, 22, 5000),
                ?assertEqual(<<5, 4, 0, 4, 0:128, 0:16>>, Reply)
            end)
        end}}.

%% A SOCKS4a request without a host name is rejected with the 0x91 reply.
socks4a_empty_host_test_() ->
    {"SOCKS4a CONNECT without a host is rejected",
        {timeout, 30, fun() ->
            with_socks(down, fun(Sock) ->
                ok = gen_tcp:send(Sock, <<4, 1, 80:16, 0, 0, 0, 1, 0, 0>>),
                {ok, Reply} = gen_tcp:recv(Sock, 8, 5000),
                ?assertEqual(<<0, 91, 0, 0, 0, 0, 0, 0>>, Reply)
            end)
        end}}.

%% A user id that never terminates (the peer half-closes) is abandoned: the
%% handler's last read reports the close and the connection ends with no reply.
socks4a_truncated_user_test_() ->
    {"SOCKS4a CONNECT with a truncated user id is abandoned",
        {timeout, 30, fun() ->
            with_socks(down, fun(Sock) ->
                ok = gen_tcp:send(Sock, <<4, 1, 80:16, 0, 0, 0, 1, "user">>),
                _ = gen_tcp:shutdown(Sock, write),
                ?assertEqual({error, closed}, gen_tcp:recv(Sock, 8, 5000))
            end)
        end}}.

%% A well-formed SOCKS4a request whose SAM bridge is down gets 0x91, not a
%% hang or a crash.
socks4a_sam_down_test_() ->
    {"SOCKS4a CONNECT reports failure when SAM is down",
        {timeout, 30, fun() ->
            with_socks(down, fun(Sock) ->
                ok = gen_tcp:send(Sock, <<4, 1, 80:16, 0, 0, 0, 1, 0, "peer.i2p", 0>>),
                {ok, Reply} = gen_tcp:recv(Sock, 8, 5000),
                ?assertEqual(<<0, 91, 0, 0, 0, 0, 0, 0>>, Reply)
            end)
        end}}.

%% ---- helpers ----

%% Run Fun on a connected client socket of a fresh SOCKS listener, with the
%% proxy pointed at `SamPort` (or a closed port when `down`), restoring the
%% environment afterwards.
with_socks(SamPort0, Fun) ->
    SamPort =
        case SamPort0 of
            down -> closed_port();
            Port -> Port
        end,
    application:set_env(i2per_proxy, sam_port, SamPort),
    application:set_env(i2per_proxy, sam_host, <<"127.0.0.1">>),
    application:set_env(i2per_proxy, router_node, ?DEAD_NODE),
    {ok, Pid} = i2per_proxy_listener:start_link(#{protocol => socks, port => 0}),
    try
        BoundPort = i2per_proxy_listener:port(Pid),
        {ok, Sock} = gen_tcp:connect(
            "127.0.0.1", BoundPort, [binary, {packet, raw}, {active, false}], 5000
        ),
        try
            Fun(Sock)
        after
            gen_tcp:close(Sock)
        end
    after
        i2per_proxy_listener:stop(Pid),
        application:unset_env(i2per_proxy, sam_port),
        application:unset_env(i2per_proxy, sam_host),
        application:unset_env(i2per_proxy, router_node)
    end.

%% A port nothing listens on: connecting to it is refused immediately.
closed_port() ->
    {ok, LSock} = gen_tcp:listen(0, [binary, {packet, raw}, {active, false}]),
    {ok, {_, Port}} = inet:sockname(LSock),
    gen_tcp:close(LSock),
    Port.
