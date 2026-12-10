-module(i2per_proxy_http_tests).

-include_lib("eunit/include/eunit.hrl").

%% Pin the core-node lookup to an unreachable node so the handler takes the
%% SAM path deterministically. Without this, `router_node/0` defaults to
%% `node()` and the handler may call the local `i2p_sam_api` first, which in a
%% shared eunit VM can block until the test itself times out.
-define(DEAD_NODE, 'i2per_proxy_http_test@host-invalid').

http_proxy_test_() ->
    {"HTTP proxy fetches through a mock SAM server",
        {timeout, 30, fun() ->
            Mock = i2per_proxy_mock_sam:start(fun(StreamSock) ->
                {ok, Request} = gen_tcp:recv(StreamSock, 0, 5000),
                ?assertMatch(<<"GET / HTTP/1.1\r\n", _/binary>>, Request),
                ok = gen_tcp:send(
                    StreamSock, <<"HTTP/1.1 200 OK\r\nContent-Length: 16\r\n\r\nhello from i2p">>
                )
            end),
            {_, SamPort, _} = Mock,
            application:set_env(i2per_proxy, sam_port, SamPort),
            application:set_env(i2per_proxy, sam_host, <<"127.0.0.1">>),
            application:set_env(i2per_proxy, router_node, ?DEAD_NODE),
            {ok, Pid} = i2per_proxy_listener:start_link(#{protocol => http, port => 0}),
            try
                BoundPort = i2per_proxy_listener:port(Pid),
                {ok, ClientSock} = gen_tcp:connect(
                    "127.0.0.1", BoundPort, [binary, {packet, raw}, {active, false}], 5000
                ),
                ok = gen_tcp:send(
                    ClientSock, <<"GET http://peer.i2p/ HTTP/1.1\r\nHost: peer.i2p\r\n\r\n">>
                ),
                {ok, Resp} = gen_tcp:recv(ClientSock, 0, 5000),
                ?assertNotEqual(nomatch, binary:match(Resp, <<"hello from i2p">>)),
                gen_tcp:close(ClientSock)
            after
                i2per_proxy_listener:stop(Pid),
                i2per_proxy_mock_sam:stop(Mock),
                application:unset_env(i2per_proxy, sam_port),
                application:unset_env(i2per_proxy, sam_host),
                application:unset_env(i2per_proxy, router_node)
            end
        end}}.

http_proxy_headers_body_test_() ->
    {"HTTP proxy forwards headers and body verbatim",
        {timeout, 30, fun() ->
            Mock = i2per_proxy_mock_sam:start(fun(StreamSock) ->
                {ok, Request} = gen_tcp:recv(StreamSock, 0, 5000),
                ?assertNotEqual(nomatch, binary:match(Request, <<"POST /submit HTTP/1.1\r\n">>)),
                ?assertNotEqual(nomatch, binary:match(Request, <<"X-Foo: bar\r\n">>)),
                ?assertNotEqual(nomatch, binary:match(Request, <<"Cookie: a=b\r\n">>)),
                ?assertNotEqual(nomatch, binary:match(Request, <<"\r\nhello body">>)),
                ok = gen_tcp:send(
                    StreamSock, <<"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok">>
                )
            end),
            {_, SamPort, _} = Mock,
            application:set_env(i2per_proxy, sam_port, SamPort),
            application:set_env(i2per_proxy, sam_host, <<"127.0.0.1">>),
            application:set_env(i2per_proxy, router_node, ?DEAD_NODE),
            {ok, Pid} = i2per_proxy_listener:start_link(#{protocol => http, port => 0}),
            try
                BoundPort = i2per_proxy_listener:port(Pid),
                {ok, ClientSock} = gen_tcp:connect(
                    "127.0.0.1", BoundPort, [binary, {packet, raw}, {active, false}], 5000
                ),
                ok = gen_tcp:send(
                    ClientSock,
                    <<"POST http://peer.i2p/submit HTTP/1.1\r\n", "Host: peer.i2p\r\n",
                        "X-Foo: bar\r\n", "Cookie: a=b\r\n", "Content-Length: 10\r\n", "\r\n",
                        "hello body">>
                ),
                {ok, Resp} = gen_tcp:recv(ClientSock, 0, 5000),
                ?assertNotEqual(nomatch, binary:match(Resp, <<"ok">>)),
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

%% A request line that is not METHOD URL VERSION is answered with 400 while
%% the socket is still open, so the client reads the error.
malformed_request_line_gets_400_test_() ->
    {"a malformed request line is answered with 400",
        {timeout, 30, fun() ->
            with_http(down, fun(Sock) ->
                ok = gen_tcp:send(Sock, <<"GET\r\n\r\n">>),
                {ok, Resp} = gen_tcp:recv(Sock, 0, 5000),
                ?assertNotEqual(nomatch, binary:match(Resp, <<"400 Bad Request">>))
            end)
        end}}.

%% A chunk size that is not hex is a framing error, reported as 400 rather
%% than left to hang waiting for a body that will never parse.
bad_chunk_size_gets_400_test_() ->
    {"an invalid chunk size is answered with 400",
        {timeout, 30, fun() ->
            with_http(down, fun(Sock) ->
                ok = gen_tcp:send(
                    Sock,
                    <<"POST http://peer.i2p/ HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n">>
                ),
                {ok, Resp} = gen_tcp:recv(Sock, 0, 5000),
                ?assertNotEqual(nomatch, binary:match(Resp, <<"400 Bad Request">>))
            end)
        end}}.

%% A request without a version defaults to HTTP/1.1, and the path is kept.
request_without_version_defaults_test_() ->
    {"a two-part request line defaults to HTTP/1.1",
        {timeout, 30, fun() ->
            Self = self(),
            Mock = i2per_proxy_mock_sam:start(fun(StreamSock) ->
                {ok, Req} = gen_tcp:recv(StreamSock, 0, 5000),
                Self ! {sam_request, Req},
                ok = gen_tcp:send(StreamSock, <<"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok">>)
            end),
            {_, SamPort, _} = Mock,
            try
                with_http(SamPort, fun(Sock) ->
                    ok = gen_tcp:send(Sock, <<"GET http://peer.i2p/legacy\r\n\r\n">>),
                    receive
                        {sam_request, Req} ->
                            ?assertMatch(<<"GET /legacy HTTP/1.1\r\n", _/binary>>, Req)
                    after 5000 -> ?assert(false)
                    end,
                    {ok, Resp} = gen_tcp:recv(Sock, 0, 5000),
                    ?assertNotEqual(nomatch, binary:match(Resp, <<"ok">>))
                end)
            after
                i2per_proxy_mock_sam:stop(Mock)
            end
        end}}.

%% Hop-by-hop headers are dropped and the proxy's own connection policy is
%% added; end-to-end headers survive untouched.
hop_by_hop_headers_are_stripped_test_() ->
    {"hop-by-hop headers are stripped and Connection: close is added",
        {timeout, 30, fun() ->
            Self = self(),
            Mock = i2per_proxy_mock_sam:start(fun(StreamSock) ->
                {ok, Req} = gen_tcp:recv(StreamSock, 0, 5000),
                Self ! {sam_request, Req},
                ok = gen_tcp:send(StreamSock, <<"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok">>)
            end),
            {_, SamPort, _} = Mock,
            try
                with_http(SamPort, fun(Sock) ->
                    ok = gen_tcp:send(Sock, [
                        <<"GET http://peer.i2p/ HTTP/1.1\r\n">>,
                        <<"Host: peer.i2p\r\n">>,
                        <<"Connection: keep-alive\r\n">>,
                        <<"Proxy-Connection: keep-alive\r\n">>,
                        <<"Keep-Alive: timeout=5\r\n">>,
                        <<"Proxy-Authorization: Basic x\r\n">>,
                        <<"TE: trailers\r\n">>,
                        <<"Upgrade: h2c\r\n">>,
                        <<"X-Kept: yes\r\n\r\n">>
                    ]),
                    receive
                        {sam_request, Req} ->
                            ?assertNotEqual(nomatch, binary:match(Req, <<"X-Kept: yes">>)),
                            ?assertNotEqual(nomatch, binary:match(Req, <<"Connection: close">>)),
                            lists:foreach(
                                fun(Bad) ->
                                    ?assertEqual(nomatch, binary:match(Req, Bad))
                                end,
                                [
                                    <<"Proxy-Connection">>,
                                    <<"Keep-Alive:">>,
                                    <<"Proxy-Authorization">>,
                                    <<"TE:">>,
                                    <<"Upgrade:">>
                                ]
                            )
                    after 5000 -> ?assert(false)
                    end,
                    {ok, _Resp} = gen_tcp:recv(Sock, 0, 5000)
                end)
            after
                i2per_proxy_mock_sam:stop(Mock)
            end
        end}}.

%% Chunked bodies are consumed to their terminator (extensions and trailers
%% included) and forwarded as received.
chunked_request_body_test_() ->
    {"a chunked request body is consumed and forwarded",
        {timeout, 30, fun() ->
            Self = self(),
            Mock = i2per_proxy_mock_sam:start(fun(StreamSock) ->
                {ok, Req} = gen_tcp:recv(StreamSock, 0, 5000),
                Self ! {sam_request, Req},
                ok = gen_tcp:send(StreamSock, <<"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok">>)
            end),
            {_, SamPort, _} = Mock,
            try
                with_http(SamPort, fun(Sock) ->
                    ok = gen_tcp:send(Sock, [
                        <<"POST http://peer.i2p/up HTTP/1.1\r\n">>,
                        <<"Transfer-Encoding: chunked\r\n\r\n">>,
                        <<"5;ext=1\r\nhello\r\n">>,
                        <<"0\r\nX-Trailer: t\r\n\r\n">>
                    ]),
                    receive
                        {sam_request, Req} ->
                            ?assertNotEqual(nomatch, binary:match(Req, <<"hello">>))
                    after 5000 -> ?assert(false)
                    end,
                    {ok, _Resp} = gen_tcp:recv(Sock, 0, 5000)
                end)
            after
                i2per_proxy_mock_sam:stop(Mock)
            end
        end}}.

%% CONNECT is tunneled: the proxy answers 200 before relaying.
connect_tunnel_test_() ->
    {"CONNECT is answered with 200",
        {timeout, 30, fun() ->
            Mock = i2per_proxy_mock_sam:start(fun(_StreamSock) -> ok end),
            {_, SamPort, _} = Mock,
            try
                with_http(SamPort, fun(Sock) ->
                    ok = gen_tcp:send(Sock, [
                        <<"CONNECT peer.i2p:80 HTTP/1.1\r\n">>,
                        <<"Host: peer.i2p:80\r\n\r\n">>
                    ]),
                    {ok, Resp} = gen_tcp:recv(Sock, 0, 5000),
                    ?assertNotEqual(nomatch, binary:match(Resp, <<"200 Connection Established">>))
                end)
            after
                i2per_proxy_mock_sam:stop(Mock)
            end
        end}}.

%% A request whose host cannot be reached through SAM is answered with 503.
sam_lookup_failure_gets_503_test_() ->
    {"an unreachable SAM bridge is answered with 503",
        {timeout, 30, fun() ->
            with_http(down, fun(Sock) ->
                %% A path-only URL has no host at all, and the bridge is down;
                %% either way the request cannot be served.
                ok = gen_tcp:send(Sock, <<"GET /nohost HTTP/1.1\r\nHost: peer.i2p\r\n\r\n">>),
                {ok, Resp} = gen_tcp:recv(Sock, 0, 5000),
                ?assertNotEqual(nomatch, binary:match(Resp, <<"503 Service Unavailable">>))
            end)
        end}}.

%% The response cap is enforced while streaming: the client sees exactly the
%% allowed bytes and the connection ends.
response_cap_test_() ->
    {"an oversized response is cut at the configured cap",
        {timeout, 30, fun() ->
            Saved = application:get_env(i2per_proxy, max_http_response_bytes),
            try
                application:set_env(i2per_proxy, max_http_response_bytes, 5),
                Mock = i2per_proxy_mock_sam:start(fun(StreamSock) ->
                    ok = gen_tcp:send(StreamSock, <<"01234">>),
                    timer:sleep(100),
                    _ = gen_tcp:send(StreamSock, <<"56789">>),
                    timer:sleep(100)
                end),
                {_, SamPort, _} = Mock,
                try
                    with_http(SamPort, fun(Sock) ->
                        ok = gen_tcp:send(
                            Sock, <<"GET http://peer.i2p/ HTTP/1.1\r\nHost: peer.i2p\r\n\r\n">>
                        ),
                        {ok, First} = gen_tcp:recv(Sock, 0, 5000),
                        ?assertEqual(<<"01234">>, First),
                        ?assertEqual({error, closed}, gen_tcp:recv(Sock, 0, 5000))
                    end)
                after
                    i2per_proxy_mock_sam:stop(Mock)
                end
            after
                restore_env(max_http_response_bytes, Saved)
            end
        end}}.

%% ---- helpers ----

%% Run Fun on a connected client socket of a fresh HTTP listener, with the
%% proxy pointed at `SamPort` (or a closed port when `down`), restoring the
%% environment afterwards.
with_http(SamPort0, Fun) ->
    SamPort =
        case SamPort0 of
            down -> closed_port();
            Port -> Port
        end,
    application:set_env(i2per_proxy, sam_port, SamPort),
    application:set_env(i2per_proxy, sam_host, <<"127.0.0.1">>),
    application:set_env(i2per_proxy, router_node, ?DEAD_NODE),
    {ok, Pid} = i2per_proxy_listener:start_link(#{protocol => http, port => 0}),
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

restore_env(Key, {ok, Value}) -> application:set_env(i2per_proxy, Key, Value);
restore_env(Key, undefined) -> application:unset_env(i2per_proxy, Key).
