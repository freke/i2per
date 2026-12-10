-module(i2p_sam_forward_tests).

-moduledoc """
EUnit checks for `m:i2p_sam_forward`, the STREAM FORWARD relay machinery.

`f:info/2` is a dispatcher over the messages a session's relays can see, so
each case hands it one message against a relay state built with
`f:add_relay/3` and asserts on the returned state and on what the fake
streaming connection was told. The sockets are a real loopback pair: the relay
dials a listener the test owns, which is the same shape a local service has.
""".

-include_lib("eunit/include/eunit.hrl").

%% ---- add_relay ----

add_relay_registers_an_undialled_relay_test() ->
    Conn = start_collector(),
    Mon = erlang:monitor(process, Conn),
    State = i2p_sam_forward:add_relay(Conn, Mon, base_state()),
    ?assertMatch(#{fwd_relays := #{Conn := #{mon := Mon, sock := undefined}}}, State),
    erlang:demonitor(Mon, [flush]),
    exit(Conn, kill).

%% ---- stream_established: dial the local service ----

established_dials_the_local_service_test() ->
    with_dialled_relay(fun(_Conn, _State, RelaySock, _Local) ->
        ?assert(is_port(RelaySock))
    end).

%% A refused dial answers the peer with a CLOSE and drops the relay.
established_refused_drops_the_relay_test() ->
    Conn = start_collector(),
    Mon = erlang:monitor(process, Conn),
    State = i2p_sam_forward:add_relay(Conn, Mon, base_state(closed_port())),
    {noreply, NewState} = i2p_sam_forward:info({stream_established, Conn, <<"peer">>}, State),
    ?assertEqual(#{}, maps:get(fwd_relays, NewState)),
    ?assert(received_close()),
    erlang:demonitor(Mon, [flush]),
    exit(Conn, kill).

%% ---- data in both directions ----

downstream_data_reaches_the_local_socket_test() ->
    with_dialled_relay(fun(Conn, State, _RelaySock, Local) ->
        {noreply, State} = i2p_sam_forward:info({stream_data, Conn, <<"down">>}, State),
        ?assertEqual({ok, <<"down">>}, gen_tcp:recv(Local, 4, 2000))
    end).

upstream_data_reaches_the_peer_test() ->
    with_dialled_relay(fun(_Conn, State, RelaySock, Local) ->
        {noreply, _State} = i2p_sam_forward:info({tcp, RelaySock, <<"up">>}, State),
        receive
            {cast, {send, <<"up">>}} -> ok
        after 2000 ->
            error(peer_never_asked_to_send)
        end,
        %% The socket was re-armed for one more message.
        ok = gen_tcp:send(Local, <<"again">>),
        receive
            {tcp, RelaySock, <<"again">>} -> ok
        after 2000 ->
            error(socket_not_rearmed)
        end
    end).

%% ---- teardown from either side ----

tcp_closed_drops_the_relay_test() ->
    with_dialled_relay(fun(_Conn, State, RelaySock, _Local) ->
        {noreply, NewState} = i2p_sam_forward:info({tcp_closed, RelaySock}, State),
        ?assertEqual(#{}, maps:get(fwd_relays, NewState)),
        ?assert(received_close())
    end).

tcp_error_drops_the_relay_test() ->
    with_dialled_relay(fun(_Conn, State, RelaySock, _Local) ->
        {noreply, NewState} = i2p_sam_forward:info({tcp_error, RelaySock, einval}, State),
        ?assertEqual(#{}, maps:get(fwd_relays, NewState)),
        ?assert(received_close())
    end).

stream_closed_drops_the_relay_test() ->
    with_dialled_relay(fun(Conn, State, _RelaySock, _Local) ->
        {noreply, NewState} = i2p_sam_forward:info({stream_closed, Conn}, State),
        ?assertEqual(#{}, maps:get(fwd_relays, NewState))
    end).

stream_reset_drops_the_relay_test() ->
    with_dialled_relay(fun(Conn, State, _RelaySock, _Local) ->
        {noreply, NewState} = i2p_sam_forward:info({stream_reset, Conn}, State),
        ?assertEqual(#{}, maps:get(fwd_relays, NewState))
    end).

%% ---- stream_started registers the demux key ----

stream_started_registers_the_demux_key_test() ->
    with_sam_sup(fun() ->
        Conn = start_collector(),
        Mon = erlang:monitor(process, Conn),
        State = i2p_sam_forward:add_relay(Conn, Mon, base_state()),
        MyId = 1234,
        {noreply, _State} = i2p_sam_forward:info({stream_started, Conn, MyId}, State),
        ?assertEqual({ok, Conn}, i2p_sam_sup:stream_conn_lookup(maps:get(dest_hash, State), MyId)),
        erlang:demonitor(Mon, [flush]),
        exit(Conn, kill)
    end).

%% ---- messages that belong to the session, not a relay ----

unhandled_messages_test() ->
    Conn = start_collector(),
    Mon = erlang:monitor(process, Conn),
    State = i2p_sam_forward:add_relay(Conn, Mon, base_state()),
    AnotherConn = start_collector(),
    ?assertEqual(unhandled, i2p_sam_forward:info(something_else, State)),
    ?assertEqual(unhandled, i2p_sam_forward:info({tcp, unknown_socket, <<>>}, State)),
    %% A connection that is not a relay is the session's business.
    ?assertEqual(unhandled, i2p_sam_forward:info({stream_data, AnotherConn, <<>>}, State)),
    ?assertEqual(unhandled, i2p_sam_forward:info({stream_started, AnotherConn, 1}, State)),
    erlang:demonitor(Mon, [flush]),
    exit(Conn, kill),
    exit(AnotherConn, kill).

%% ---- helpers ----

%% Forward the casts the relay machinery sends to the streaming connection,
%% then report a close so teardown assertions can see it.
collector(Parent) ->
    receive
        {'$gen_cast', close} ->
            Parent ! closed;
        {'$gen_cast', Msg} ->
            Parent ! {cast, Msg},
            collector(Parent)
    end.

start_collector() ->
    Parent = self(),
    spawn(fun() -> collector(Parent) end).

base_state() ->
    base_state(closed_port()).

base_state(LocalPort) ->
    #{
        forward => #{host => "127.0.0.1", port => LocalPort},
        dest_hash => <<"dest-hash">>,
        fwd_relays => #{}
    }.

%% Build a relay for Conn and complete its handshake against a listener this
%% test owns, so the relay has a real local socket. Fun gets the connection,
%% the dialled state, the accepted (local service) socket and its peer.
with_dialled_relay(Fun) ->
    Conn = start_collector(),
    Mon = erlang:monitor(process, Conn),
    {ok, Listen} = gen_tcp:listen(0, [binary, {active, false}]),
    {ok, {_, Port}} = inet:sockname(Listen),
    State = i2p_sam_forward:add_relay(Conn, Mon, base_state(Port)),
    {noreply, Dialled} = i2p_sam_forward:info({stream_established, Conn, <<"peer">>}, State),
    #{fwd_relays := #{Conn := #{sock := RelaySock}}} = Dialled,
    {ok, Local} = gen_tcp:accept(Listen, 2000),
    try
        Fun(Conn, Dialled, RelaySock, Local)
    after
        gen_tcp:close(Local),
        gen_tcp:close(Listen),
        %% The drop-path cases close it themselves; closing twice is harmless.
        _ = gen_tcp:close(RelaySock),
        erlang:demonitor(Mon, [flush]),
        exit(Conn, kill)
    end.

received_close() ->
    receive
        closed -> true
    after 2000 ->
        false
    end.

with_sam_sup(Fun) ->
    case whereis(i2p_sam_sup) of
        undefined ->
            {ok, Sup} = i2p_sam_sup:start_link(),
            try
                Fun()
            after
                gen_server:stop(Sup)
            end;
        _Sup ->
            Fun()
    end.

closed_port() ->
    {ok, LSock} = gen_tcp:listen(0, [binary, {active, false}]),
    {ok, {_, Port}} = inet:sockname(LSock),
    gen_tcp:close(LSock),
    Port.
