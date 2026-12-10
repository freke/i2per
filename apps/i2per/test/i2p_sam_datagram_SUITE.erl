%% SAM datagram integration tests. A DATAGRAM2 session owns a destination; a
%% Datagram2 frame wrapped as a garlic clove for that destination is injected
%% into the inbound tunnel, opened under the session's key, and announced on
%% the session's control socket as DATAGRAM2 RECEIVED. An offline-signed frame
%% is accepted because the sender's From key vouches for the block.
%%
%% The send path is exercised against the real system too: a SAM DATAGRAM2
%% SEND is read back from the peer manager's queued frames for the injected
%% tunnel's first hop, peeled, decoded as the wire the session built, and then
%% delivered inbound so the same frame is also announced end-to-end.
%%
%% Each case owns its process, mailbox, fixtures, and tunnel state. Waits are
%% event-driven or deadline-bounded.

-module(i2p_sam_datagram_SUITE).

-compile(export_all).

-include_lib("eunit/include/eunit.hrl").

-export([all/0, suite/0]).
-export([init_per_testcase/2, end_per_testcase/2]).

-define(APP, i2per).
-define(RECV_ID, 800).
-define(OUT_ID, 500).
%% Load-safe quiet window for the forged-datagram negative assert: how long the
%% control socket is observed for a RECEIVED announcement that must never come.
%% A bounded block on the socket (the event source), never a point-in-time sleep.
-define(QUIET_MS, 400).

suite() ->
    [{timetrap, 30000}].

all() ->
    [
        datagram2_session_creates,
        datagram2_offline_signed_is_received,
        datagram2_send_roundtrip,
        datagram2_options_and_offline_sections_are_received,
        datagram2_forged_signature_dropped
    ].

%% Smoke: a DATAGRAM2 session can be created and answers SESSION STATUS OK.
datagram2_session_creates(_Config) ->
    Keys = gen_keys(),
    {ok, Sock, _Ident} = datagram2_session(<<"dg2">>, Keys),
    gen_tcp:close(Sock),
    ok.

%% An offline-signed Datagram2 addressed to this session's destination is
%% delivered. The block is minted by the target — here the session's own
%% destination, which signs the expiry, the transient signature type and the
%% transient public key — and the payload is signed by the transient key.
%% The session hands its destination key to the codec, so the frame verifies.
datagram2_offline_signed_is_received(_Config) ->
    Keys = gen_keys(),
    {ok, Sock, Ident} = datagram2_session(<<"dg2off">>, Keys),
    TargetHash = i2p_keys:hash(Ident),
    Sender = gen_keys(),
    {PubKey, TransientSeed} = i2p_crypto:ed25519_keygen(),
    Expires = erlang:system_time(second) + 3600,
    OffSig = i2p_crypto:ed25519_sign(
        <<Expires:32/big, 7:16/big, PubKey/binary>>, maps:get(sign_priv, Sender)
    ),
    Block = #{
        expires => Expires,
        sigtype => 7,
        pubkey => PubKey,
        offsig => OffSig,
        seed => TransientSeed
    },
    Payload = <<"offline signed datagram">>,
    {ok, Wire} = i2p_datagram:encode2(
        i2p_keys:to_binary(maps:get(identity, Sender)),
        maps:get(sign_priv, Sender),
        TargetHash,
        Payload,
        #{offline => Block}
    ),
    deliver_garlic_to(Keys, Wire),
    {Parts, Body} = recv_received(Sock),
    ?assert(lists:member(<<"DATAGRAM2">>, Parts)),
    ?assertEqual(Payload, Body).

%% A DATAGRAM2 SEND from one session to another's destination. The wire the
%% sending session built is read back off the first-hop queue, decoded against
%% the target hash, and then delivered back through the inbound tunnel, where
%% the receiving session announces it. The decoded frame is the same byte
%% string the session sent, so the flags assertion pins the two optional
%% sections off on the plain SEND path.
datagram2_send_roundtrip(_Config) ->
    #{identity := IdA} = KeysA = gen_keys(),
    #{identity := IdB} = KeysB = gen_keys(),
    {ok, SockA, _} = datagram2_session(<<"dg2sa">>, KeysA),
    {ok, SockB, _} = datagram2_session(<<"dg2sb">>, KeysB),
    Payload = <<"sent over datagram2">>,
    send_datagram(SockA, i2p_keys:to_b64(IdB), datagram2, Payload),
    [GarlicBody] = pump_until(1),
    {ok, Wire} = i2p_client:unwrap_payload(maps:get(crypto_priv, KeysB), GarlicBody),
    {ok, Decoded} = i2p_datagram:decode2(Wire, i2p_keys:hash(IdB)),
    ?assertEqual(Payload, maps:get(payload, Decoded)),
    ?assertEqual(i2p_keys:to_binary(IdA), maps:get(from, Decoded)),
    ?assertEqual(16#0002, maps:get(flags, Decoded)),
    {Parts, Body} = recv_received(SockB),
    ?assert(lists:member(<<"DATAGRAM2">>, Parts)),
    ?assertEqual(Payload, Body).

%% Datagram2 carries the options Mapping (flag bit 4) and the offline
%% signature section (flag bit 5). Both are covered by the frame signature, and
%% the session announces only a frame it authenticated, so a RECEIVED here
%% means both sections survived the wire and the session's decode.
datagram2_options_and_offline_sections_are_received(_Config) ->
    Keys = gen_keys(),
    {ok, Sock, Ident} = datagram2_session(<<"dg2opt">>, Keys),
    TargetHash = i2p_keys:hash(Ident),
    Sender = gen_keys(),
    {PubKey, TransientSeed} = i2p_crypto:ed25519_keygen(),
    Expires = erlang:system_time(second) + 3600,
    OffSig = i2p_crypto:ed25519_sign(
        <<Expires:32/big, 7:16/big, PubKey/binary>>, maps:get(sign_priv, Sender)
    ),
    Block = #{
        expires => Expires,
        sigtype => 7,
        pubkey => PubKey,
        offsig => OffSig,
        seed => TransientSeed
    },
    Payload = <<"options and offline datagram">>,
    {ok, Wire} = i2p_datagram:encode2(
        i2p_keys:to_binary(maps:get(identity, Sender)),
        maps:get(sign_priv, Sender),
        TargetHash,
        Payload,
        #{options => [{<<"k">>, <<"v">>}], offline => Block}
    ),
    deliver_garlic_to(Keys, Wire),
    {Parts, Body} = recv_received(Sock),
    ?assert(lists:member(<<"DATAGRAM2">>, Parts)),
    ?assertEqual(Payload, Body).

%% Signed by one destination but claiming another as sender: the Datagram2
%% signature verifies against the claimed From key, so it fails and the session
%% drops the frame instead of announcing it.
datagram2_forged_signature_dropped(_Config) ->
    #{sign_priv := SeedA} = gen_keys(),
    #{identity := IdB} = KeysB = gen_keys(),
    {ok, SockB, _} = datagram2_session(<<"dg2f">>, KeysB),
    {ok, Forged} = i2p_datagram:encode2(
        i2p_keys:to_binary(IdB), SeedA, i2p_keys:hash(IdB), <<"spoofed claim">>
    ),
    deliver_garlic_to(KeysB, Forged),
    ?assertEqual({error, timeout}, gen_tcp:recv(SockB, 0, ?QUIET_MS)),
    %% The session survives the forged frame and still answers commands.
    send_cmd(SockB, <<"NAMING LOOKUP NAME=me.i2p">>),
    Reply = recv_line(SockB),
    ?assert(binary:match(Reply, <<"NAMING REPLY">>) =/= nomatch).

init_per_testcase(_Case, Config) ->
    setup_app(),
    [{timetrap, 30000} | Config].

end_per_testcase(_Case, _Config) ->
    close_tracked_socks(),
    kill_sam_sup(),
    case whereis(i2p_peer) of
        undefined ->
            ok;
        Pid ->
            unregister(i2p_peer),
            exit(Pid, kill)
    end,
    stop_tunnel_srv(),
    application:stop(?APP),
    erase(local_hash),
    erase(hop1_hash),
    erase(hop_keys),
    erase(dg_socks),
    ok.

%% ---------------------------------------------------------------------------
%% The outbound side has no mock: the frames a SEND puts on the first hop are
%% queued in the real peer manager's `pending_sends` (nothing is connected to
%% the synthetic hop), and `pump_until/1` reads them from there.
%% ---------------------------------------------------------------------------
%% ---------------------------------------------------------------------------
%% Harness (offline tunnel loop, adapted from i2p_server_tunnel_tests)
%% ---------------------------------------------------------------------------

gen_keys() ->
    i2p_keys:generate_with_privkeys().

%% Open a SAM socket, handshake, create a DATAGRAM2-style session.
datagram2_session(Id, Keys) ->
    session(Id, Keys, <<"DATAGRAM2">>).

session(Id, Keys, Style) ->
    Sock = connect_sam(),
    send_cmd(Sock, <<"HELLO VERSION MIN=3.1 MAX=3.1">>),
    _ = recv_line(Sock),
    Blob64 = i2p_keys:encode_b64(i2p_keys:dest_blob(Keys)),
    Cmd =
        <<"SESSION CREATE STYLE=", Style/binary, " ID=", Id/binary, " DESTINATION=",
            Blob64/binary>>,
    send_cmd(Sock, Cmd),
    Status = recv_line(Sock),
    ?assert(binary:match(Status, <<"SESSION STATUS RESULT=OK">>) =/= nomatch),
    %% SESSION CREATE queued LeaseSet publication; our injected inbound
    %% tunnel becomes the lease, making the destination locally routable.
    Ident = maps:get(identity, Keys),
    %% SESSION CREATE casts LeaseSet publication into the tunnel manager; a
    %% synchronous status() call drains the queue (recurring teardown race).
    _ = i2p_tunnel_srv:status(),
    wait_for_ls(i2p_keys:hash(Ident)),
    {ok, Sock, Ident}.

wait_for_ls(DestHash) ->
    ok = i2p_ct_helpers:await(
        fun() ->
            case i2p_netdb_srv:find_ls(DestHash) of
                {ok, _} -> true;
                not_found -> false
            end
        end,
        5000
    ).

send_datagram(Sock, TargetDestB64, Kind, Payload) ->
    Verb =
        case Kind of
            repliable -> <<"DATAGRAM SEND">>;
            raw -> <<"RAW SEND">>;
            datagram2 -> <<"DATAGRAM2 SEND">>
        end,
    Line = <<
        Verb/binary,
        " DESTINATION=",
        TargetDestB64/binary,
        " SIZE=",
        (integer_to_binary(byte_size(Payload)))/binary,
        "\n"
    >>,
    ok = gen_tcp:send(Sock, [Line, Payload]).

%% Read one RECEIVED announcement plus its payload from a control socket,
%% keeping whatever payload bytes rode along behind the header newline.
recv_received(Sock) ->
    {Parts, Rest} = recv_header(Sock, <<>>),
    <<"SIZE=", SizeStr/binary>> = lists:last(Parts),
    {Parts, take_bytes(binary_to_integer(SizeStr), Rest, Sock)}.

recv_header(Sock, Acc) ->
    case gen_tcp:recv(Sock, 0, 5000) of
        {ok, Data} ->
            Combined = <<Acc/binary, Data/binary>>,
            case binary:split(Combined, <<"\n">>) of
                [_Line] ->
                    recv_header(Sock, Combined);
                [Line, Rest] ->
                    {binary:split(Line, <<" ">>, [global]), Rest}
            end;
        {error, Reason} ->
            error({recv_header, Reason})
    end.

take_bytes(N, Buf, _Sock) when byte_size(Buf) >= N ->
    <<Out:N/binary, _/binary>> = Buf,
    Out;
take_bytes(N, Buf, Sock) ->
    case gen_tcp:recv(Sock, N - byte_size(Buf), 5000) of
        {ok, More} -> <<Buf/binary, More/binary>>;
        {error, Reason} -> error({take_bytes, Reason})
    end.

%% Pump the frames queued for the first hop back through the loop until at
%% least `Expected` garlic payloads have been delivered: peel the tunnel
%% layers, then inject the garlic into our inbound tunnel endpoint where the
%% destination-key unwrap scan delivers it to the owning session. Returns the
%% delivered garlic bodies, oldest first. Deadline-bounded (12s); the 25ms
%% cadence is the same poll backoff as i2p_ct_helpers:await/2, never a
%% fixed-total sleep.
pump_until(Expected) ->
    pump(Expected, [], 0, pump_deadline()).

pump(Expected, Collected, _Processed, _Deadline) when length(Collected) >= Expected ->
    lists:reverse(Collected);
pump(Expected, Collected, Processed, Deadline) ->
    Bodies = pending_frames(),
    New = lists:nthtail(min(Processed, length(Bodies)), Bodies),
    {Collected1, Processed1} =
        lists:foldl(
            fun(Body, {Acc, Seen}) ->
                case peel_std_msg(Body) of
                    {ok, GarlicBody} ->
                        deliver_inbound(GarlicBody),
                        {[GarlicBody | Acc], Seen + 1};
                    false ->
                        {Acc, Seen + 1}
                end
            end,
            {Collected, Processed},
            New
        ),
    case length(Collected1) >= Expected of
        true ->
            lists:reverse(Collected1);
        false ->
            case erlang:monotonic_time(millisecond) >= Deadline of
                true ->
                    error(pump_timeout);
                false ->
                    %% Documented load-safe window: 25ms poll backoff inside a
                    %% deadline-bounded loop (12s absolute, see pump_deadline/0)
                    %% — a state poll, not a fixed sleep gating an assertion.
                    timer:sleep(25),
                    pump(Expected, Collected1, Processed1, Deadline)
            end
    end.

%% The frames the peer manager has queued for the first hop of the injected
%% outbound tunnel, oldest first. `pending_sends` is the real system's capture
%% point: with nothing connected to the synthetic hop, every frame waits there
%% until the peer connects (or the sweep ages it out).
pending_frames() ->
    #{pending_sends := Pending} = sys:get_state(i2p_peer),
    Entries = maps:get(get(hop1_hash), Pending, []),
    [maps:get(body, Msg) || {_At, _Ts, Msg} <- lists:reverse(Entries)].

pump_deadline() ->
    erlang:monotonic_time(millisecond) + 12_000.

%% Peel one outbound frame down to the garlic I2NP body inside it.
peel_std_msg(Body) ->
    Final =
        lists:foldl(
            fun(Hop, M) ->
                {ok, M1} = i2p_tunnel:process_tunnel_data(M, Hop, ?OUT_ID, <<0, 0, 0, 0>>),
                M1
            end,
            Body,
            get(hop_keys)
        ),
    <<_:32/big, IV:16/binary, Plain:1008/binary>> = Final,
    {ok, Frags, _Fm} = i2p_tunnel:parse_tunnel_data(Plain, IV, #{}),
    case [F || F <- Frags, maps:get(type, F) =:= first] of
        [First] ->
            case i2p_i2np:decode_std(maps:get(data, First)) of
                {ok, #{type := 11, body := GarlicBody}} -> {ok, GarlicBody};
                _ -> false
            end;
        [] ->
            false
    end.

%% Play IBGW: wrap a garlic body as a type-11 message and drop it into our
%% inbound tunnel endpoint (same injection as i2p_server_tunnel_tests).
deliver_inbound(GarlicBody) ->
    StdBin =
        i2p_i2np:encode_std(#{
            type => 11,
            msg_id => crypto:strong_rand_bytes(4),
            expiration_ms => 60_000,
            body => GarlicBody
        }),
    {[Frame], _Gw} = i2p_tunnel:gateway_all(?RECV_ID, local, undefined, StdBin),
    i2p_tunnel_srv !
        {i2np, self(), crypto:strong_rand_bytes(32), #{
            type => 18,
            msg_id => crypto:strong_rand_bytes(4),
            expiration => erlang:system_time(second) + 60,
            body => Frame
        }},
    ok.

%% Deliver an arbitrary Data-clove payload to `Keys`' session directly —
%% used by the forgery test to bypass SAM's send path.
deliver_garlic_to(Keys, ClovePayload) ->
    Pub = i2p_keys:public_key(maps:get(identity, Keys)),
    {ok, GarlicBody} = i2p_client:wrap_payload(Pub, ClovePayload),
    deliver_inbound(GarlicBody).

connect_sam() ->
    Port = start_sam_listener(),
    {ok, Sock} =
        gen_tcp:connect(
            "127.0.0.1",
            Port,
            [binary, {packet, raw}, {active, false}],
            5000
        ),
    put(dg_socks, [Sock | get(dg_socks)]),
    Sock.

start_sam_listener() ->
    start_sam_sup(),
    Port = free_port(),
    {ok, _Listener} = i2p_sam_listener:listen(#{port => Port, local => undefined}),
    Port.

send_cmd(Sock, Cmd) ->
    ok = gen_tcp:send(Sock, [Cmd, <<"\n">>]).

recv_line(Sock) ->
    recv_line(Sock, <<>>).

recv_line(Sock, Acc) ->
    case gen_tcp:recv(Sock, 0, 5000) of
        {ok, Data} ->
            Combined = <<Acc/binary, Data/binary>>,
            case binary:match(Combined, <<"\n">>) of
                {Pos, _} ->
                    binary:part(Combined, 0, Pos);
                nomatch ->
                    recv_line(Sock, Combined)
            end;
        {error, Reason} ->
            error({recv_line, Reason})
    end.

free_port() ->
    {ok, L} = gen_tcp:listen(0, [{reuseaddr, true}]),
    {ok, Port} = inet:port(L),
    gen_tcp:close(L),
    Port.

%% ---------------------------------------------------------------------------
%% Per-case provisioning
%% ---------------------------------------------------------------------------

setup_app() ->
    case whereis(i2p_netdb_srv) of
        undefined -> ok;
        StaleNetDb -> gen_server:stop(StaleNetDb)
    end,
    case whereis(i2per_sup) of
        undefined -> ok;
        _Sup -> application:stop(?APP)
    end,
    process_flag(trap_exit, true),
    {ok, _} = application:ensure_all_started(?APP),
    Router = make_router(),
    Local = #{
        static_priv => maps:get(static_priv, Router),
        static_pub => maps:get(static_pub, Router),
        hash => maps:get(hash, Router),
        iv => crypto:strong_rand_bytes(16),
        ri => maps:get(ri, Router),
        sign_seed => maps:get(seed, Router)
    },
    put(local_hash, maps:get(hash, Local)),
    HopKeys = hop_keys(),
    put(hop_keys, HopKeys),
    Hop1 = make_router(),
    Hop1Hash = i2p_router_info:hash(maps:get(ri, Hop1)),
    put(hop1_hash, Hop1Hash),
    {ok, _} = i2p_netdb_srv:store_binary(
        i2p_router_info:to_binary(maps:get(ri, Hop1)), erlang:system_time(millisecond)
    ),
    {ok, _} = i2p_tunnel_srv:start_link(Local),
    {ok, _} = i2p_peer:start_link(Local, []),
    put(dg_socks, []),
    inject_inbound_entry(?RECV_ID, maps:get(hash, Local)),
    inject_outbound_entry(?OUT_ID, #{
        tunnel_ids => [?OUT_ID, ?OUT_ID + 1, ?OUT_ID + 2],
        router_hashes => [Hop1Hash, Hop1Hash, Hop1Hash],
        layers => HopKeys,
        built_at => erlang:system_time(second)
    }),
    ok.

close_tracked_socks() ->
    lists:foreach(
        fun(Sock) ->
            case gen_tcp:close(Sock) of
                ok -> ok;
                {error, closed} -> ok;
                {error, _} -> ok
            end
        end,
        get(dg_socks)
    ).

start_sam_sup() ->
    case whereis(i2p_sam_sup) of
        undefined ->
            {ok, _} = i2p_sam_sup:start_link(),
            ok;
        _Alive ->
            ok
    end.

kill_sam_sup() ->
    case whereis(i2p_sam_sup) of
        undefined ->
            ok;
        Sup ->
            unregister(i2p_sam_sup),
            Ref = erlang:monitor(process, Sup),
            exit(Sup, kill),
            receive
                {'DOWN', Ref, process, Sup, _} -> ok
            after 5000 ->
                erlang:error(sam_sup_reap_timeout)
            end
    end.

stop_tunnel_srv() ->
    case whereis(i2p_tunnel_srv) of
        undefined ->
            ok;
        Pid ->
            %% stop() is an async cast; wait on the DOWN so a follow-up test
            %% case never meets a half-dead manager.
            Ref = erlang:monitor(process, Pid),
            i2p_tunnel_srv:stop(),
            receive
                {'DOWN', Ref, process, Pid, _} -> ok
            after 5000 ->
                erlang:error({stop_timeout, Pid})
            end
    end.

hop_keys() ->
    [
        #{layer_key => crypto:strong_rand_bytes(32), iv_key => crypto:strong_rand_bytes(32)}
     || _ <- lists:seq(1, 3)
    ].

make_router() ->
    {StaticPub, StaticPriv} = i2p_crypto:x25519_keygen(),
    {SignPub, Seed} = i2p_crypto:ed25519_keygen(),
    Identity = i2p_keys:from_keys(StaticPub, SignPub),
    IV = crypto:strong_rand_bytes(16),
    Addr = i2p_router_info:ntcp2_address(<<"127.0.0.1">>, free_port(), StaticPub, IV),
    Opts = #{<<"netId">> => <<"2">>, <<"router.version">> => <<"0.9.74">>},
    RI = i2p_router_info:build(Identity, erlang:system_time(millisecond), [Addr], Opts, Seed),
    #{
        static_priv => StaticPriv,
        static_pub => StaticPub,
        iv => IV,
        seed => Seed,
        identity => Identity,
        ri => RI,
        hash => i2p_router_info:hash(RI)
    }.

inject_inbound_entry(RecvID, GwHash) ->
    sys:replace_state(i2p_tunnel_srv, fun(#{inbound := Inbound} = State) ->
        State#{
            inbound :=
                maps:put(
                    RecvID,
                    #{
                        tunnel_ids => [RecvID],
                        router_hashes => [GwHash],
                        layers => [],
                        frag_map => #{},
                        built_at => erlang:system_time(second)
                    },
                    Inbound
                )
        }
    end),
    ok.

inject_outbound_entry(TunID, Entry) ->
    sys:replace_state(i2p_tunnel_srv, fun(#{tunnels := Tunnels} = State) ->
        State#{tunnels := maps:put(TunID, Entry, Tunnels)}
    end),
    ok.
