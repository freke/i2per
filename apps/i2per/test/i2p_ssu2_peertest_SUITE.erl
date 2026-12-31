%% SSU2 PeerTest and RouterInfo delivery tests. The cases cover in-session
%% messages 1-4, the out-of-session Charlie response, explicit role handling,
%% RouterInfo delivery to the session owner, the three-peer coordinator relay,
%% and the complete seven-message exchange.
%%
%% Network-backed cases own their process, mailbox, application lifecycle, and
%% event collector. The pure signature case starts neither an application nor a
%% collector. Every network wait drains non-matching mail through
%% `i2p_ct_helpers:wait_msg/2`. Handshake recovery is covered separately by
%% `i2p_ssu2_handshake_SUITE` with deterministic fault injection.

-module(i2p_ssu2_peertest_SUITE).

-export([all/0, suite/0]).
-export([init_per_testcase/2, end_per_testcase/2]).
-export([
    alice_initiation_reject/1,
    charlie_responder_peertest/1,
    charlie_reply_block_signs_correctly/1,
    in_session_charlie_responder/1,
    explicit_peer_test_role_override/1,
    router_info_block_delivered_to_owner/1,
    coordinator_relay_loopback/1,
    full_seven_message_peertest_loopback/1,
    charlie_dial_failure_returns_error/1,
    auto_select_dial_failure_rejects_alice/1,
    auto_select_excludes_alice_herself/1,
    auto_select_sends_alice_ri_before_msg2/1,
    alice_rate_limit_rejects_then_accepts/1,
    charlie_selection_draws_every_candidate/1,
    auto_selected_charlie_publishes_external_address/1,
    pinned_host_wins_over_msg7_observation/1,
    msg4_timeout_rearms_then_expires/1,
    msg4_timeout_seen5_judges_reachable/1,
    msg4_timeout_delayed_msg4_delivered/1,
    msg4_timeout_extends_while_msg1_pending/1
]).
%% Test-case info functions. CT reads a case's timetrap from here, not from
%% the config `init_per_testcase/2` returns -- see the note above them.
-export([
    auto_selected_charlie_publishes_external_address/0,
    pinned_host_wins_over_msg7_observation/0
]).

-define(APP, i2per).
-define(DATA_WINDOW, 25000).
-define(RELAY_WINDOW, 30000).

suite() ->
    [{timetrap, 30000}].

%% The two publication cases need more than the suite's 30 s: a full 1-7
%% exchange plus the post-result observation window, and the pin case an
%% additional negative window and a positive control after it.
%%
%% **This is the only place CT reads a per-case timetrap from.** Measured on
%% OTP 28: a `Case/0` info function returning 2000 killed a 5 s sleep with
%% `timetrap_timeout`, while the same `{timetrap, 2000}` returned from
%% `init_per_testcase/2` left the case at the 1800000 ms default and it passed.
%% `start_app/2` still receives 40000 for these two so the config it returns
%% says what is in force, but that config is not what enforces it.
auto_selected_charlie_publishes_external_address() ->
    [{timetrap, 40000}].

pinned_host_wins_over_msg7_observation() ->
    [{timetrap, 40000}].

all() ->
    [
        alice_initiation_reject,
        charlie_responder_peertest,
        charlie_reply_block_signs_correctly,
        in_session_charlie_responder,
        explicit_peer_test_role_override,
        router_info_block_delivered_to_owner,
        coordinator_relay_loopback,
        full_seven_message_peertest_loopback,
        charlie_dial_failure_returns_error,
        auto_select_dial_failure_rejects_alice,
        auto_select_excludes_alice_herself,
        auto_select_sends_alice_ri_before_msg2,
        alice_rate_limit_rejects_then_accepts,
        charlie_selection_draws_every_candidate,
        auto_selected_charlie_publishes_external_address,
        pinned_host_wins_over_msg7_observation,
        msg4_timeout_rearms_then_expires,
        msg4_timeout_seen5_judges_reachable,
        msg4_timeout_delayed_msg4_delivered,
        msg4_timeout_extends_while_msg1_pending
    ].

%% ---------------------------------------------------------------------------
%% Per-case lifecycle: the full app is started so the SSU2 session/listener
%% tree (temporary children of i2p_ssu2_sup) comes up and is torn down by app
%% stop — nothing leaks into the next testcase. The pure block-signature case
%% needs neither an app nor a socket and runs with no lifecycle at all.
%% ---------------------------------------------------------------------------

init_per_testcase(charlie_reply_block_signs_correctly, Config) ->
    Config;
init_per_testcase(Case, Config) ->
    i2p_ct_helpers:start_ssu2_trace(),
    Config1 = start_app(
        Config,
        case Case of
            full_seven_message_peertest_loopback -> 40000;
            auto_selected_charlie_publishes_external_address -> 40000;
            pinned_host_wins_over_msg7_observation -> 40000;
            _ -> 30000
        end
    ),
    push_publication_env(Case, Config1).

start_app(Config, Timetrap) ->
    {ok, _} = application:ensure_all_started(?APP),
    [{timetrap, Timetrap} | Config].

end_per_testcase(charlie_reply_block_signs_correctly, _Config) ->
    ok;
end_per_testcase(Case, Config) ->
    restore_publication_env(Config),
    stop_publication_peer(Case),
    application:stop(?APP),
    i2p_ct_helpers:stop_ssu2_trace(),
    ok.

%% The publication cases need the runtime shaped so a loopback observation is
%% publishable and nothing dials out from under the assertion:
%%
%% - `ssu2 = enable_udp` — `i2p_identity:rebuild_with_published_address/3`
%%   asks whether SSU2 is served *at rebuild time*; with the key absent the
%%   answer is `no_udp`, the rebuilt RouterInfo loses its SSU2 address, and
%%   there is nothing to read back.
%% - `live_network = false` — a loopback observation is refused while the
%%   network is live, and `floodfill_publish/1` plus the discovery kick become
%%   no-ops, so the peer manager's only work in this window is the publication
%%   the case is about.
%% - `peer_topup_delay_ms = 60000` — the default is 0, which would dial for
%%   peers the moment the manager starts.
%%
%% The pin case additionally pins `published_host`, which is the behaviour
%% under test. The saved values ride in Config so `end_per_testcase/2` puts
%% them back: app env outlives `application:stop/1`, so a case that left a key
%% behind would shape every later suite.
push_publication_env(Case, Config) ->
    case publication_case(Case) of
        false ->
            Config;
        true ->
            Keys = [ssu2, live_network, published_host, peer_topup_delay_ms],
            Saved = [{Key, application:get_env(?APP, Key)} || Key <- Keys],
            ok = application:set_env(?APP, ssu2, enable_udp),
            ok = application:set_env(?APP, live_network, false),
            ok = application:set_env(?APP, peer_topup_delay_ms, 60000),
            ok = set_publication_pin(Case),
            [{publication_env, Saved} | Config]
    end.

set_publication_pin(pinned_host_wins_over_msg7_observation) ->
    %% A documentation-range address: it names nothing real, so a publish that
    %% slipped past the pin would be visible as a host that can only be a
    %% mistake rather than as a plausible second loopback answer.
    application:set_env(?APP, published_host, <<"198.51.100.9">>);
set_publication_pin(_Case) ->
    application:unset_env(?APP, published_host).

restore_publication_env(Config) ->
    case proplists:get_value(publication_env, Config) of
        undefined ->
            ok;
        Saved ->
            lists:foreach(
                fun
                    ({Key, {ok, Value}}) -> application:set_env(?APP, Key, Value);
                    ({Key, undefined}) -> application:unset_env(?APP, Key)
                end,
                Saved
            )
    end.

publication_case(auto_selected_charlie_publishes_external_address) -> true;
publication_case(pinned_host_wins_over_msg7_observation) -> true;
publication_case(_Case) -> false.

%% The peer manager is started by the case (the app boots no identity, so it
%% starts no peer manager), which makes its lifetime the case's to own: the
%% `after` in the case stops it on the way out, and this runs when a timetrap
%% killed that `after` along with the body.
stop_publication_peer(Case) ->
    case publication_case(Case) of
        false ->
            ok;
        true ->
            case whereis(i2p_peer) of
                undefined ->
                    ok;
                Peer ->
                    unlink(Peer),
                    catch gen_server:stop(Peer),
                    ok
            end
    end.

%% ---------------------------------------------------------------------------
%% Peer-test relay
%% ---------------------------------------------------------------------------

%% An explicitly `alice`-tagged session is the test target and can originate a
%% peer test: it builds and signs message 1, sends it in-session to the
%% introducer, and when the message-4 "no Charlie available" reject returns,
%% validates it and emits the typed `peertest_result` outcome (`unknown` with
%% reason `no_charlie_report`).
alice_initiation_reject(_Config) ->
    {Events, Started} = start_events(),
    ok = gen_event:add_handler(i2p_events, i2p_events_tests_collector, [self()]),
    try
        {BobLocal, _BobRIBlock} = bob_local(),
        BobHash = maps:get(hash, BobLocal),
        {ok, BobListener} =
            i2p_ssu2_listener:listen(<<"127.0.0.1">>, 0, BobLocal, self()),

        {AliceLocal, AliceRIBlock} = alice_local(),
        {ok, AliceListener} =
            i2p_ssu2_listener:listen(<<"127.0.0.1">>, 0, AliceLocal, self()),
        AlicePort = i2p_ssu2_listener:port(AliceListener),
        RemoteOpts =
            #{
                host => <<"127.0.0.1">>,
                port => i2p_ssu2_listener:port(BobListener),
                static_key => maps:get(static_pub, BobLocal),
                intro_key => maps:get(intro_key, BobLocal)
            },
        {ok, AlicePid, _} =
            i2p_ssu2_conn:connect(AliceLocal, RemoteOpts, AliceRIBlock, AliceListener, alice),
        unlink(AlicePid),

        Ip = <<127, 0, 0, 1>>,
        ok = i2p_ssu2_conn:initiate_peertest(AlicePid, BobHash, AlicePort, Ip),

        ok =
            i2p_ct_helpers:wait_msg(
                fun
                    ({ssu2_data, P, Blocks}) when P =:= AlicePid ->
                        case lists:keyfind(peertest, 1, Blocks) of
                            {peertest, 4, 2, 0, _, 2, _Nonce, _Ts, _Port, Ip, _Sig} ->
                                {true, ok};
                            Other ->
                                erlang:error({unexpected_peertest_reply, Other})
                        end;
                    (_) ->
                        false
                end,
                ?DATA_WINDOW
            ),

        ok =
            i2p_ct_helpers:wait_msg(
                %% A reject is the introducer chain failing before Charlie's
                %% confirmation — the typed outcome, not a verdict about our
                %% own reachability.
                fun
                    ({peertest_result, ipv4, {unknown, no_charlie_report}}) -> {true, ok};
                    (_) -> false
                end,
                ?DATA_WINDOW
            )
    after
        gen_event:delete_handler(i2p_events, i2p_events_tests_collector, []),
        case Started of
            true -> catch gen_server:stop(Events);
            false -> ok
        end
    end.

%% The tested peer (Charlie): an out-of-session PeerTest (type 7) message 6 is
%% answered directly with a message 7 reply to the source endpoint, echoing the
%% nonce — no Alice-role session exists, so the listener handles it from an
%% established-less state.
charlie_responder_peertest(_Config) ->
    {CPub, CPriv} = i2p_crypto:x25519_keygen(),
    CBik = crypto:strong_rand_bytes(32),
    CharlieLocal = #{static_priv => CPriv, static_pub => CPub, intro_key => CBik},
    {ok, Listener} =
        i2p_ssu2_listener:listen(<<"127.0.0.1">>, 0, CharlieLocal, self()),
    CPort = i2p_ssu2_listener:port(Listener),

    Nonce = 16#12345678,
    Dst = i2p_peertest:src_conn_id(Nonce),
    Src = i2p_peertest:dst_conn_id(Nonce),
    Block =
        i2p_peertest:block(
            6,
            0,
            0,
            <<>>,
            2,
            Nonce,
            1_700_000_000,
            4567,
            <<127, 0, 0, 1>>,
            <<>>
        ),
    {ok, Packet} = i2p_ssu2:encode_peertest(CBik, 0, Dst, Src, [Block]),
    {ok, Sock} = gen_udp:open(0, [binary]),
    ok = gen_udp:send(Sock, {127, 0, 0, 1}, CPort, Packet),
    Datagram =
        i2p_ct_helpers:wait_msg(
            fun
                ({udp, S, _IP, _RPort, Data}) when S =:= Sock -> {true, Data};
                (_) -> false
            end,
            ?DATA_WINDOW
        ),
    %% Message 7 carries Alice's outside view of her own endpoint: the address
    %% block must name the UDP source of message 6 (our socket), not the
    %% endpoint Alice asserted in her PeerTest block (#7ZVJ155).
    {ok, #{
        blocks := [
            {peertest, 7, _Code, _Flags, _Hash, 2, Nonce, _Ts, _Port, _Ip, _Sig},
            {address, AlicePort, <<127, 0, 0, 1>>}
        ]
    }} = i2p_ssu2:decode_peertest(CBik, Datagram),
    {ok, AlicePort} = inet:port(Sock),
    CPort = i2p_ssu2_listener:port(Listener),
    gen_udp:close(Sock),
    ok.

%% Charlie's in-session message-3 reply is signed over bhash (the introducer
%% Bob) and ahash (Alice): the pure block builder produces a signature that
%% verifies, and a wrong key does not.
charlie_reply_block_signs_correctly(_Config) ->
    {SignPub, Seed} = i2p_crypto:ed25519_keygen(),
    Local = #{sign_seed => Seed},
    BobHash = <<1:256>>,
    AliceHash = <<2:256>>,
    Nonce = 16#0A0B0C0D,
    Ts = 1_700_000_000,
    Port = 4567,
    Ip = <<127, 0, 0, 1>>,
    Block = i2p_ssu2_conn:charlie_reply_block(AliceHash, Nonce, Ts, Port, Ip, Local, BobHash),
    {peertest, 3, 0, 0, _, 2, Nonce, Ts, Port, Ip, Sig} = Block,
    <<>> = element(5, Block),
    true =
        i2p_peertest:verify(
            BobHash, AliceHash, 2, Nonce, Ts, Port, Ip, Sig, SignPub
        ),
    false =
        i2p_peertest:verify(
            BobHash, AliceHash, 2, Nonce, Ts, Port, Ip, Sig, crypto:strong_rand_bytes(32)
        ),
    ok.

%% An established Bob-role session that receives a message 2 peer test replies
%% a message 3 (the Charlie responder) without crashing, and the reply
%% signature verifies against Bob's (dialer's) hash and Alice's hash.
in_session_charlie_responder(_Config) ->
    {CharlieLocal, CharlieRI} = charlie_local(),
    {ok, CharlieListener} =
        i2p_ssu2_listener:listen(<<"127.0.0.1">>, 0, CharlieLocal, self()),
    CharliePort = i2p_ssu2_listener:port(CharlieListener),

    {BobLocal, BobRIBlock} = bob_local(),
    {ok, BobListener} =
        i2p_ssu2_listener:listen(<<"127.0.0.1">>, 0, BobLocal, self()),
    RemoteOpts =
        #{
            host => <<"127.0.0.1">>,
            port => CharliePort,
            static_key => maps:get(static_pub, CharlieLocal),
            intro_key => maps:get(intro_key, CharlieLocal)
        },
    {ok, DialerPid, _} =
        i2p_ssu2_conn:connect(BobLocal, RemoteOpts, BobRIBlock, BobListener),
    unlink(DialerPid),

    Nonce = 16#DEADBEEF,
    Ts = 1_700_000_000,
    Port = 4567,
    Ip = <<127, 0, 0, 1>>,
    AliceHash = i2p_router_info:hash(CharlieRI),
    Msg2 = i2p_peertest:block(2, 0, 0, AliceHash, 2, Nonce, Ts, Port, Ip, <<>>),
    i2p_ssu2_conn:send_peertest(DialerPid, Msg2),

    ok =
        i2p_ct_helpers:wait_msg(
            fun
                ({ssu2_data, P, Blocks}) when P =:= DialerPid ->
                    case lists:keyfind(peertest, 1, Blocks) of
                        {peertest, 3, 0, 0, _, 2, Nonce, Ts, Port, Ip, Sig} ->
                            BobHash = i2p_router_info:hash(maps:get(ri, BobLocal)),
                            true =
                                i2p_peertest:verify(
                                    BobHash,
                                    AliceHash,
                                    2,
                                    Nonce,
                                    Ts,
                                    Port,
                                    Ip,
                                    Sig,
                                    maps:get(sign_pub, CharlieLocal)
                                ),
                            {true, ok};
                        _ ->
                            erlang:error({unexpected_blocks, Blocks})
                    end;
                (_) ->
                    false
            end,
            ?DATA_WINDOW
        ).

%% An explicit peer-test role on a dial-out session wins over the default
%% handshake-role inference: a handshake-`alice` dialer tagged `bob` must act
%% as the introducer and answer a message-1 request with the deterministic
%% "no Charlie available" reject (message 4).
explicit_peer_test_role_override(_Config) ->
    {BobLocal, _BobRIBlock} = bob_local(),
    {ok, BobListener} =
        i2p_ssu2_listener:listen(<<"127.0.0.1">>, 0, BobLocal, self()),

    {AliceLocal, AliceRIBlock} = alice_local(),
    {ok, AliceListener} =
        i2p_ssu2_listener:listen(<<"127.0.0.1">>, 0, AliceLocal, self()),
    RemoteOpts =
        #{
            host => <<"127.0.0.1">>,
            port => i2p_ssu2_listener:port(BobListener),
            static_key => maps:get(static_pub, BobLocal),
            intro_key => maps:get(intro_key, BobLocal)
        },
    {ok, DialerPid, _} =
        i2p_ssu2_conn:connect(AliceLocal, RemoteOpts, AliceRIBlock, AliceListener, bob),
    unlink(DialerPid),

    Nonce = 16#CAFEBABE,
    Ts = 1_750_000_000,
    Port = 9999,
    Ip = <<127, 0, 0, 1>>,
    Msg1 = i2p_peertest:block(1, 0, 0, <<0:256>>, 2, Nonce, Ts, Port, Ip, <<>>),
    i2p_ssu2_conn:send_peertest(DialerPid, Msg1),

    ok =
        i2p_ct_helpers:wait_msg(
            fun
                ({ssu2_data, P, Blocks}) when P =:= DialerPid ->
                    case lists:keyfind(peertest, 1, Blocks) of
                        {peertest, 4, 2, 0, _, 2, Nonce, Ts, Port, Ip, _Sig} ->
                            {true, ok};
                        Other ->
                            erlang:error({unexpected_peertest_reply, Other})
                    end;
                (_) ->
                    false
            end,
            ?DATA_WINDOW
        ).

%% ---------------------------------------------------------------------------
%% RouterInfo-block delivery
%% ---------------------------------------------------------------------------

%% A `router_info` block sent in-session by one peer is delivered to the other
%% peer's owner inside a {ssu2_data, Pid, Blocks} message. The owner recovers
%% the SSU2 intro key from the relayed RouterInfo — the exact path the Bob
%% introducer needs for relaying Charlie's RouterInfo back to Alice.
router_info_block_delivered_to_owner(_Config) ->
    {BobLocal, BobRIBlock} = bob_local(),
    {ok, BobListener} =
        i2p_ssu2_listener:listen(<<"127.0.0.1">>, 0, BobLocal, self()),
    {CharlieLocal, _} = charlie_local(),
    {ok, CharlieListener} =
        i2p_ssu2_listener:listen(<<"127.0.0.1">>, 0, CharlieLocal, self()),
    CharliePort = i2p_ssu2_listener:port(CharlieListener),
    RemoteOpts =
        #{
            host => <<"127.0.0.1">>,
            port => CharliePort,
            static_key => maps:get(static_pub, CharlieLocal),
            intro_key => maps:get(intro_key, CharlieLocal)
        },
    {ok, BobPid, _} =
        i2p_ssu2_conn:connect(BobLocal, RemoteOpts, BobRIBlock, BobListener),
    unlink(BobPid),

    {CPub, _CPriv} = i2p_crypto:x25519_keygen(),
    {CSignPub, CSeed} = i2p_crypto:ed25519_keygen(),
    CIntroKey = crypto:strong_rand_bytes(32),
    CIdentity = i2p_keys:from_keys(CPub, CSignPub),
    CAddr = i2p_router_info:ssu2_address(<<"127.0.0.1">>, 19152, CPub, CIntroKey),
    CRI = i2p_router_info:build(
        CIdentity,
        erlang:system_time(millisecond),
        [CAddr],
        #{<<"netId">> => <<"2">>, <<"router.version">> => <<"0.9.74">>},
        CSeed
    ),
    CRIBin = i2p_router_info:to_binary(CRI),

    i2p_ssu2_conn:send_router_info(BobPid, 0, CRIBin),
    ok = wait_router_info(CIntroKey).

%% ---------------------------------------------------------------------------
%% Coordinator + full seven-message relay
%% ---------------------------------------------------------------------------

%% The full in-session PeerTest relay (messages 1-4) across three loopback
%% peers: Alice dials Bob (an `i2p_peertest_coord`), Bob relays to Charlie;
%% Charlie's role-bob session answers message 3, which Bob relays back to Alice
%% as message 4 preceded by Charlie's RouterInfo.
coordinator_relay_loopback(_Config) ->
    {BobLocal, _BobRIBlock} = bob_local(),
    {ok, Coord} = i2p_peertest_coord:start_link(BobLocal),
    try
        BobPort = i2p_peertest_coord:port(Coord),

        {CharlieListener, _CPort, CharlieLocal} = listen_full_local(<<"127.0.0.1">>),
        CharlieRI = maps:get(ri, CharlieLocal),
        CharlieOpts =
            #{
                host => <<"127.0.0.1">>,
                port => i2p_ssu2_listener:port(CharlieListener),
                static_key => maps:get(static_pub, CharlieLocal),
                intro_key => maps:get(intro_key, CharlieLocal)
            },
        ok = i2p_peertest_coord:dial_charlie(Coord, CharlieOpts, CharlieRI),

        {AliceListener, _APort, AliceLocal} = listen_full_local(<<"127.0.0.1">>),
        AliceRIBlock = maps:get(ri_binary, AliceLocal),
        AlicePort = i2p_ssu2_listener:port(AliceListener),
        RemoteOpts =
            #{
                host => <<"127.0.0.1">>,
                port => BobPort,
                static_key => maps:get(static_pub, BobLocal),
                intro_key => maps:get(intro_key, BobLocal)
            },
        {ok, AlicePid, _} =
            i2p_ssu2_conn:connect(AliceLocal, RemoteOpts, AliceRIBlock, AliceListener, alice),
        unlink(AlicePid),

        BobHash = maps:get(hash, BobLocal),
        Ip = <<127, 0, 0, 1>>,
        ok = i2p_ssu2_conn:send_router_info(AlicePid, 0, AliceRIBlock),
        ok = i2p_ssu2_conn:initiate_peertest(AlicePid, BobHash, AlicePort, Ip),

        CharlieIntroKey = maps:get(intro_key, CharlieLocal),
        ok = wait_relay_result(AlicePid, CharlieRI, Ip, CharlieIntroKey, false, false)
    after
        catch i2p_peertest_coord:stop(Coord)
    end.

%% The full seven-message PeerTest loopback across three loopback peers. The
%% in-session leg (1-4, each prefixed by the relaying of the tested peer's
%% RouterInfo) is followed by the out-of-session leg (5, 6, 7); with all of
%% 4/5/7 observed the result resolves to `ok`.
full_seven_message_peertest_loopback(_Config) ->
    {Events, Started} = start_events(),
    ok = gen_event:add_handler(i2p_events, i2p_events_tests_collector, [self()]),
    {BobLocal, _BobRIBlock} = bob_local(),
    {ok, Coord} = i2p_peertest_coord:start_link(BobLocal),
    try
        BobPort = i2p_peertest_coord:port(Coord),

        {CharlieListener, _CPort, CharlieLocal} = listen_full_local(<<"127.0.0.1">>),
        CharlieRI = maps:get(ri, CharlieLocal),
        CharlieOpts =
            #{
                host => <<"127.0.0.1">>,
                port => i2p_ssu2_listener:port(CharlieListener),
                static_key => maps:get(static_pub, CharlieLocal),
                intro_key => maps:get(intro_key, CharlieLocal)
            },
        ok = i2p_peertest_coord:dial_charlie(Coord, CharlieOpts, CharlieRI),

        {AliceListener, _APort, AliceLocal} = listen_full_local(<<"127.0.0.1">>),
        AliceRIBlock = maps:get(ri_binary, AliceLocal),
        AlicePort = i2p_ssu2_listener:port(AliceListener),
        RemoteOpts =
            #{
                host => <<"127.0.0.1">>,
                port => BobPort,
                static_key => maps:get(static_pub, BobLocal),
                intro_key => maps:get(intro_key, BobLocal)
            },
        {ok, AlicePid, _} =
            i2p_ssu2_conn:connect(AliceLocal, RemoteOpts, AliceRIBlock, AliceListener, alice),
        unlink(AlicePid),

        BobHash = maps:get(hash, BobLocal),
        Ip = <<127, 0, 0, 1>>,
        ok = i2p_ssu2_conn:send_router_info(AlicePid, 0, AliceRIBlock),
        ok = i2p_ssu2_conn:initiate_peertest(AlicePid, BobHash, AlicePort, Ip),

        ok = observe_for_result(?RELAY_WINDOW, Ip, AlicePort)
    after
        catch i2p_peertest_coord:stop(Coord),
        gen_event:delete_handler(i2p_events, i2p_events_tests_collector, []),
        case Started of
            true -> catch gen_server:stop(Events);
            false -> ok
        end
    end.

%% A dial to an unreachable Charlie must answer the caller with a tagged
%% error and leave the coordinator alive: candidates come from the NetDb, so
%% an unreachable one is the ordinary case, and this gen_server owns the
%% intro-side listener. The handshake budget is shrunk so the failure lands
%% in milliseconds instead of the default ~9 s.
charlie_dial_failure_returns_error(_Config) ->
    ok = application:set_env(?APP, handshake_retry_ms, 100),
    ok = application:set_env(?APP, handshake_max_resends, 1),
    try
        {BobLocal, _BobRIBlock} = bob_local(),
        {ok, Coord} = i2p_peertest_coord:start_link(BobLocal),
        try
            DeadPort = i2p_ct_helpers:free_port(),
            {CharlieLocal, CharlieRI} = charlie_local(),
            CharlieOpts =
                #{
                    host => <<"127.0.0.1">>,
                    port => DeadPort,
                    static_key => maps:get(static_pub, CharlieLocal),
                    intro_key => maps:get(intro_key, CharlieLocal)
                },
            {error, {dial_failed, _Reason}} =
                i2p_peertest_coord:dial_charlie(Coord, CharlieOpts, CharlieRI),
            %% The coordinator survived the failed dial and still answers.
            true = is_process_alive(Coord),
            BobPort = i2p_peertest_coord:port(Coord),
            true = is_integer(BobPort)
        after
            catch i2p_peertest_coord:stop(Coord)
        end
    after
        ok = application:unset_env(?APP, handshake_retry_ms),
        ok = application:unset_env(?APP, handshake_max_resends)
    end.

%% The auto-select path against an unreachable NetDb candidate: the dial
%% fails, and Alice — who asked for a peer test — receives the deterministic
%% code-2 "no Charlie available" reject instead of silence, the coordinator
%% survives, and the rejected counter records the failure.
auto_select_dial_failure_rejects_alice(_Config) ->
    ok = application:set_env(?APP, handshake_retry_ms, 100),
    ok = application:set_env(?APP, handshake_max_resends, 1),
    try
        {BobLocal, _BobRIBlock} = bob_local(),
        {ok, Coord} = i2p_peertest_coord:start_link(BobLocal),
        try
            %% One qualifying candidate in the NetDb, on a dead port: the
            %% ordinary unreachable-candidate case the selection draws from.
            CharlieLocal = charlie_local_on(i2p_ct_helpers:free_port()),
            {ok, _} = i2p_netdb_srv:store_binary(
                i2p_router_info:to_binary(maps:get(ri, CharlieLocal)),
                erlang:system_time(millisecond)
            ),
            BobPort = i2p_peertest_coord:port(Coord),

            {AliceListener, _APort, AliceLocal} = listen_full_local(<<"127.0.0.1">>),
            AliceRIBlock = maps:get(ri_binary, AliceLocal),
            AlicePort = i2p_ssu2_listener:port(AliceListener),
            RemoteOpts =
                #{
                    host => <<"127.0.0.1">>,
                    port => BobPort,
                    static_key => maps:get(static_pub, BobLocal),
                    intro_key => maps:get(intro_key, BobLocal)
                },
            {ok, AlicePid, _} =
                i2p_ssu2_conn:connect(AliceLocal, RemoteOpts, AliceRIBlock, AliceListener, alice),
            unlink(AlicePid),

            BobHash = maps:get(hash, BobLocal),
            Ip = <<127, 0, 0, 1>>,
            ok = i2p_ssu2_conn:send_router_info(AlicePid, 0, AliceRIBlock),
            ok = i2p_ssu2_conn:initiate_peertest(AlicePid, BobHash, AlicePort, Ip),

            ok = wait_no_charlie_reject(AlicePid, Ip),
            %% The failed selection leaves no buffered message 1 behind.
            #{pending_msg1 := undefined} = sys:get_state(Coord),
            true = is_process_alive(Coord),
            Counters = i2p_counters:snapshot(),
            1 = maps:get(charlie_selections_rejected, Counters, 0)
        after
            catch i2p_peertest_coord:stop(Coord)
        end
    after
        ok = application:unset_env(?APP, handshake_retry_ms),
        ok = application:unset_env(?APP, handshake_max_resends)
    end.

%% The auto-select path must exclude Alice herself. Alice is an ordinary router
%% publishing an SSU2 address with `B`, so her own RouterInfo is in our NetDb and
%% the uniform draw could return her -- she would then test herself, and messages
%% 5-7 would run Alice-to-Alice, which is not evidence about her reachability.
%% With Alice the *only* qualifying candidate, the correct answer is the code-2
%% reject, not a dial to her.
auto_select_excludes_alice_herself(_Config) ->
    {BobLocal, _BobRIBlock} = bob_local(),
    {ok, Coord} = i2p_peertest_coord:start_link(BobLocal),
    try
        BobPort = i2p_peertest_coord:port(Coord),

        {AliceListener, _APort, AliceLocal} = listen_full_local(<<"127.0.0.1">>),
        AliceRIBlock = maps:get(ri_binary, AliceLocal),
        AlicePort = i2p_ssu2_listener:port(AliceListener),
        %% Alice's RI is the sole candidate in the NetDb.
        {ok, _} = i2p_netdb_srv:store_binary(
            i2p_router_info:to_binary(maps:get(ri, AliceLocal)),
            erlang:system_time(millisecond)
        ),
        RemoteOpts =
            #{
                host => <<"127.0.0.1">>,
                port => BobPort,
                static_key => maps:get(static_pub, BobLocal),
                intro_key => maps:get(intro_key, BobLocal)
            },
        {ok, AlicePid, _} =
            i2p_ssu2_conn:connect(AliceLocal, RemoteOpts, AliceRIBlock, AliceListener, alice),
        unlink(AlicePid),

        BobHash = maps:get(hash, BobLocal),
        Ip = <<127, 0, 0, 1>>,
        ok = i2p_ssu2_conn:send_router_info(AlicePid, 0, AliceRIBlock),
        ok = i2p_ssu2_conn:initiate_peertest(AlicePid, BobHash, AlicePort, Ip),

        ok = wait_no_charlie_reject(AlicePid, Ip),
        %% The exhausted selection leaves no buffered message 1 behind.
        #{pending_msg1 := undefined} = sys:get_state(Coord),
        true = is_process_alive(Coord),
        Counters = i2p_counters:snapshot(),
        1 = maps:get(charlie_selections_attempted, Counters, 0),
        %% The discriminating assertion: Alice is the only NetDb candidate, so
        %% selection ran out of candidates. A successful selection of Alice
        %% herself would instead show a dial (succeeded, or no_candidate = 0).
        1 = maps:get(charlie_selections_no_candidate, Counters, 0),
        0 = maps:get(charlie_selections_succeeded, Counters, 0),
        1 = maps:get(charlie_selections_rejected, Counters, 0)
    after
        catch i2p_peertest_coord:stop(Coord)
    end.

%% Wait for the in-session message-4 code-2 "no Charlie available" reject.
wait_no_charlie_reject(AlicePid, Ip) ->
    i2p_ct_helpers:wait_msg(
        fun
            ({ssu2_data, P, Blocks}) when P =:= AlicePid ->
                case lists:keyfind(peertest, 1, Blocks) of
                    {peertest, 4, 2, 0, _, 2, _Nonce, _Ts, _Port, Ip, _Sig} -> {true, ok};
                    _ -> false
                end;
            (_) ->
                false
        end,
        ?DATA_WINDOW
    ).

%% The auto-selected Charlie must receive Alice's RouterInfo before message 2
%% (docs/protocol.md:2058): Charlie verifies Alice against it and caches her
%% SSU2 address for the out-of-session message 5. The relay doubles answer a
%% message 2 regardless of what arrived before it — which is how a missing
%% RouterInfo passed the green gates — so this case enforces the order at
%% Charlie's session owner: a message 2 ahead of Alice's RouterInfo fails,
%% and the relay still has to complete with an accepted message 4.
auto_select_sends_alice_ri_before_msg2(_Config) ->
    {BobLocal, _BobRIBlock} = bob_local(),
    {ok, Coord} = i2p_peertest_coord:start_link(BobLocal),
    try
        %% The one qualifying NetDb candidate is a live Charlie listener.
        {_CharlieListener, _CPort, CharlieLocal} = listen_full_local(<<"127.0.0.1">>),
        CharlieRI = maps:get(ri, CharlieLocal),
        {ok, _} = i2p_netdb_srv:store_binary(
            i2p_router_info:to_binary(CharlieRI),
            erlang:system_time(millisecond)
        ),
        BobPort = i2p_peertest_coord:port(Coord),

        {AliceListener, _APort, AliceLocal} = listen_full_local(<<"127.0.0.1">>),
        AliceRIBlock = maps:get(ri_binary, AliceLocal),
        AlicePort = i2p_ssu2_listener:port(AliceListener),
        RemoteOpts =
            #{
                host => <<"127.0.0.1">>,
                port => BobPort,
                static_key => maps:get(static_pub, BobLocal),
                intro_key => maps:get(intro_key, BobLocal)
            },
        {ok, AlicePid, _} =
            i2p_ssu2_conn:connect(AliceLocal, RemoteOpts, AliceRIBlock, AliceListener, alice),
        unlink(AlicePid),

        BobHash = maps:get(hash, BobLocal),
        Ip = <<127, 0, 0, 1>>,
        ok = i2p_ssu2_conn:send_router_info(AlicePid, 0, AliceRIBlock),
        ok = i2p_ssu2_conn:initiate_peertest(AlicePid, BobHash, AlicePort, Ip),

        ok = wait_alice_ri_before_msg2(AliceRIBlock),
        Counters = i2p_counters:snapshot(),
        1 = maps:get(charlie_selections_succeeded, Counters, 0),
        CharlieIntroKey = maps:get(intro_key, CharlieLocal),
        ok = wait_relay_result(AlicePid, CharlieRI, Ip, CharlieIntroKey, false, false)
    after
        catch i2p_peertest_coord:stop(Coord)
    end.

%% Drain the shared mailbox watching for Alice's RouterInfo reaching the
%% auto-dialed Charlie and his message 2 following it. Each block travels in
%% its own data message (the send side emits one block per packet), but the
%% same-list case is walked in list order anyway. A message 2 seen before
%% Alice's RouterInfo is the failure; with neither signal the waits time out
%% naming the missing one.
wait_alice_ri_before_msg2(AliceRIBlock) ->
    Deadline = erlang:monotonic_time(millisecond) + ?DATA_WINDOW,
    wait_alice_ri_before_msg2(AliceRIBlock, false, Deadline).

wait_alice_ri_before_msg2(AliceRIBlock, SeenRI, Deadline) ->
    receive
        {ssu2_data, _Pid, Blocks} ->
            case consume_signals(block_signals(Blocks, AliceRIBlock), SeenRI, Blocks) of
                done ->
                    ok;
                {continue, SeenRI1} ->
                    wait_alice_ri_before_msg2(AliceRIBlock, SeenRI1, Deadline)
            end;
        _ ->
            wait_alice_ri_before_msg2(AliceRIBlock, SeenRI, Deadline)
    after erlang:max(0, Deadline - erlang:monotonic_time(millisecond)) ->
        case SeenRI of
            false -> erlang:error(alice_router_info_never_forwarded_to_charlie);
            true -> erlang:error(charlie_msg2_never_relayed)
        end
    end.

%% Walk the in-order signals of one block list against the seen flag: an RI
%% sets it, a message 2 either completes the pair or fails the case.
consume_signals([], SeenRI, _Blocks) ->
    {continue, SeenRI};
consume_signals([ri | Rest], _SeenRI, Blocks) ->
    consume_signals(Rest, true, Blocks);
consume_signals([msg2 | _], false, Blocks) ->
    erlang:error({msg2_before_alice_router_info, Blocks});
consume_signals([msg2 | _], true, _Blocks) ->
    done.

block_signals(Blocks, AliceRIBlock) ->
    [Sig || B <- Blocks, Sig <- [block_signal(B, AliceRIBlock)], Sig =/= none].

block_signal({router_info, _, RIData}, AliceRIBlock) when RIData =:= AliceRIBlock ->
    ri;
block_signal({peertest, 2, _Code, _Flags, _Hash, _Ver, _Nonce, _Ts, _Port, _Ip, _Sig}, _) ->
    msg2;
block_signal(_, _) ->
    none.

%% The per-Alice rate limit: a second Charlie request from the same Alice
%% inside the window is answered with the deterministic code-2 reject and
%% dials nothing; once the window elapses the next request dials again.
%%
%% The window is shortened through the app env seam (`alice_rate_limit_ms`),
%% never slept through at 60 s, and the settle window is shortened so Alice's
%% pending test clears promptly after the first accepted message 4. Removing
%% the rate-limit check makes the second request dial Charlie and relay
%% message 2 instead of rejecting, so the reject wait fails.
alice_rate_limit_rejects_then_accepts(_Config) ->
    %% 5 s, not 60: long enough that the first dial, Alice's settle and the
    %% Charlie teardown all fit inside it on a loaded machine, short enough
    %% that the case still waits the window out for real instead of faking
    %% expiry by lowering the limit a second time.
    ok = application:set_env(?APP, alice_rate_limit_ms, 5000),
    ok = application:set_env(?APP, peertest_settle_ms, 100),
    try
        {BobLocal, _BobRIBlock} = bob_local(),
        {ok, Coord} = i2p_peertest_coord:start_link(BobLocal),
        try
            {_CharlieListener, _CPort, CharlieLocal} = listen_full_local(<<"127.0.0.1">>),
            {ok, _} = i2p_netdb_srv:store_binary(
                i2p_router_info:to_binary(maps:get(ri, CharlieLocal)),
                erlang:system_time(millisecond)
            ),
            BobPort = i2p_peertest_coord:port(Coord),

            {AliceListener, _APort, AliceLocal} = listen_full_local(<<"127.0.0.1">>),
            AliceRIBlock = maps:get(ri_binary, AliceLocal),
            AlicePort = i2p_ssu2_listener:port(AliceListener),
            RemoteOpts =
                #{
                    host => <<"127.0.0.1">>,
                    port => BobPort,
                    static_key => maps:get(static_pub, BobLocal),
                    intro_key => maps:get(intro_key, BobLocal)
                },
            {ok, AlicePid, _} =
                i2p_ssu2_conn:connect(AliceLocal, RemoteOpts, AliceRIBlock, AliceListener, alice),
            unlink(AlicePid),

            BobHash = maps:get(hash, BobLocal),
            Ip = <<127, 0, 0, 1>>,
            ok = i2p_ssu2_conn:send_router_info(AlicePid, 0, AliceRIBlock),

            %% First request: the coordinator dials Charlie and relays, so a
            %% rate-limit timestamp is recorded for Alice.
            ok = i2p_ssu2_conn:initiate_peertest(AlicePid, BobHash, AlicePort, Ip),
            CharlieSide = wait_first_cycle(AlicePid),
            ok = wait_pending_cleared(AlicePid),

            %% End the cycle the way the network does: Charlie terminates the
            %% session and the coordinator clears its slot on ssu2_closed.
            i2p_ssu2_conn:terminate_session(CharlieSide, 0),
            ok =
                i2p_ct_helpers:await(
                    fun() -> i2p_peertest_coord:charlie_sess(Coord) =:= undefined end,
                    ?DATA_WINDOW
                ),

            Before = i2p_counters:snapshot(),
            %% Second request inside the window: rejected, and no dial.
            ok = i2p_ssu2_conn:initiate_peertest(AlicePid, BobHash, AlicePort, Ip),
            ok = wait_msg4(AlicePid, 2, Ip),
            #{pending_msg1 := undefined} = sys:get_state(Coord),
            After = i2p_counters:snapshot(),
            1 = counter_delta(charlie_selections_attempted, Before, After),
            1 = counter_delta(charlie_selections_rejected, Before, After),
            0 = counter_delta(charlie_dials_attempted, Before, After),

            %% Past the window: accepted again, with a fresh dial.
            timer:sleep(5100),
            ok = i2p_ssu2_conn:initiate_peertest(AlicePid, BobHash, AlicePort, Ip),
            ok = wait_msg4(AlicePid, 0, Ip),
            After2 = i2p_counters:snapshot(),
            1 = counter_delta(charlie_dials_attempted, After, After2),
            1 = counter_delta(charlie_selections_succeeded, After, After2)
        after
            catch i2p_peertest_coord:stop(Coord)
        end
    after
        ok = application:unset_env(?APP, alice_rate_limit_ms),
        ok = application:unset_env(?APP, peertest_settle_ms)
    end.

%% Wait for Alice's first accepted message 4 while remembering the Charlie-side
%% session the coordinator dialed. A plain `wait_msg` would drain that session's
%% `ssu2_ready` on the way, and the test needs the pid to terminate the session
%% and end the cycle. Both signals may arrive in either order, so each is
%% accumulated independently.
wait_first_cycle(AlicePid) ->
    wait_first_cycle(
        AlicePid, undefined, false, erlang:monotonic_time(millisecond) + ?DATA_WINDOW
    ).

wait_first_cycle(_AlicePid, CharlieSide, true, _Deadline) when is_pid(CharlieSide) ->
    CharlieSide;
wait_first_cycle(AlicePid, CharlieSide, Seen4, Deadline) ->
    case erlang:monotonic_time(millisecond) >= Deadline of
        true ->
            erlang:error({first_cycle_incomplete, #{charlie_side => CharlieSide, seen4 => Seen4}});
        false ->
            receive
                {ssu2_ready, P, _Info, _RI} when P =/= AlicePid ->
                    wait_first_cycle(AlicePid, P, Seen4, Deadline);
                {ssu2_data, AlicePid, Blocks} ->
                    wait_first_cycle(
                        AlicePid, CharlieSide, Seen4 orelse has_msg4_accept(Blocks), Deadline
                    );
                _ ->
                    wait_first_cycle(AlicePid, CharlieSide, Seen4, Deadline)
            after erlang:max(0, Deadline - erlang:monotonic_time(millisecond)) ->
                erlang:error(
                    {first_cycle_incomplete, #{charlie_side => CharlieSide, seen4 => Seen4}}
                )
            end
    end.

has_msg4_accept(Blocks) ->
    case lists:keyfind(peertest, 1, Blocks) of
        {peertest, 4, 0, 0, _, 2, _, _, _, _, _} -> true;
        _ -> false
    end.

wait_pending_cleared(AlicePid) ->
    i2p_ct_helpers:await(
        fun() ->
            maps:get(pending_test, sys:get_state(AlicePid), undefined) =:= undefined
        end,
        ?DATA_WINDOW
    ).

wait_msg4(AlicePid, Code, Ip) ->
    i2p_ct_helpers:wait_msg(
        fun
            ({ssu2_data, P, Blocks}) when P =:= AlicePid ->
                case lists:keyfind(peertest, 1, Blocks) of
                    false ->
                        false;
                    {peertest, 4, Code, 0, _, 2, _Nonce, _Ts, _Port, Ip, _Sig} ->
                        {true, ok};
                    Other ->
                        erlang:error({unexpected_peertest_reply, Other})
                end;
            (_) ->
                false
        end,
        ?DATA_WINDOW
    ).

%% Selection is a uniform draw over qualifying candidates. Two controlled
%% RouterInfos are the only NetDb entries, and 50 draws from one process's rand
%% state make a stuck draw (always the first, always the last) essentially
%% certain to show: a uniform draw misses a candidate with probability 2^-50,
%% while a 90/10 bias still fails 99.5% of the time. The exact distribution
%% cannot be proven by a test; that every candidate is reachable can, and it is
%% what a constant draw loses.
charlie_selection_draws_every_candidate(_Config) ->
    {C1, _} = charlie_local(),
    {C2, _} = charlie_local(),
    lists:foreach(
        fun(Local) ->
            {ok, _} = i2p_netdb_srv:store_binary(
                i2p_router_info:to_binary(maps:get(ri, Local)),
                erlang:system_time(millisecond)
            )
        end,
        [C1, C2]
    ),
    Drawn = [
        begin
            {ok, RI, _Opts} = i2p_peertest_coord:select_charlie(#{hash => <<0:256>>}, undefined),
            i2p_router_info:hash(RI)
        end
     || _ <- lists:seq(1, 50)
    ],
    lists:foreach(
        fun(Local) ->
            Hash = i2p_router_info:hash(maps:get(ri, Local)),
            case lists:member(Hash, Drawn) of
                true -> ok;
                false -> erlang:error({candidate_never_drawn, Hash})
            end
        end,
        [C1, C2]
    ).

%% ---------------------------------------------------------------------------
%% External-address publication from a controlled peer test
%% ---------------------------------------------------------------------------

%% The whole 1-7 exchange driven the way production runs it: the coordinator
%% picks Charlie itself out of the NetDb — this case stores exactly one
%% qualifying candidate, a live listener, so the draw has one name to choose —
%% and the out-of-session leg concludes with message 7's Address block naming
%% Alice's real endpoint.
%%
%% What is asserted beyond the verdict is the ticket: the peer manager holds a
%% RouterInfo whose SSU2 address names port 19150, which is outside the
%% ephemeral range and therefore can never be the listener's kernel-assigned
%% port, and the observation must move both that slot and the RouterInfo a
%% floodfill would store. Without the gap `endpoint_unchanged/3` would swallow
%% the event as "already published" and the assertion would have nothing to
%% fail on — which is why the fixture keeps the two apart while Alice's *session*
%% still advertises her accurate RouterInfo, so message 5 reaches her listener
%% and the test can conclude `reachable`.
auto_selected_charlie_publishes_external_address(_Config) ->
    Ctx = publication_setup(),
    try
        #{
            peer := Peer,
            host := Host,
            alice_pid := AlicePid,
            alice_ri := AliceRIBlock,
            alice_port := AlicePort,
            bob_hash := BobHash,
            ip := Ip,
            before := Before
        } = Ctx,
        %% The gap, asserted before anything runs: a published endpoint that
        %% already matched the observation would make "the RI updated"
        %% unfalsifiable.
        {ok, Host, 19150} = published_ssu2_endpoint(Peer),
        {ok, Host, 19150} = published_ri_endpoint(Peer),
        true = AlicePort =/= 19150,

        ok = i2p_ssu2_conn:send_router_info(AlicePid, 0, AliceRIBlock),
        ok = i2p_ssu2_conn:initiate_peertest(AlicePid, BobHash, AlicePort, Ip),

        ok = observe_for_result(?RELAY_WINDOW, Ip, AlicePort),
        ok = i2p_ct_helpers:await(
            fun() ->
                published_ssu2_endpoint(Peer) =:= {ok, Host, AlicePort} andalso
                    published_ri_endpoint(Peer) =:= {ok, Host, AlicePort}
            end,
            5000
        ),
        %% Read back once more after the wait, so the assertion lands on the
        %% state rather than only on the predicate that ended the wait.
        {ok, Host, AlicePort} = published_ssu2_endpoint(Peer),
        {ok, Host, AlicePort} = published_ri_endpoint(Peer),
        assert_i2pd_published_form(Peer),
        assert_charlie_flow_counters(Before, i2p_counters:snapshot())
    after
        publication_stop(Ctx)
    end.

%% The same flow with `published_host` pinned, and the published endpoint must
%% not move. The pin is read inside `i2p_peer:apply_external_address/2` — the
%% *caller*, reachability's own process — so a pinned observation is never cast
%% at all; the counters move exactly as in the case above, and publication does
%% not.
%%
%% "Must not happen" is a positive assertion about a non-event, and a plain
%% wait cannot make one honest, so the window opens only after three
%% synchronisations:
%%
%% 1. `bus_barrier/0` proves the reachability forwarder was handed the event —
%%    the manager dispatches one event across the whole handler list before it
%%    takes the next, so the barrier reaching the collector means every handler
%%    already had the message-7 event that preceded it;
%% 2. `gen_server:call(i2p_ssu2_reachability, detail)` queues behind that event,
%%    and its answer must show the concluded rung — which is the proof, not the
%%    argument, that reachability processed the event and ran (or skipped) the
%%    forward before replying;
%% 3. `sys:get_state/1` inside the wait queues behind any cast step 2 would have
%%    let through, so the first read already reflects it.
%%
%% The remaining window only covers a write that is still to come.
%%
%% The case ends by dropping the pin and applying the same observation by hand.
%% A negative that could never move would prove nothing about the pin; if the
%% endpoint then moves, the fixture and the assertion were sound and the pin was
%% the only thing holding it.
pinned_host_wins_over_msg7_observation(_Config) ->
    Ctx = publication_setup(),
    try
        #{
            peer := Peer,
            host := Host,
            alice_pid := AlicePid,
            alice_ri := AliceRIBlock,
            alice_port := AlicePort,
            bob_hash := BobHash,
            ip := Ip,
            before := Before
        } = Ctx,
        {ok, Host, 19150} = published_ssu2_endpoint(Peer),
        true = AlicePort =/= 19150,

        ok = i2p_ssu2_conn:send_router_info(AlicePid, 0, AliceRIBlock),
        ok = i2p_ssu2_conn:initiate_peertest(AlicePid, BobHash, AlicePort, Ip),

        ok = observe_for_result(?RELAY_WINDOW, Ip, AlicePort),
        ok = assert_endpoint_never_moves(Peer, {ok, Host, 19150}, 1000),
        assert_charlie_flow_counters(Before, i2p_counters:snapshot()),

        ok = application:unset_env(?APP, published_host),
        ok = i2p_peer:apply_external_address(Ip, AlicePort),
        ok = i2p_ct_helpers:await(
            fun() -> published_ssu2_endpoint(Peer) =:= {ok, Host, AlicePort} end,
            5000
        ),
        {ok, Host, AlicePort} = published_ri_endpoint(Peer)
    after
        publication_stop(Ctx)
    end.

%% Everything the two publication cases share: the event collector, the Bob
%% coordinator, the one controlled Charlie in the NetDb, Alice's listener and
%% session, and the peer manager holding the stale RouterInfo. The returned map
%% is what `publication_stop/1` tears down, so a failure mid-case releases the
%% same set the happy path does.
publication_setup() ->
    {Events, Started} = start_events(),
    ok = gen_event:add_handler(i2p_events, i2p_events_tests_collector, [self()]),
    {BobLocal, _BobRIBlock} = bob_local(),
    {ok, Coord} = i2p_peertest_coord:start_link(BobLocal),
    BobPort = i2p_peertest_coord:port(Coord),

    %% The controlled Charlie: a live listener whose RouterInfo is the only
    %% qualifying candidate in the NetDb, so the coordinator's own selection
    %% draws it and `dial_charlie/3` is never used to rig the choice.
    {_CharlieListener, _CPort, CharlieLocal} = listen_full_local(<<"127.0.0.1">>),
    {ok, _} = i2p_netdb_srv:store_binary(
        i2p_router_info:to_binary(maps:get(ri, CharlieLocal)),
        erlang:system_time(millisecond)
    ),

    %% Alice's session gets the accurate local map (message 5 is addressed to
    %% the endpoint her RouterInfo advertises), the peer manager the stale one.
    {AliceListener, AlicePort, AliceLocal} = listen_full_local(<<"127.0.0.1">>),
    {ok, Peer} = i2p_peer:start_link(published_local(AliceLocal), []),

    AliceRIBlock = maps:get(ri_binary, AliceLocal),
    RemoteOpts =
        #{
            host => <<"127.0.0.1">>,
            port => BobPort,
            static_key => maps:get(static_pub, BobLocal),
            intro_key => maps:get(intro_key, BobLocal)
        },
    {ok, AlicePid, _} =
        i2p_ssu2_conn:connect(AliceLocal, RemoteOpts, AliceRIBlock, AliceListener, alice),
    unlink(AlicePid),

    #{
        coord => Coord,
        events => {Events, Started},
        peer => Peer,
        alice_pid => AlicePid,
        alice_ri => AliceRIBlock,
        alice_port => AlicePort,
        bob_hash => maps:get(hash, BobLocal),
        host => <<"127.0.0.1">>,
        ip => <<127, 0, 0, 1>>,
        before => i2p_counters:snapshot()
    }.

publication_stop(#{coord := Coord, events := {Events, Started}, peer := Peer}) ->
    catch i2p_peertest_coord:stop(Coord),
    gen_event:delete_handler(i2p_events, i2p_events_tests_collector, []),
    case Started of
        true -> catch gen_server:stop(Events);
        false -> ok
    end,
    unlink(Peer),
    catch gen_server:stop(Peer).

%% Announce a marker and wait for it to come back: a delivery barrier for
%% everything announced before it, because the manager dispatches one event
%% across the whole handler list before it takes the next one. Same barrier as
%% `i2p_ct_helpers:events_from/1`, kept here because the collector is the case's
%% own and `events_from/1` brings its own.
bus_barrier() ->
    Barrier = {config_changed, {bus_barrier, make_ref()}, 1},
    ok = i2p_events:notify(Barrier),
    receive
        Barrier -> ok
    after 5000 ->
        erlang:error({bus_barrier_not_delivered, Barrier})
    end.

%% Hold `Expected` in both published places until the window closes. See
%% `pinned_host_wins_over_msg7_observation/1` for why the synchronisations come
%% first: without them this is only a sleep that happens to be shorter than the
%% path it is meant to catch.
assert_endpoint_never_moves(Peer, Expected, WindowMs) ->
    ok = bus_barrier(),
    #{ipv4 := #{rung := reachable}} =
        gen_server:call(i2p_ssu2_reachability, detail),
    await_endpoint_stays(
        Peer, Expected, erlang:monotonic_time(millisecond) + WindowMs
    ).

await_endpoint_stays(Peer, Expected, Deadline) ->
    case {published_ssu2_endpoint(Peer), published_ri_endpoint(Peer)} of
        {Expected, Expected} ->
            case erlang:monotonic_time(millisecond) >= Deadline of
                true ->
                    ok;
                false ->
                    timer:sleep(25),
                    await_endpoint_stays(Peer, Expected, Deadline)
            end;
        {Slot, Ri} ->
            erlang:error(
                {published_endpoint_moved, #{
                    expected => Expected, ssu2_addr => Slot, ri => Ri
                }}
            )
    end.

%% The auto-selection contract, read as before/after deltas so work an earlier
%% case recorded can never stand in for this one's. A zero delta on a counter
%% that records work done means the flow this case claims to drive did not run;
%% a nonzero delta on one that records a failure means it broke on the way.
%% Neither bound is relaxed to make a case pass.
assert_charlie_flow_counters(Before, After) ->
    lists:foreach(
        fun(Key) -> assert_advanced(Key, Before, After) end,
        [
            charlie_selections_attempted,
            charlie_selections_succeeded,
            charlie_dials_attempted,
            charlie_dials_succeeded,
            peertest_msg7_received
        ]
    ),
    lists:foreach(
        fun(Key) -> assert_quiet(Key, Before, After) end,
        [
            charlie_selections_no_candidate,
            charlie_selections_rejected,
            charlie_dials_failed
        ]
    ).

assert_advanced(Key, Before, After) ->
    case counter_delta(Key, Before, After) of
        N when N >= 1 -> ok;
        N ->
            erlang:error(
                {counter_never_advanced, #{
                    key => Key, delta => N, before => Before, 'after' => After
                }}
            )
    end.

assert_quiet(Key, Before, After) ->
    case counter_delta(Key, Before, After) of
        0 ->
            ok;
        N ->
            erlang:error(
                {counter_moved_on_a_failure_path, #{
                    key => Key, delta => N, before => Before, 'after' => After
                }}
            )
    end.

counter_delta(Key, Before, After) ->
    maps:get(Key, After, 0) - maps:get(Key, Before, 0).

%% ---------------------------------------------------------------------------
%% PeerTest relay helpers
%% ---------------------------------------------------------------------------

%% Accumulate the relayed message 4 (carrying Charlie's router hash) and a
%% matching forwarded RouterInfo for Charlie; the two arrive as separate data
%% messages that may land in either order, so each signal accumulates
%% independently across however many {ssu2_data, ...} messages carry them.
wait_relay_result(AlicePid, CharlieRI, Ip, CharlieIntroKey, SeenMsg4, SeenRI) ->
    Deadline = erlang:monotonic_time(millisecond) + ?RELAY_WINDOW,
    wait_relay_result(AlicePid, CharlieRI, Ip, CharlieIntroKey, SeenMsg4, SeenRI, Deadline).

wait_relay_result(_AlicePid, _CharlieRI, _Ip, _CharlieIntroKey, true, true, _Deadline) ->
    ok;
wait_relay_result(AlicePid, CharlieRI, Ip, CharlieIntroKey, SeenMsg4, SeenRI, Deadline) ->
    case erlang:monotonic_time(millisecond) >= Deadline of
        true ->
            erlang:error(no_relay_result);
        false ->
            receive
                {ssu2_data, AlicePid, Blocks} ->
                    SeenMsg4_1 =
                        case SeenMsg4 of
                            true ->
                                true;
                            false ->
                                case lists:keyfind(peertest, 1, Blocks) of
                                    {peertest, 4, 0, 0, CharlieHash, 2, _Nonce, _Ts, _Port, Ip,
                                        _Sig} ->
                                        CharlieHash = i2p_router_info:hash(CharlieRI),
                                        true;
                                    _ ->
                                        false
                                end
                        end,
                    SeenRI1 =
                        SeenRI orelse has_charlie_router_info(Blocks, CharlieRI, CharlieIntroKey),
                    wait_relay_result(
                        AlicePid, CharlieRI, Ip, CharlieIntroKey, SeenMsg4_1, SeenRI1, Deadline
                    );
                _ ->
                    wait_relay_result(
                        AlicePid, CharlieRI, Ip, CharlieIntroKey, SeenMsg4, SeenRI, Deadline
                    )
            after erlang:max(0, Deadline - erlang:monotonic_time(millisecond)) ->
                erlang:error(no_relay_result)
            end
    end.

has_charlie_router_info(Blocks, CharlieRI, CharlieIntroKey) ->
    case lists:keyfind(router_info, 1, Blocks) of
        {router_info, 0, RIData} ->
            {ok, Decoded} = i2p_router_info:decode(RIData),
            {ok, Opts} = i2p_router_info:ssu2_address_options(Decoded),
            CharlieIntroKey = maps:get(intro_key, Opts),
            CharlieHash = i2p_router_info:hash(CharlieRI),
            CharlieHash = i2p_router_info:hash(Decoded),
            true;
        _ ->
            false
    end.

wait_router_info(CIntroKey) ->
    Deadline = erlang:monotonic_time(millisecond) + ?DATA_WINDOW,
    wait_router_info(CIntroKey, Deadline).

wait_router_info(CIntroKey, Deadline) ->
    case erlang:monotonic_time(millisecond) >= Deadline of
        true ->
            erlang:error(no_router_info_block);
        false ->
            receive
                {ssu2_data, _Pid, Blocks} ->
                    case lists:keyfind(router_info, 1, Blocks) of
                        {router_info, 0, RIData} ->
                            assert_intro_key(RIData, CIntroKey);
                        _ ->
                            wait_router_info(CIntroKey, Deadline)
                    end;
                _ ->
                    wait_router_info(CIntroKey, Deadline)
            after erlang:max(0, Deadline - erlang:monotonic_time(millisecond)) ->
                erlang:error(no_router_info_block)
            end
    end.

assert_intro_key(RIData, CIntroKey) ->
    {ok, Decoded} = i2p_router_info:decode(RIData),
    {ok, Opts} = i2p_router_info:ssu2_address_options(Decoded),
    CIntroKey = maps:get(intro_key, Opts),
    ok.

%% Collect during the settle window and report the trace on failure, both for
%% the passing assert and for diagnosing a missing result.
%%
%% Two events are awaited, in the order the session emits them: the reachable
%% result, then Charlie's view of our endpoint from message 7's Address block.
%% The second is the whole point of the extra observation window — without it
%% a NATed router has no way to learn the mapped port (#7ZVJ155) — so a test
%% that only checks the verdict would pass while discovery silently broke.
observe_for_result(Timeout, ExpectedIp, ExpectedPort) ->
    try
        i2p_ct_helpers:wait_msg(
            %% Message 5 arrived: Charlie reached us directly — the punch
            %% landed and the test resolved to `reachable`.
            fun
                ({peertest_result, ipv4, {reachable, undefined}}) ->
                    {true, ok};
                (_) ->
                    false
            end,
            Timeout
        ),
        i2p_ct_helpers:wait_msg(
            %% Charlie saw message 6 arrive from the address Alice's listener
            %% is bound to. An observation of any other endpoint is a bug in
            %% the Address block, not a slow message, so report it rather than
            %% waiting out the deadline.
            fun
                ({external_address, ipv4, Observed}) when
                    Observed =:= {ExpectedIp, ExpectedPort}
                ->
                    {true, ok};
                ({external_address, ipv4, Other}) ->
                    erlang:error({unexpected_external_address, Other});
                (_) ->
                    false
            end,
            Timeout
        )
    catch
        error:timeout ->
            M = process_info(self(), messages),
            erlang:error({no_peertest_ok_result, M})
    end.

%% A congestion-delayed message 4 must not produce `no_charlie_report` before
%% the total peer-test budget expires. While message 1 is still queued locally,
%% the msg4 timeout re-arms; once the delivery leg is gone from the data phase
%% and the budget is exhausted with no Charlie evidence, the test concludes as
%% `no_charlie_report`.
msg4_timeout_rearms_then_expires(_Config) ->
    {Events, Started} = start_events(),
    ok = gen_event:add_handler(i2p_events, i2p_events_tests_collector, [self()]),
    try
        {BobLocal, _BobRIBlock} = bob_local(),
        BobHash = maps:get(hash, BobLocal),
        {ok, BobListener} =
            i2p_ssu2_listener:listen(<<"127.0.0.1">>, 0, BobLocal, self()),

        {AliceLocal, AliceRIBlock} = alice_local(),
        {ok, AliceListener} =
            i2p_ssu2_listener:listen(<<"127.0.0.1">>, 0, AliceLocal, self()),
        AlicePort = i2p_ssu2_listener:port(AliceListener),
        RemoteOpts =
            #{
                host => <<"127.0.0.1">>,
                port => i2p_ssu2_listener:port(BobListener),
                static_key => maps:get(static_pub, BobLocal),
                intro_key => maps:get(intro_key, BobLocal)
            },
        {ok, AlicePid, _} =
            i2p_ssu2_conn:connect(AliceLocal, RemoteOpts, AliceRIBlock, AliceListener, alice),
        unlink(AlicePid),

        BobPid =
            i2p_ct_helpers:wait_msg(
                fun
                    ({ssu2_ready, P, _Info, _RI}) when P =/= AlicePid -> {true, P};
                    (_) -> false
                end,
                ?DATA_WINDOW
            ),
        _ = sys:replace_state(BobPid, fun(S) ->
            Cfg = maps:get(config, S),
            S#{config => Cfg#{peer_test_coordinator => self()}}
        end),

        Ip = <<127, 0, 0, 1>>,
        ok = i2p_ssu2_conn:initiate_peertest(AlicePid, BobHash, AlicePort, Ip),

        %% Wait until Alice has a pending test.
        {Nonce, TestPid} =
            i2p_ct_helpers:wait_msg(
                fun(_) ->
                    lists:foldl(
                        fun(P, Acc) ->
                            case Acc of
                                false ->
                                    S = sys:get_state(P),
                                    case maps:get(pending_test, S, undefined) of
                                        #{nonce := N} -> {true, {N, P}};
                                        _ -> false
                                    end;
                                _ ->
                                    Acc
                            end
                        end,
                        false,
                        [AlicePid, BobPid]
                    )
                end,
                ?DATA_WINDOW
            ),

        %% Simulate congestion: message 1 is still queued and the total budget
        %% is far in the future. The timeout must re-arm, not report.
        _ = sys:replace_state(TestPid, fun(S) ->
            PT = maps:get(pending_test, S),
            FakeMsg1 = [{peertest, 1, 0, 0, <<0:256>>, 2, Nonce, 1, AlicePort, Ip, <<>>}],
            Q = queue:in(FakeMsg1, maps:get(send_queue, S, queue:new())),
            S#{
                send_queue => Q,
                pending_test => PT#{
                    msg4_deadline => erlang:monotonic_time(millisecond) + 60000
                }
            }
        end),
        TestPid ! {peertest_msg4_timeout, Nonce},
        timer:sleep(200),
        false = mailbox_has_peertest_result(),
        #{pending_test := PT1} = sys:get_state(TestPid),
        true = is_reference(maps:get(msg4_ref, PT1)),

        %% Budget exhausted with no Charlie evidence: now it must report. The
        %% delivery leg is gone — the data phase has delivered and acked the
        %% queued message 1 — so nothing extends the deadline and the conclusion
        %% genuinely-absent `no_charlie_report`.
        _ = sys:replace_state(TestPid, fun(S) ->
            PT = maps:get(pending_test, S),
            Q = queue:filter(
                fun(Blocks) ->
                    not lists:any(
                        fun
                            ({peertest, 1, _, _, _, _, N, _, _, _, _}) -> N =:= Nonce;
                            (_) -> false
                        end,
                        Blocks
                    )
                end,
                maps:get(send_queue, S, queue:new())
            ),
            S#{
                send_queue => Q,
                pending_test => PT#{msg4_deadline => erlang:monotonic_time(millisecond) - 1}
            }
        end),
        TestPid ! {peertest_msg4_timeout, Nonce},
        ok =
            i2p_ct_helpers:wait_msg(
                fun
                    ({peertest_result, ipv4, {unknown, no_charlie_report}}) -> {true, ok};
                    (_) -> false
                end,
                ?DATA_WINDOW
            )
    after
        gen_event:delete_handler(i2p_events, i2p_events_tests_collector, []),
        case Started of
            true -> catch gen_server:stop(Events);
            false -> ok
        end
    end.

%% A msg4 timeout must not override out-of-session Charlie evidence. If message
%% 5 already arrived, the result is reachable regardless of msg4 timing.
msg4_timeout_seen5_judges_reachable(_Config) ->
    {Events, Started} = start_events(),
    ok = gen_event:add_handler(i2p_events, i2p_events_tests_collector, [self()]),
    try
        {BobLocal, _BobRIBlock} = bob_local(),
        BobHash = maps:get(hash, BobLocal),
        {ok, BobListener} =
            i2p_ssu2_listener:listen(<<"127.0.0.1">>, 0, BobLocal, self()),

        {AliceLocal, AliceRIBlock} = alice_local(),
        {ok, AliceListener} =
            i2p_ssu2_listener:listen(<<"127.0.0.1">>, 0, AliceLocal, self()),
        AlicePort = i2p_ssu2_listener:port(AliceListener),
        RemoteOpts =
            #{
                host => <<"127.0.0.1">>,
                port => i2p_ssu2_listener:port(BobListener),
                static_key => maps:get(static_pub, BobLocal),
                intro_key => maps:get(intro_key, BobLocal)
            },
        {ok, AlicePid, _} =
            i2p_ssu2_conn:connect(AliceLocal, RemoteOpts, AliceRIBlock, AliceListener, alice),
        unlink(AlicePid),

        BobPid =
            i2p_ct_helpers:wait_msg(
                fun
                    ({ssu2_ready, P, _Info, _RI}) when P =/= AlicePid -> {true, P};
                    (_) -> false
                end,
                ?DATA_WINDOW
            ),
        _ = sys:replace_state(BobPid, fun(S) ->
            Cfg = maps:get(config, S),
            S#{config => Cfg#{peer_test_coordinator => self()}}
        end),

        Ip = <<127, 0, 0, 1>>,
        ok = i2p_ssu2_conn:initiate_peertest(AlicePid, BobHash, AlicePort, Ip),

        {Nonce, TestPid} =
            i2p_ct_helpers:wait_msg(
                fun(_) ->
                    lists:foldl(
                        fun(P, Acc) ->
                            case Acc of
                                false ->
                                    S = sys:get_state(P),
                                    case maps:get(pending_test, S, undefined) of
                                        #{nonce := N} -> {true, {N, P}};
                                        _ -> false
                                    end;
                                _ ->
                                    Acc
                            end
                        end,
                        false,
                        [AlicePid, BobPid]
                    )
                end,
                ?DATA_WINDOW
            ),

        %% Charlie's message 5 arrived but message 4 is still unseen/delayed.
        _ = sys:replace_state(TestPid, fun(S) ->
            PT = maps:get(pending_test, S),
            S#{pending_test => PT#{seen5 => true, judge_ref => undefined}}
        end),
        TestPid ! {peertest_msg4_timeout, Nonce},
        ok =
            i2p_ct_helpers:wait_msg(
                fun
                    ({peertest_result, ipv4, {reachable, undefined}}) -> {true, ok};
                    (_) -> false
                end,
                ?DATA_WINDOW
            )
    after
        gen_event:delete_handler(i2p_events, i2p_events_tests_collector, []),
        case Started of
            true -> catch gen_server:stop(Events);
            false -> ok
        end
    end.

%% A congestion-delayed message 4 that arrives after a re-arm must still be
%% processed normally. The timeout re-arms while delivery is pending; the later
%% accept drives the normal seen4/settle path.
msg4_timeout_delayed_msg4_delivered(_Config) ->
    {BobLocal, _BobRIBlock} = bob_local(),
    BobHash = maps:get(hash, BobLocal),
    {ok, BobListener} =
        i2p_ssu2_listener:listen(<<"127.0.0.1">>, 0, BobLocal, self()),

    {AliceLocal, AliceRIBlock} = alice_local(),
    {ok, AliceListener} =
        i2p_ssu2_listener:listen(<<"127.0.0.1">>, 0, AliceLocal, self()),
    AlicePort = i2p_ssu2_listener:port(AliceListener),
    RemoteOpts =
        #{
            host => <<"127.0.0.1">>,
            port => i2p_ssu2_listener:port(BobListener),
            static_key => maps:get(static_pub, BobLocal),
            intro_key => maps:get(intro_key, BobLocal)
        },
    {ok, AlicePid, _} =
        i2p_ssu2_conn:connect(AliceLocal, RemoteOpts, AliceRIBlock, AliceListener, alice),
    unlink(AlicePid),

    %% Capture Bob's session and make it coordinator-owned so message 1 is not
    %% auto-rejected; this lets us control when message 4 arrives.
    BobPid =
        i2p_ct_helpers:wait_msg(
            fun
                ({ssu2_ready, P, _Info, _RI}) when P =/= AlicePid -> {true, P};
                (_) -> false
            end,
            ?DATA_WINDOW
        ),
    _ = sys:replace_state(BobPid, fun(S) ->
        Cfg = maps:get(config, S),
        S#{config => Cfg#{peer_test_coordinator => self()}}
    end),

    Ip = <<127, 0, 0, 1>>,
    ok = i2p_ssu2_conn:initiate_peertest(AlicePid, BobHash, AlicePort, Ip),

    {Nonce, TestPid} =
        i2p_ct_helpers:wait_msg(
            fun(_) ->
                lists:foldl(
                    fun(P, Acc) ->
                        case Acc of
                            false ->
                                S = sys:get_state(P),
                                case maps:get(pending_test, S, undefined) of
                                    #{nonce := N} -> {true, {N, P}};
                                    _ -> false
                                end;
                            _ ->
                                Acc
                        end
                    end,
                    false,
                    [AlicePid, BobPid]
                )
            end,
            ?DATA_WINDOW
        ),

    %% First timeout sees pending delivery and re-arms.
    _ = sys:replace_state(TestPid, fun(S) ->
        PT = maps:get(pending_test, S),
        FakeMsg1 = [{peertest, 1, 0, 0, <<0:256>>, 2, Nonce, 1, AlicePort, Ip, <<>>}],
        Q = queue:in(FakeMsg1, maps:get(send_queue, S, queue:new())),
        S#{
            send_queue => Q,
            pending_test => PT#{msg4_deadline => erlang:monotonic_time(millisecond) + 60000}
        }
    end),
    TestPid ! {peertest_msg4_timeout, Nonce},
    timer:sleep(200),
    #{pending_test := PT1} = sys:get_state(TestPid),
    true = is_reference(maps:get(msg4_ref, PT1)),
    false = maps:get(seen4, PT1),

    %% Message 4 arrives late: deliver an accept through the session's peertest
    %% handler. This exercises the normal acceptance path after a re-arm.
    Ts = erlang:system_time(second),
    Msg4 = {peertest, 4, 0, 0, <<0:256>>, 2, Nonce, Ts, AlicePort, Ip, <<>>},
    _ = sys:replace_state(TestPid, fun(S) ->
        i2p_ssu2_conn:handle_peertest([Msg4], S)
    end),
    timer:sleep(100),
    #{pending_test := PT2} = sys:get_state(TestPid),
    true = maps:get(seen4, PT2),
    ok.

%% A congestion-delayed message 4 must not conclude while the in-session
%% message 1 is still queued or unacked: the msg4 deadline extends instead of
%% reporting, and the later delivery is processed through the normal accept
%% path.
msg4_timeout_extends_while_msg1_pending(_Config) ->
    {Events, Started} = start_events(),
    ok = gen_event:add_handler(i2p_events, i2p_events_tests_collector, [self()]),
    try
        {BobLocal, _BobRIBlock} = bob_local(),
        BobHash = maps:get(hash, BobLocal),
        {ok, BobListener} =
            i2p_ssu2_listener:listen(<<"127.0.0.1">>, 0, BobLocal, self()),

        {AliceLocal, AliceRIBlock} = alice_local(),
        {ok, AliceListener} =
            i2p_ssu2_listener:listen(<<"127.0.0.1">>, 0, AliceLocal, self()),
        AlicePort = i2p_ssu2_listener:port(AliceListener),
        RemoteOpts =
            #{
                host => <<"127.0.0.1">>,
                port => i2p_ssu2_listener:port(BobListener),
                static_key => maps:get(static_pub, BobLocal),
                intro_key => maps:get(intro_key, BobLocal)
            },
        {ok, AlicePid, _} =
            i2p_ssu2_conn:connect(AliceLocal, RemoteOpts, AliceRIBlock, AliceListener, alice),
        unlink(AlicePid),

        BobPid =
            i2p_ct_helpers:wait_msg(
                fun
                    ({ssu2_ready, P, _Info, _RI}) when P =/= AlicePid -> {true, P};
                    (_) -> false
                end,
                ?DATA_WINDOW
            ),
        _ = sys:replace_state(BobPid, fun(S) ->
            Cfg = maps:get(config, S),
            S#{config => Cfg#{peer_test_coordinator => self()}}
        end),

        Ip = <<127, 0, 0, 1>>,
        ok = i2p_ssu2_conn:initiate_peertest(AlicePid, BobHash, AlicePort, Ip),

        {Nonce, TestPid} =
            i2p_ct_helpers:wait_msg(
                fun(_) ->
                    lists:foldl(
                        fun(P, Acc) ->
                            case Acc of
                                false ->
                                    S = sys:get_state(P),
                                    case maps:get(pending_test, S, undefined) of
                                        #{nonce := N} -> {true, {N, P}};
                                        _ -> false
                                    end;
                                _ ->
                                    Acc
                            end
                        end,
                        false,
                        [AlicePid, BobPid]
                    )
                end,
                ?DATA_WINDOW
            ),

        %% Congestion-delayed message 4: the delivery leg is still queued or
        %% unacked and the budget is exhausted — the deadline extends instead
        %% of reporting.
        _ = sys:replace_state(TestPid, fun(S) ->
            PT = maps:get(pending_test, S),
            FakeMsg1 = [{peertest, 1, 0, 0, <<0:256>>, 2, Nonce, 1, AlicePort, Ip, <<>>}],
            Q = queue:in(FakeMsg1, maps:get(send_queue, S, queue:new())),
            S#{
                send_queue => Q,
                pending_test => PT#{msg4_deadline => erlang:monotonic_time(millisecond) - 1}
            }
        end),
        TestPid ! {peertest_msg4_timeout, Nonce},
        timer:sleep(200),
        false = mailbox_has_peertest_result(),
        #{pending_test := PT1} = sys:get_state(TestPid),
        true = is_reference(maps:get(msg4_ref, PT1)),
        true = maps:get(msg4_deadline, PT1) > erlang:monotonic_time(millisecond),
        false = maps:get(seen4, PT1),

        %% Congestion clears: the delayed message 4 arrives and is processed
        %% through the normal accept path (seen4 set).
        Ts = erlang:system_time(second),
        Msg4 = {peertest, 4, 0, 0, <<0:256>>, 2, Nonce, Ts, AlicePort, Ip, <<>>},
        _ = sys:replace_state(TestPid, fun(S) ->
            i2p_ssu2_conn:handle_peertest([Msg4], S)
        end),
        timer:sleep(100),
        #{pending_test := PT2} = sys:get_state(TestPid),
        true = maps:get(seen4, PT2)
    after
        gen_event:delete_handler(i2p_events, i2p_events_tests_collector, []),
        case Started of
            true -> catch gen_server:stop(Events);
            false -> ok
        end
    end.

mailbox_has_peertest_result() ->
    {messages, Ms} = erlang:process_info(self(), messages),
    lists:any(
        fun
            ({peertest_result, _, _}) -> true;
            (_) -> false
        end,
        Ms
    ).

%% Bring up the `i2p_events` bus for a test that must observe emitted events,
%% tolerating a manager already started by another test in the same run.
%% Returns `{Pid, Started}` where `Started` is true only when this call created
%% the manager (and is therefore responsible for stopping it).
start_events() ->
    case whereis(i2p_events) of
        undefined ->
            {ok, Pid} = i2p_events:start_link(),
            erlang:unlink(Pid),
            {Pid, true};
        Pid ->
            {Pid, false}
    end.

%% ---------------------------------------------------------------------------
%% Fixtures
%% ---------------------------------------------------------------------------

alice_local() ->
    {APub, APriv} = i2p_crypto:x25519_keygen(),
    {SignPub, Seed} = i2p_crypto:ed25519_keygen(),
    IntroKey = crypto:strong_rand_bytes(32),
    Identity = i2p_keys:from_keys(APub, SignPub),
    Addr = i2p_router_info:ssu2_address(<<"127.0.0.1">>, 19150, APub, IntroKey),
    Opts = #{<<"netId">> => <<"2">>, <<"router.version">> => <<"0.9.74">>},
    RI = i2p_router_info:build(
        Identity,
        erlang:system_time(millisecond),
        [Addr],
        Opts,
        Seed
    ),
    ALocal = #{static_priv => APriv, static_pub => APub, intro_key => IntroKey},
    {ALocal#{sign_seed => Seed, sign_pub => SignPub}, maps:get(binary, RI)}.

%% A test peer with the full local map (static keys, signing keys, hash, RI)
%% plus its own intro key, as production `i2per_sup:ssu2_local/1` provides.
peer_local() ->
    {Pub, Priv} = i2p_crypto:x25519_keygen(),
    {SignPub, Seed} = i2p_crypto:ed25519_keygen(),
    IntroKey = crypto:strong_rand_bytes(32),
    Identity = i2p_keys:from_keys(Pub, SignPub),
    Addr = i2p_router_info:ssu2_address(<<"127.0.0.1">>, 19151, Pub, IntroKey),
    RI = i2p_router_info:build(
        Identity,
        erlang:system_time(millisecond),
        [Addr, i2p_router_info:ntcp2_address(<<"127.0.0.1">>, 9152, Pub, <<0:128>>)],
        #{<<"netId">> => <<"2">>, <<"router.version">> => <<"0.9.74">>},
        Seed
    ),
    #{
        static_priv => Priv,
        static_pub => Pub,
        intro_key => IntroKey,
        sign_seed => Seed,
        sign_pub => SignPub,
        hash => i2p_router_info:hash(RI),
        ri => RI
    }.

bob_local() ->
    #{ri := RI} = Local = peer_local(),
    {Local, maps:get(binary, RI)}.

%% Create a listener and a matching full local map whose advertised SSU2 port
%% equals the listener's real (kernel-assigned) port, so out-of-session
%% PeerTest messages addressed to the advertised RouterInfo address reach the
%% live socket. Returns `{Listener, Port, Local}`.
listen_full_local(Host) ->
    {Pub, Priv} = i2p_crypto:x25519_keygen(),
    {SignPub, Seed} = i2p_crypto:ed25519_keygen(),
    IntroKey = crypto:strong_rand_bytes(32),
    Base =
        #{
            static_priv => Priv,
            static_pub => Pub,
            intro_key => IntroKey,
            sign_seed => Seed,
            sign_pub => SignPub
        },
    {ok, Listener} = i2p_ssu2_listener:listen(Host, 0, Base, self()),
    Port = i2p_ssu2_listener:port(Listener),
    Identity = i2p_keys:from_keys(Pub, SignPub),
    Addr = i2p_router_info:ssu2_address(Host, Port, Pub, IntroKey),
    RI = i2p_router_info:build(
        Identity,
        erlang:system_time(millisecond),
        [Addr],
        #{<<"netId">> => <<"2">>, <<"router.version">> => <<"0.9.74">>},
        Seed
    ),
    Local =
        Base#{
            hash => i2p_router_info:hash(RI),
            ri => RI,
            ri_binary => maps:get(binary, RI)
        },
    {Listener, Port, Local}.

charlie_local() ->
    #{ri := RI} = Local = peer_local(),
    {Local, RI}.

%% The peer manager's view of Alice: her real local map, but with a RouterInfo
%% and `ssu2_addr` naming port 19150 rather than her listener. 19150 is outside
%% the ephemeral range, so it can never be the kernel-assigned port and the gap
%% against a real observation is guaranteed rather than hoped for. Same identity
%% and signing seed, so `i2p_router_info:hash/1` — SHA-256 of the identity — is
%% unchanged and the manager's `our_hash` still names this router.
%%
%% The session starts from the *unaltered* map: message 5 goes to the endpoint
%% Alice's RouterInfo advertises, so a stale address there as well would mean
%% Charlie's message 5 never arrives and no case could conclude `reachable`.
published_local(AliceLocal) ->
    #{ri := RealRI, sign_seed := Seed, static_pub := Pub, intro_key := Intro} = AliceLocal,
    StaleAddr = i2p_router_info:ssu2_address(<<"127.0.0.1">>, 19150, Pub, Intro),
    StaleRI = i2p_router_info:build(
        i2p_router_info:identity(RealRI),
        erlang:system_time(millisecond),
        [StaleAddr],
        #{<<"netId">> => <<"2">>, <<"router.version">> => <<"0.9.74">>},
        Seed
    ),
    true = i2p_router_info:hash(StaleRI) =:= i2p_router_info:hash(RealRI),
    AliceLocal#{
        ri => StaleRI,
        ri_binary => maps:get(binary, StaleRI),
        iv => crypto:strong_rand_bytes(16),
        port => 19150,
        ssu2_addr => StaleAddr,
        ssu2_family_host => <<"127.0.0.1">>
    }.

%% The SSU2 endpoint the peer manager publishes, read from the slot
%% `i2p_peer:endpoint_unchanged/3` compares an observation against:
%% `{ok, Host, Port}` with `Port` as an integer, or `undefined` when there is no
%% slot at all — a different answer from "published, and already correct", which
%% is what the publication cases have to tell apart.
published_ssu2_endpoint(Peer) ->
    #{local := Local} = sys:get_state(Peer),
    case maps:get(ssu2_addr, Local, undefined) of
        #{options := #{<<"host">> := Host, <<"port">> := Port}} ->
            {ok, Host, binary_to_integer(Port)};
        _ ->
            undefined
    end.

%% The same endpoint read from the RouterInfo itself — the artifact a floodfill
%% stores, and what the ticket asks to see updated. `error` (or a non-published
%% answer) when the RouterInfo carries no dialable SSU2 address, which is the
%% shape a rebuild under `ssu2 = no_udp` produces and the reason the publication
%% cases set `ssu2 = enable_udp` before rebuilding.
published_ri_endpoint(Peer) ->
    #{local := #{ri := RI}} = sys:get_state(Peer),
    case i2p_router_info:ssu2_address_options(RI) of
        {ok, #{published := true, host := Host, port := Port}} -> {ok, Host, Port};
        Other -> Other
    end.

%% The RouterInfo read back from the signed wire must use i2pd's published
%% address forms, not merely carry the right endpoint: NTCP2 cost 3 with no
%% `caps` option, SSU2 cost 8 (i2pd COST_SSU2_DIRECT) with caps `BC`.
assert_i2pd_published_form(Peer) ->
    #{local := #{ri := RI}} = sys:get_state(Peer),
    {ok, Decoded} = i2p_router_info:parse(i2p_router_info:to_binary(RI)),
    Addresses = i2p_router_info:addresses(Decoded),
    [NTCP2] = [A || A <- Addresses, maps:get(transport, A) =:= <<"NTCP2">>],
    3 = maps:get(cost, NTCP2),
    false = maps:is_key(<<"caps">>, maps:get(options, NTCP2)),
    [SSU2] = [A || A <- Addresses, maps:get(transport, A) =:= <<"SSU2">>],
    8 = maps:get(cost, SSU2),
    <<"BC">> = maps:get(<<"caps">>, maps:get(options, SSU2)),
    ok.

%% Like `peer_local/0`, but the published SSU2 address advertises `Port` —
%% so a selection fixture can point a candidate at a dead endpoint.
charlie_local_on(Port) ->
    {Pub, Priv} = i2p_crypto:x25519_keygen(),
    {SignPub, Seed} = i2p_crypto:ed25519_keygen(),
    IntroKey = crypto:strong_rand_bytes(32),
    Identity = i2p_keys:from_keys(Pub, SignPub),
    Addr = i2p_router_info:ssu2_address(<<"127.0.0.1">>, Port, Pub, IntroKey),
    RI = i2p_router_info:build(
        Identity,
        erlang:system_time(millisecond),
        [Addr],
        #{<<"netId">> => <<"2">>, <<"router.version">> => <<"0.9.74">>},
        Seed
    ),
    #{
        static_priv => Priv,
        static_pub => Pub,
        intro_key => IntroKey,
        sign_seed => Seed,
        sign_pub => SignPub,
        hash => i2p_router_info:hash(RI),
        ri => RI
    }.
