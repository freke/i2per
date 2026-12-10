%% SSU2 end-to-end session and data-path tests. Each case owns its process,
%% mailbox, application lifecycle, and network fixtures. Every wait drains
%% non-matching messages through `i2p_ct_helpers`.
%%
%% The suite covers session establishment, bidirectional I2NP delivery,
%% keepalive and idle handling, fragmentation, malformed-datagram tolerance,
%% and the data-phase congestion control driven by real ACK/NACK exchanges.
%% Deterministic handshake-recovery cases live in
%% `i2p_ssu2_handshake_SUITE`; they inject delayed and lost SessionCreated
%% replies and verify the public connection result without a test-level retry.

-module(i2p_ssu2_e2e_SUITE).

-include_lib("stdlib/include/assert.hrl").

-export([all/0, suite/0]).
-export([init_per_testcase/2, end_per_testcase/2]).
-export([
    full_handshake_and_data/1,
    transport_bytes_are_counted/1,
    failed_send_is_recorded/1,
    loopback_listener_warns_when_live/1,
    keepalive_roundtrip/1,
    idle_reaps_silent_session/1,
    large_fragmented_message_reassembled/1,
    garbage_datagram_survives/1,
    receive_window_does_not_grow_with_traffic/1,
    established_session_retains_no_identity_material/1,
    ack_drives_rtt_and_window/1,
    nack_halves_window_and_retransmits/1
]).

-define(APP, i2per).
-define(DATA_WINDOW, 15000).
%% The session's ACK range budget, which is also the bound on its receive
%% window. Mirrored rather than read from `i2p_ssu2_conn` so that the assertion
%% is against the documented bound rather than against whatever the module
%% under test currently believes. See #7GP4A4K.
-define(MAX_ACK_RANGES, 20).
%% The deepest packet number an ACK block can name: `acnt` carries at most 255
%% consecutive, and each of the range pairs two more bytes of at most 255. This
%% is the format's arithmetic, not a measured figure, and it is what the receive
%% window is allowed to retain.
-define(ACK_REACH, 255 + ?MAX_ACK_RANGES * 2 * 255).
%% The receive window case pushes 20,000 real datagrams through a live session,
%% each one encrypted and each answered. A hang guard rather than a
%% synchronisation -- the barrier is the messages themselves -- so it is set well
%% above what the run needs even with the whole suite competing for the CPU.
-define(TRAFFIC_WINDOW, 120000).
%% How many packets are queued before the owner drains the far end. Small enough
%% that the listener's socket does not overflow, large enough that the drain is
%% not the whole cost of the run.
-define(TRAFFIC_CHUNK, 200).

suite() ->
    [{timetrap, 30000}].

all() ->
    [
        full_handshake_and_data,
        transport_bytes_are_counted,
        failed_send_is_recorded,
        loopback_listener_warns_when_live,
        keepalive_roundtrip,
        idle_reaps_silent_session,
        large_fragmented_message_reassembled,
        garbage_datagram_survives,
        receive_window_does_not_grow_with_traffic,
        established_session_retains_no_identity_material,
        ack_drives_rtt_and_window,
        nack_halves_window_and_retransmits
    ].

%% ---------------------------------------------------------------------------
%% Per-case lifecycle: env must be set before the app (and its SSU2 sup) come
%% up; app stop tears down the SSU2 session/listener tree (all `temporary`
%% children of i2p_ssu2_sup), so nothing leaks into the next testcase.
%% ---------------------------------------------------------------------------

init_per_testcase(full_handshake_and_data, Config) ->
    start_app(Config, 30000);
init_per_testcase(keepalive_roundtrip, Config) ->
    ok = application:set_env(?APP, keepalive_interval_ms, 300),
    ok = application:set_env(?APP, idle_timeout_ms, 60000),
    start_app(Config, 30000);
init_per_testcase(idle_reaps_silent_session, Config) ->
    ok = application:set_env(?APP, idle_timeout_ms, 1000),
    ok = application:set_env(?APP, keepalive_interval_ms, 60000),
    start_app(Config, 30000);
init_per_testcase(transport_bytes_are_counted, Config) ->
    %% No interval needs pinning here, and that is the point of the case's shape:
    %% it stands up a listener with **no sessions on it**, so there are no
    %% keepalives, no acknowledgements and no path probes to interleave — the only
    %% datagrams that exist are the ones this case sends. The earlier version of
    %% this case used a live peer pair, where all three could, which is what made
    %% its assertions a hope rather than a synchronisation.
    start_app(Config, 30000);
init_per_testcase(failed_send_is_recorded, Config) ->
    start_app(Config, 30000);
init_per_testcase(loopback_listener_warns_when_live, Config) ->
    %% The app comes up first with `live_network` at its default, so nothing in
    %% the tree reaches for the network. The case then sets the flag itself and
    %% binds a listener directly; the warning under test is that listener's.
    start_app(Config, 30000);
init_per_testcase(large_fragmented_message_reassembled, Config) ->
    start_app(Config, 30000);
init_per_testcase(established_session_retains_no_identity_material, Config) ->
    %% Nothing here needs a timer pinned beyond the handshake: the case reads the
    %% two sessions' own state and asserts on it, so nothing has to stay up and
    %% nothing has to finish.
    start_app(Config, 30000);
init_per_testcase(garbage_datagram_survives, Config) ->
    start_app(Config, 30000);
init_per_testcase(ack_drives_rtt_and_window, Config) ->
    start_app(Config, 30000);
init_per_testcase(nack_halves_window_and_retransmits, Config) ->
    start_app(Config, 30000);
init_per_testcase(receive_window_does_not_grow_with_traffic, Config) ->
    %% No keepalive, no idle reap, and a long loss-recovery period: this case is
    %% about the receive window, and a session that ends early -- or a resend
    %% timer firing mid-run -- would stop the traffic that exercises it.
    ok = application:set_env(?APP, keepalive_interval_ms, 600000),
    ok = application:set_env(?APP, idle_timeout_ms, 600000),
    ok = application:set_env(?APP, data_resend_ms, 600000),
    %% **No frame capture**, unlike every other case here. It logs a line per
    %% packet on both sessions, and this case pushes tens of thousands of them:
    %% the trace itself would dominate the runtime and fill the log with more
    %% than a hundred thousand lines. Nothing in this case reads the trace.
    {ok, _} = application:ensure_all_started(?APP),
    [{timetrap, 60000} | Config].

start_app(Config, Timetrap) ->
    i2p_ct_helpers:start_ssu2_trace(),
    {ok, _} = application:ensure_all_started(?APP),
    [{timetrap, Timetrap} | Config].

end_per_testcase(keepalive_roundtrip, _Config) ->
    teardown();
end_per_testcase(idle_reaps_silent_session, _Config) ->
    teardown();
end_per_testcase(receive_window_does_not_grow_with_traffic, _Config) ->
    %% No trace was started for this case, so none is stopped here -- and the
    %% env it set is unset, because `application:stop/1` does not clear it and
    %% the next case would inherit a 10-minute keepalive.
    ok = application:unset_env(?APP, keepalive_interval_ms),
    ok = application:unset_env(?APP, idle_timeout_ms),
    ok = application:unset_env(?APP, data_resend_ms),
    application:stop(?APP),
    ok;
end_per_testcase(_Case, _Config) ->
    application:stop(?APP),
    i2p_ct_helpers:stop_ssu2_trace(),
    ok.

teardown() ->
    ok = application:unset_env(?APP, keepalive_interval_ms),
    ok = application:unset_env(?APP, idle_timeout_ms),
    application:stop(?APP),
    i2p_ct_helpers:stop_ssu2_trace(),
    ok.

%% ---------------------------------------------------------------------------
%% Session + data path
%% ---------------------------------------------------------------------------

%% Full loopback handshake (Retry token grant, SessionConfirmed RouterInfo
%% validation, Bob's ACK of packet zero) then data both directions and a clean
%% termination observed at the peer.
full_handshake_and_data(_Config) ->
    {APid, BPid} = establish_pair(),
    MsgBody = <<"hello over ssu2">>,
    i2p_ssu2_conn:send_i2np(APid, 6, 4242, MsgBody),
    ok = wait_i2np(BPid, 4242, MsgBody),
    Reply = <<"reply from bob">>,
    i2p_ssu2_conn:send_i2np(BPid, 6, 4243, Reply),
    ok = wait_i2np(APid, 4243, Reply),
    i2p_ssu2_conn:terminate_session(APid, 0),
    ok = wait_closed(BPid, 0).

%% Bytes counted at the SSU2 transport boundary.
%%
%% The listener owns the socket and every outbound datagram funnels through
%% `m:i2p_ssu2_listener:send/3` — data, keepalives, the handshake resend and the
%% data-phase `resend_unacked` alike — so that is the one place a byte can be
%% charged once.
%%
%% **Why this case stands up its own listener with no sessions on it.** An earlier
%% version of it ran against a live peer pair and compared the inbound and
%% outbound totals for equality. That is not a synchronisation, it is a hope: SSU2
%% interleaves acknowledgements and path probes with data, so two router-wide
%% readings a few milliseconds apart differ by whatever control traffic landed in
%% between. It passed when the suite ran alone and failed in the full gate, and I
%% "fixed" it by widening the assertion to a tolerance. That was the wrong repair —
%% a tolerance is a flake with extra steps, and it stops the test from being able to
%% fail.
%%
%% A session-less listener has no peer, so no control traffic exists to intrude. And
%% each measurement is taken against a datagram the test is *holding*, which makes
%% it a barrier rather than a poll:
%%
%%   - **inbound**: the charge happens before the datagram is classified, and an
%%     out-of-session PeerTest is answered. Receiving that answer proves the charge
%%     already happened, so the inbound total can be compared for exact equality
%%     against the size of the packet that was sent.
%%   - **outbound**: the charge happens before `gen_udp:send/4`, so the reply
%%     arriving on the test's own socket proves that charge happened too, and the
%%     outbound total equals the size of the reply that arrived.
%%
%% Both directions are therefore exact equalities against bytes the test can name,
%% with no window, no deadline and no tolerance.
transport_bytes_are_counted(_Config) ->
    %% One keypair, bound once. The Charlie responder signs its reply with
    %% `static_priv`, so a pub and priv drawn from two separate generations would
    %% make the reply unverifiable and the case would pass for the wrong reason.
    {CPub, CPriv} = i2p_crypto:x25519_keygen(),
    Bik = crypto:strong_rand_bytes(32),
    CharlieLocal = #{static_priv => CPriv, static_pub => CPub, intro_key => Bik},
    {ok, Listener} = i2p_ssu2_listener:listen(<<"127.0.0.1">>, 0, CharlieLocal, self()),
    Port = i2p_ssu2_listener:port(Listener),
    {ok, Sock} = gen_udp:open(0, [binary, {active, true}]),
    try
        #{ssu2_bytes_in := In0, ssu2_bytes_out := Out0} = i2p_counters:snapshot(),

        %% An out-of-session PeerTest, which a session-less listener answers.
        %% Receiving the answer is the barrier for both charges.
        Packet = peertest_packet(Bik, 16#12345678, 4567),
        ok = gen_udp:send(Sock, {127, 0, 0, 1}, Port, Packet),
        Reply = await_datagram(Sock),
        true = (byte_size(Packet) =:= ssu2_bytes_in() - In0),
        true = (byte_size(Reply) =:= ssu2_bytes_out() - Out0),
        %% An answer really was produced, or the barrier is not a barrier.
        true = (byte_size(Reply) > 0),
        %% A packet of tens of bytes charged as its exact length is already more
        %% than a per-datagram counter would produce, and the 700-byte payload
        %% below is a second, very different size measured the same way. Together
        %% they are what separates byte-counting from message-counting — no
        %% tolerance and no second round trip needed.

        %% And an outbound datagram of a size this test chose, sent straight
        %% through the funnel, is charged exactly its own length.
        Out1 = Out0 + byte_size(Reply),
        Payload = crypto:strong_rand_bytes(700),
        %% The endpoint is a two-tuple `{IP, Port}`. `i2p_ssu2_listener:send/3`
        %% matches `{_IP, _Port}`, and an Erlang tuple pattern matches exact
        %% arity — so the five-element `{127,0,0,1,Port}` form that `gen_udp:send/4`
        %% wants raises `function_clause` here. Easy to get wrong, and the failure
        %% names the wrong function.
        ok = i2p_ssu2_listener:send(Listener, Payload, {{127, 0, 0, 1}, my_port(Sock)}),
        true = (Payload =:= await_datagram(Sock)),
        true = (byte_size(Payload) =:= ssu2_bytes_out() - Out1)
    after
        ok = gen_udp:close(Sock),
        ok = i2p_ssu2_listener:stop(Listener)
    end.

%% A send the socket refuses is recorded rather than discarded.
%%
%% Port 0 is not a legal destination, so `gen_udp:send/4` answers `{error,
%% einval}` deterministically — this is a failure the test controls rather than
%% one it hopes for. The counter is the total, and the warning is the only place
%% the endpoint and the reason survive, which is what turns a loopback-bound
%% listener's silent timeout into something an operator can act on (#G6VD536).
failed_send_is_recorded(_Config) ->
    {CPub, CPriv} = i2p_crypto:x25519_keygen(),
    Bik = crypto:strong_rand_bytes(32),
    CharlieLocal = #{static_priv => CPriv, static_pub => CPub, intro_key => Bik},
    {ok, Listener} = i2p_ssu2_listener:listen(<<"127.0.0.1">>, 0, CharlieLocal, self()),
    Endpoint = {{127, 0, 0, 1}, 0},
    try
        #{ssu2_send_errors := Before} = i2p_counters:snapshot(),
        Lines = i2p_ct_helpers:log_lines_from(fun() ->
            ok = i2p_ssu2_listener:send(Listener, <<"refused">>, Endpoint),
            %% A synchronous call after the cast is the barrier that the send
            %% path ran; the collector's own barrier then covers its line.
            _ = i2p_ssu2_listener:port(Listener),
            ok
        end),
        #{ssu2_send_errors := After} = i2p_counters:snapshot(),
        ?assertEqual(Before + 1, After),
        [Line] = [L || L <- Lines, string:find(L, "SSU2 send failed") =/= nomatch],
        ?assertNotEqual(nomatch, string:find(Line, "reason=einval")),
        ?assertNotEqual(nomatch, string:find(Line, "endpoint={{127,0,0,1},0}"))
    after
        ok = i2p_ssu2_listener:stop(Listener)
    end.

%% The boot half of #G6VD536. A live router whose listener is bound to loopback
%% would spend every outbound handshake retrying into a kernel refusal, and each
%% of those exits as the same timeout a dead peer produces. The listener names
%% the real cause once, when it binds, so an operator can fix the configuration
%% before the first timeout rather than after a burst of them.
loopback_listener_warns_when_live(_Config) ->
    {CPub, CPriv} = i2p_crypto:x25519_keygen(),
    Bik = crypto:strong_rand_bytes(32),
    Local = #{static_priv => CPriv, static_pub => CPub, intro_key => Bik},
    ok = application:set_env(?APP, live_network, true),
    try
        Lines = i2p_ct_helpers:log_lines_from(fun() ->
            {ok, Listener} = i2p_ssu2_listener:listen(<<"127.0.0.1">>, 0, Local, self()),
            i2p_ssu2_listener:stop(Listener),
            ok
        end),
        [Line] = [
            L
         || L <- Lines, string:find(L, "SSU2 listener bound to loopback") =/= nomatch
        ],
        ?assertNotEqual(nomatch, string:find(Line, "{127,0,0,1}"))
    after
        application:unset_env(?APP, live_network)
    end.

%% A well-formed out-of-session PeerTest, which a session-less listener answers
%% with a Charlie reply. Shaped exactly as `i2p_ssu2_peertest_SUITE` builds it.
peertest_packet(Bik, Nonce, PeerPort) ->
    peertest_packet(Bik, Nonce, PeerPort, <<>>).

peertest_packet(Bik, Nonce, PeerPort, RouterHash) ->
    Block =
        i2p_peertest:block(
            6, 0, 0, RouterHash, 2, Nonce, 1_700_000_000, PeerPort, <<127, 0, 0, 1>>, <<>>
        ),
    {ok, Packet} =
        i2p_ssu2:encode_peertest(
            Bik,
            0,
            i2p_peertest:src_conn_id(Nonce),
            i2p_peertest:dst_conn_id(Nonce),
            [Block]
        ),
    Packet.

%% The test's own socket: a receive is the proof the listener has finished with
%% the datagram, so no deadline is needed to say "it has been processed".
await_datagram(Sock) ->
    receive
        {udp, S, _IP, _Port, Datagram} when S =:= Sock ->
            Datagram
    end.

my_port(Sock) ->
    {ok, Port} = inet:port(Sock),
    Port.

ssu2_bytes_in() ->
    maps:get(ssu2_bytes_in, i2p_counters:snapshot()).

ssu2_bytes_out() ->
    maps:get(ssu2_bytes_out, i2p_counters:snapshot()).

%% Data-phase keepalive: with a short keepalive interval the session sends a
%% path_challenge (type 18) probe and the peer echoes it as a path_response
%% (type 19). The exchange runs inside the sessions — `handle_keepalive/2` in
%% `m:i2p_ssu2_conn` answers the probe and the echo is a liveness signal —
%% and is not forwarded to the owner (`forward_block/2` excludes it, and
%% `i2p_peer_blocks_SUITE` pins that), so the observable here is the cadence
%% keeping the established pair up: both sessions still alive after several
%% intervals at the case's 300 ms cadence.
keepalive_roundtrip(_Config) ->
    {APid, BPid} = establish_pair(),
    timer:sleep(1000),
    true = is_process_alive(APid),
    true = is_process_alive(BPid).

%% Idle reap: with a short idle timeout and keepalive far away, a quiet
%% established session reaps itself — both ends exit `{idle_timeout,
%% no_activity}`.
idle_reaps_silent_session(_Config) ->
    {APid, BPid} = establish_pair(),
    expect_idle_exit([APid, BPid]).

%% A large I2NP message exceeds the per-packet budget and is fragmented across
%% several Data packets; the peer reassembles the exact body.
large_fragmented_message_reassembled(_Config) ->
    {APid, BPid} = establish_pair(),
    BigBody = crypto:strong_rand_bytes(6000),
    MsgId = 9000,
    i2p_ssu2_conn:send_i2np(APid, 6, MsgId, BigBody),
    ok = wait_i2np(BPid, MsgId, BigBody).

%% A random (non-session) datagram reaching the listener must never kill it:
%% the listener survives garbage and still answers.
garbage_datagram_survives(_Config) ->
    {_BPub, BPriv} = i2p_crypto:x25519_keygen(),
    Local =
        #{
            static_priv => BPriv,
            static_pub => crypto:strong_rand_bytes(32),
            intro_key => crypto:strong_rand_bytes(32)
        },
    {ok, Listener} = i2p_ssu2_listener:listen(<<"127.0.0.1">>, 0, Local, self()),
    Port = i2p_ssu2_listener:port(Listener),
    {ok, Sock} = gen_udp:open(0, [binary]),
    ok =
        gen_udp:send(
            Sock,
            {127, 0, 0, 1},
            Port,
            crypto:strong_rand_bytes(120)
        ),
    ok = gen_udp:send(Sock, {127, 0, 0, 1}, Port, <<1, 2, 3>>),
    Port = i2p_ssu2_listener:port(Listener),
    gen_udp:close(Sock),
    ok.

%% The receive window does not grow with traffic (#7GP4A4K).
%%
%% This is the live half of a pair whose unit half is
%% `m:i2p_ssu2_recv_tests`, and it exists because the unit test can only see the
%% window term in isolation. Here a **real session process** receives tens of
%% thousands of real packets over loopback, and the window is read back out of
%% the live process afterwards. The old structure held one entry per packet for
%% the life of the session, so this is the case that could not have existed
%% before.
%%
%% **The subject is the receiving session.** The receiver's window is what is on
%% trial, and it sends nothing but ACK-only packets, which are never tracked --
%% so its `out_pkts` is empty and its `reassembly` never fills (the messages are
%% 8 bytes, far below the fragment threshold). The *sender* is the opposite:
%% its `out_pkts` holds every unacknowledged packet, so measuring it would
%% report the resend map rather than the window, and would make any comparison a
%% race.
%%
%% **Each round gets its own pair.** Reusing one session would carry the first
%% round's state into the second, and the sender's queue would still be draining
%% when the second round began.
%%
%% **What is asserted is the ceiling, not equality between the two rounds.** The
%% first round leaves the window not yet full (2,001 numbers after 2,000
%% packets) and the second leaves it full at exactly the reach (10,456 after
%% 20,000), so the two readings are *supposed* to differ: the window fills and
%% then stops. Comparing them for equality would assert that it never fills,
%% which is not the claim and would be false. The claim is that ten times the
%% traffic does not cost ten times the memory -- which the ceiling states as a
%% number, and the old structure could not have met it at any scale.
%%
%% **The retained packet count, and not the process's heap.** An earlier version
%% compared the session's total heap and flaked at 8,864 / 13,824 / 13,888 words
%% while the window sat unchanged in every run; the difference was `remote_ri`,
%% a RouterInfo a handshake leaves resident, and what the collector happened to
%% be holding. Comparing two such readings is a tolerance, and a tolerance is a
%% flake that has given up the ability to fail. The heap is still bounded below,
%% but by a stated ceiling rather than by comparison -- so it can catch a
%% regression without being able to fail spuriously.
%%
%% The range count is asserted against the **structural bound** rather than
%% against exactly one. UDP drops datagrams under this much load, and a real gap
%% is a real range; demanding a perfect stream would be asserting the network
%% rather than the code.
receive_window_does_not_grow_with_traffic(_Config) ->
    {Short, ShortHeap} = drive_traffic(2000),
    {Long, LongHeap} = drive_traffic(20000),
    ct:pal("window ~p -> ~p; receiver heap ~p -> ~p words", [
        Short, Long, ShortHeap, LongHeap
    ]),
    true = maps:get(ranges, Long) =< ?MAX_ACK_RANGES + 1,
    Retained = maps:get(packets, Long),
    true = Retained =< ?ACK_REACH + 1,
    %% The old structure would have retained all 20,000. The floor is the point
    %% as much as the ceiling: the window is not empty, and not so full that it
    %% has stopped remembering anything.
    true = Retained > 2000,
    %% And a ceiling on the process itself, stated as a number rather than
    %% measured against the session. The old representation held 20,000 packet
    %% numbers in a flat list, and packet numbers here are boxed bignums rather
    %% than immediates, so each cost a cons cell (2 words) plus its box (2
    %% words): 80,000 words, before anything else the session holds. The
    %% session's own steady-state cost is under 9,000, so this sits an order of
    %% magnitude below what the old code could not avoid and an order of
    %% magnitude above the real figure -- a bound rather than a fit to the
    %% measurement.
    OldFlatListWords = 20000 * 4,
    true = LongHeap < OldFlatListWords div 2.

%% ---------------------------------------------------------------------------
%% What a data-phase session retains (#ER0J6KM)
%% ---------------------------------------------------------------------------

%% **A steady-state session holds no identity material, and the set of things it
%% keeps is written out literally rather than measured.**
%%
%% The first version of this ticket dropped the RouterInfo and the static keys
%% from an established session's retained config, and asserted nothing. That is
%% how it shipped a regression: `peer_hash/1` still read `remote_ri`, so the
%% cleared field silently became a zeroed hash and every Charlie in-session
%% peer-test reply went out signed over `<<0:256>>`. The reply was still sent,
%% still well-formed, and still arrived at the peer -- it just failed
%% verification there. `i2p_ssu2_peertest_SUITE` caught it; nothing in the eunit
%% layer did, and the eunit layer is what the ticket's own acceptance criteria
%% pointed at. This case is the assertion that was missing.
%%
%% The claim is stated as an exact key set rather than as a heap size, because a
%% size cannot name what went wrong: `local` carries exactly two keys now, and a
%% third -- a RouterInfo, a hash, a seed that need not be kept -- fails here by
%% name instead of becoming per-session retained state that scales with the cap.
established_session_retains_no_identity_material(_Config) ->
    {APid, BPid, AliceRI, ASeed, BSeed} = establish_pair_with_ri(),
    AState = sys:get_state(APid),
    BState = sys:get_state(BPid),

    %% Both sides, because the two reach establishment differently: Alice
    %% learns nothing about Bob's identity in the handshake, Bob decodes
    %% Alice's RouterInfo out of SessionConfirmed.
    lists:foreach(
        fun(State) ->
            Local = maps:get(local, maps:get(config, State)),
            [intro_key, sign_seed] = lists:sort(maps:keys(Local))
        end,
        [AState, BState]
    ),

    %% **The key set is a floor, not the claim -- so the values are asserted
    %% too.** `sign_seed` is retained because the in-session peer-test roles
    %% sign with it, and a session holding the wrong seed produces signatures
    %% that fail at the peer rather than at anything local. Checking that the
    %% key *exists* would pass against `sign_seed => undefined`, which is what
    %% this fixture used to yield for Bob.
    ALocal = maps:get(local, maps:get(config, AState)),
    BLocal = maps:get(local, maps:get(config, BState)),
    true = (ASeed =:= maps:get(sign_seed, ALocal)),
    true = (BSeed =:= maps:get(sign_seed, BLocal)),
    %% And neither side kept the static keypair, which is the rest of what
    %% `local_keys()` carries and the rest of what the data phase cannot use.
    lists:foreach(
        fun(Local) ->
            [] = [K || K <- [static_priv, static_pub, sign_pub, hash, ri], maps:is_key(K, Local)]
        end,
        [ALocal, BLocal]
    ),

    %% **The peer's RouterInfo is not retained.** Bob's `remote_ri` is Alice's
    %% RouterInfo -- the 1,464-byte term the ticket was about -- and Alice's
    %% never had one. Asserted on both so the field cannot come back on either
    %% path. `maps:get/3`'s default is the point: what is claimed is that no
    %% RouterInfo is held, and both an explicit `undefined` and an absent key
    %% satisfy that. Asserting the key is *gone* instead would pin the
    %% implementation to how the transition happens to spell it, and would fail
    %% on a correct fix that clears by assignment.
    lists:foreach(
        fun(State) -> undefined = maps:get(remote_ri, State, undefined) end,
        [AState, BState]
    ),

    %% **Nor is our own encoded RouterInfo.** `config.ri_block` is the block we
    %% put in our SessionConfirmed -- the same 1.4 KB, retained as our own
    %% rather than the peer's. It is read exactly once, by `maybe_created/2`,
    %% and this is the assertion that it stays read exactly once.
    lists:foreach(
        fun(State) -> undefined = maps:get(ri_block, maps:get(config, State), undefined) end,
        [AState, BState]
    ),

    %% **What the Charlie role needs is derived, and the derivation is
    %% asserted against the real identity.** `charlie_reply/6` signs the
    %% message-3 block over the tested peer's identity hash, so the 32-byte hash
    %% is the one thing from that RouterInfo a data-phase session genuinely
    %% still needs. Deriving it once at establishment is what keeps the
    %% RouterInfo droppable; this assertion is what stops the hash being dropped
    %% along with it, which is the regression above.
    {ok, #{identity := AliceIdentity}} = i2p_router_info:decode(AliceRI),
    AliceHash = i2p_keys:hash(AliceIdentity),

    %% **What the Charlie path actually reads, from the established state.**
    %% This is the assertion the regression needed and did not have. Retaining
    %% the correct hash as a field is not the claim -- the claim is that the
    %% signature over it is right, and the signature is produced by a function
    %% that runs *after* establishment, when `remote_ri` is already cleared. A
    %% test that stopped at the stored field passed against the broken code,
    %% because the field was written correctly and then ignored.
    true = (AliceHash =:= i2p_ssu2_conn:peer_hash(BState)),

    %% **The introduction key is promoted out of the nested config.** The
    %% steady-state data path reads it once per inbound datagram on four paths,
    %% and this is the field that removed a three-level descent from each of
    %% them. Asserted against the retained `local` map it was derived from, so a
    %% top-level field that disagreed with `config/local` fails here rather than
    %% decrypting nothing correctly.
    true = (maps:get(intro_key, BLocal) =:= maps:get(intro_key, BState)).

%% ---------------------------------------------------------------------------
%% Congestion control and RTT from a real ACK exchange (#JHAWFPA)
%% ---------------------------------------------------------------------------
%%
%% `m:i2p_ssu2_cc_tests` proves the window arithmetic as pure functions, and
%% `m:i2p_ssu2_cc_SUITE` proves the supervisor's aggregation. Neither can see
%% the wiring in `f:i2p_ssu2_conn:process_ack/2`: that a real ACK from the peer
%% actually reaches `update_rtt/3`, `apply_cc_ack/2` and `on_cc_loss/1`. These
%% two cases drive that path over loopback with two live sessions.

%% A genuine ACK from the peer seeds the RTT estimator and grows the window.
%%
%% The state read at establishment is asserted to have `rtt_initialized =>
%% false`: establishment resets the estimator and the retransmission map, so
%% any sample seen afterwards can only have come from data this case sent. The
%% `ssthresh` equality is what attributes the growth to the ACK path rather
%% than to loss recovery -- a NACK pairs the halving with `ssthresh` moving to
%% the new window, and asserting only "the window changed" would pass on a
%% build that treated every ACK as a loss.
ack_drives_rtt_and_window(_Config) ->
    {APid, BPid} = establish_pair(),
    #{cwnd := Cwnd0, ssthresh := Ssthresh0, rtt_initialized := false} =
        sys:get_state(APid),
    Body = crypto:strong_rand_bytes(4000),
    MsgId = 7001,
    i2p_ssu2_conn:send_i2np(APid, 6, MsgId, Body),
    ok = wait_i2np(BPid, MsgId, Body),
    #{
        cwnd := Cwnd1,
        ssthresh := Ssthresh1,
        rtt_initialized := true,
        srtt_ms := Srtt,
        rttvar_ms := Rttvar
    } =
        wait_session(
            APid,
            fun(S) ->
                maps:get(rtt_initialized, S, false) andalso maps:get(cwnd, S, 0) > Cwnd0
            end
        ),
    true = Cwnd1 > Cwnd0,
    %% Slow start: the growth is acknowledgements, not a congestion response.
    true = Ssthresh1 =:= Ssthresh0,
    true = Srtt > 0,
    true = Rttvar >= 1.

%% A NACK halves the window, pins `ssthresh` to it, and retransmits the named
%% packet under a fresh number -- all through the live session's inbound path.
%%
%% **Why the NACK is injected rather than waited for.** A NACK is produced by a
%% gap in the peer's receive window, and a gap needs a datagram to be lost. A
%% loopback UDP drop is not something a test can cause deterministically, so
%% waiting for a real one would make this a flake or a hope. What is under test
%% here is Alice's handling of the block (the `process_ack/2` wiring), not
%% Bob's decision to send it -- that is `m:i2p_ssu2_recv`'s range walk, covered
%% by `m:i2p_ssu2_recv_tests`. So the block is sealed and sent from Bob's own
%% live state, and everything after it is the real path: the datagram crosses
%% loopback, Alice decodes it, and `handle_ack/2` runs.
%%
%% **Bob is suspended** so he cannot acknowledge the data before the NACK
%% names it; without that the target packet is gone from `out_pkts` by the time
%% the NACK arrives and the loss branch never runs. The crafted packet reuses
%% Bob's next packet number, which after resume is reused for his real ACK and
%% discarded by Alice as a duplicate -- harmless, because his following ACK
%% covers both numbers from the receive window.
nack_halves_window_and_retransmits(_Config) ->
    {APid, BPid} = establish_pair(),
    B0 = sys:get_state(BPid),
    ok = sys:suspend(BPid),
    Body = <<"cc-nack">>,
    MsgId = 7002,
    try
        i2p_ssu2_conn:send_i2np(APid, 6, MsgId, Body),
        #{out_pkts := Out0, cwnd := Cwnd0} =
            wait_session(APid, fun(S) -> map_size(maps:get(out_pkts, S, #{})) > 0 end),
        [N] = maps:keys(Out0),
        %% NACK N: AckThrough = N + 1 with no consecutive ACK below it, so the
        %% first range is one NACK and nothing else.
        Ack = {ack, N + 1, 0, [{1, 0}]},
        %% The snapshot is Bob's established state, but the send runs in this
        %% process: a live resend-timer ref would cancel Bob's own timer, and a
        %% non-empty queue would drain into this mailbox. Bob cannot have
        %% either here (ACK-only packets are not tracked), so both are
        %% neutralised rather than trusted.
        _ = i2p_ssu2_conn:send_packet(
            [Ack],
            B0#{data_resend_ref => undefined, send_queue => queue:new()},
            false
        ),
        #{cwnd := Cwnd1, ssthresh := Ssthresh1, out_pkts := Out1} =
            wait_session(APid, fun(S) -> maps:get(cwnd, S, 0) < Cwnd0 end),
        Expected = max(i2p_ssu2_conn:mtu(), Cwnd0 div 2),
        true = Cwnd1 =:= Expected,
        true = Ssthresh1 =:= Expected,
        %% The NACKed entry left the map and its blocks went out again under a
        %% new number, which is the retransmission half of the same branch.
        false = maps:is_key(N, Out1),
        true = map_size(Out1) >= 1
    after
        ok = sys:resume(BPid)
    end,
    ok = wait_i2np(BPid, MsgId, Body).

%% ---------------------------------------------------------------------------
%% Helpers
%% ---------------------------------------------------------------------------

%% Poll a live session's state until `Pred` holds, and return the state that
%% satisfied it. `sys:get_state/1` is a synchronous call into the process, so
%% each reading is a state the session has already reached; the sleep only
%% paces the retries. A deadline rather than an unbounded loop, so a wiring
%% regression fails as a timeout instead of a hang.
wait_session(Pid, Pred) ->
    wait_session(Pid, Pred, erlang:monotonic_time(millisecond) + ?DATA_WINDOW).

wait_session(Pid, Pred, Deadline) ->
    State = sys:get_state(Pid),
    case Pred(State) of
        true ->
            State;
        false ->
            case erlang:monotonic_time(millisecond) >= Deadline of
                true ->
                    erlang:error({session_state_timeout, Pid});
                false ->
                    timer:sleep(10),
                    wait_session(Pid, Pred, Deadline)
            end
    end.

%% Stand up a pair, push `N` messages one way, and return the receiving
%% session's live heap and window size once the whole run has been processed.
%%
%% **Sent in chunks, with the receiver drained between them.** This is
%% backpressure rather than bookkeeping: the owner of both sessions is this
%% process, so while it is queueing sends it is not receiving, and a burst large
%% enough to overflow the listener's socket is dropped by the kernel and never
%% recovered -- the resend timer is deliberately parked for this case, so a lost
%% datagram would simply never arrive and the wait would never finish. Draining a
%% chunk before sending the next keeps both queues bounded, and it is still a
%% barrier rather than a sleep: the receiver forwards only after decrypting,
%% numbering and folding a packet into its window, so a drained chunk is a
%% processed chunk.
drive_traffic(N) ->
    {Sender, Receiver} = establish_pair(),
    lists:foreach(
        fun(Chunk) ->
            lists:foreach(
                fun(I) -> i2p_ssu2_conn:send_i2np(Sender, 6, I, <<"traffic">>) end,
                Chunk
            ),
            ok = wait_for_received(Receiver, length(Chunk))
        end,
        chunks(lists:seq(1, N), ?TRAFFIC_CHUNK)
    ),
    drain(Receiver),
    #{seen_in := Window} = sys:get_state(Receiver),
    Reading = {
        #{
            ranges => i2p_ssu2_recv:range_count(Window),
            packets => length(i2p_ssu2_recv:to_list(Window))
        },
        live_heap(Receiver)
    },
    true = is_process_alive(Sender),
    true = is_process_alive(Receiver),
    %% Tear the two sessions down here, while the case still owns them. Left to
    %% `end_per_testcase`, `application:stop/1` walks a sup tree that is still
    %% holding 20,000 in-flight datagrams and takes minutes; an explicit close
    %% makes the teardown as cheap as the rest of the case.
    i2p_ssu2_conn:terminate_session(Sender, 0),
    i2p_ssu2_conn:terminate_session(Receiver, 0),
    Reading.

chunks([], _Size) ->
    [];
chunks(List, Size) ->
    {Chunk, Rest} = lists:split(min(Size, length(List)), List),
    [Chunk | chunks(Rest, Size)].

wait_for_received(_To, 0) ->
    ok;
wait_for_received(To, N) ->
    receive
        {ssu2_data, To, _Blocks} -> wait_for_received(To, N - 1)
    after ?TRAFFIC_WINDOW ->
        erlang:error({traffic_incomplete, N})
    end.

%% The session's live heap in words, after a full collection so the reading is
%% the data it holds rather than whatever the collector has not swept.
live_heap(Pid) ->
    erlang:garbage_collect(Pid),
    {memory, Words} = process_info(Pid, memory),
    Words.

%% Read the session's own view of itself. `sys:get_state/1` is a synchronous
%% call into the process, so what comes back is a state it has already reached.
%% These are the receive window's own figures -- the structure the ticket bounds,
%% which do not move with unrelated session state.

%% Everything the session forwarded while the traffic ran, so the reading is
%% taken from an empty mailbox rather than an inherited one.
drain(To) ->
    receive
        {ssu2_data, To, _Blocks} -> drain(To)
    after 0 ->
        ok
    end.

%% ---------------------------------------------------------------------------
%% Helpers for the session pair and wire assertions.
%% ---------------------------------------------------------------------------

%% Stand up an Alice and a Bob session over two loopback listeners, with both
%% owners confirmed and the derived direction keys checked to agree.
establish_pair() ->
    {APid, BPid, _RI, _ASeed, _BSeed} = establish_pair_with_ri(),
    {APid, BPid}.

%% The same pair, also returning Alice's RouterInfo and both signing seeds. Bob
%% decodes Alice's RouterInfo out of SessionConfirmed and keeps its identity
%% hash, so a case that asserts what Bob retained needs the RouterInfo to compute
%% the expected hash from -- and it cannot read it off the session, because not
%% retaining it is the claim.
%%
%% **Both sessions are given a signing seed, and both are returned.** Bob's
%% fixture originally had none, which made establishment store
%% `sign_seed => undefined` on his session -- and a test that asserts retained
%% *key names* cannot tell that from a retained seed. It is the value the two
%% peer-test roles sign with, so a wrong one is a silent failure, and asserting
%% `undefined` would have certified it.
establish_pair_with_ri() ->
    {BPub, BPriv} = i2p_crypto:x25519_keygen(),
    {BSignPub, BSeed} = i2p_crypto:ed25519_keygen(),
    Bik = crypto:strong_rand_bytes(32),
    BobLocal = #{
        static_priv => BPriv,
        static_pub => BPub,
        intro_key => Bik,
        sign_seed => BSeed,
        sign_pub => BSignPub
    },
    {ok, BobListener} = i2p_ssu2_listener:listen(<<"127.0.0.1">>, 0, BobLocal, self()),
    BobPort = i2p_ssu2_listener:port(BobListener),
    {ALocal, RIBlock} = alice_local(),
    {ok, AliceListener} = i2p_ssu2_listener:listen(<<"127.0.0.1">>, 0, ALocal, self()),
    RemoteOpts =
        #{
            host => <<"127.0.0.1">>,
            port => BobPort,
            static_key => BPub,
            intro_key => Bik
        },
    {ok, APid, KeysA} = i2p_ssu2_conn:connect(ALocal, RemoteOpts, RIBlock, AliceListener),
    #{k_ab := KAbA, k_ba := KBaA} = KeysA,
    BPid =
        i2p_ct_helpers:wait_msg(
            fun
                ({ssu2_ready, P, KeysB, _RemoteRI}) ->
                    #{k_ab := KAbB, k_ba := KBaB} = KeysB,
                    KAbA = KAbB,
                    KBaA = KBaB,
                    {true, P};
                (_) ->
                    false
            end,
            ?DATA_WINDOW
        ),
    unlink(APid),
    unlink(BPid),
    {APid, BPid, RIBlock, maps:get(sign_seed, ALocal), BSeed}.

%% Wait until `FromPid`'s session delivers the I2NP message `MsgId`/`Body`.
%% Non-matching session messages are drained; a premature close of the awaited
%% session fails the wait (closed_early).
wait_i2np(FromPid, MsgId, Body) ->
    Result =
        i2p_ct_helpers:wait_msg(
            fun
                ({ssu2_data, P, Blocks}) when P =:= FromPid ->
                    case lists:keyfind(i2np, 1, Blocks) of
                        {i2np, _, MsgId, _, Body} -> {true, ok};
                        _ -> false
                    end;
                ({ssu2_closed, P, _Reason}) when P =:= FromPid ->
                    erlang:error(closed_early);
                (_) ->
                    false
            end,
            ?DATA_WINDOW
        ),
    ok = Result.

%% Wait for the peer session to announce a clean termination with `Reason`.
wait_closed(Pid, Reason) ->
    i2p_ct_helpers:wait_msg(
        fun
            ({ssu2_closed, P, R}) when P =:= Pid, R =:= Reason -> {true, ok};
            (_) -> false
        end,
        ?DATA_WINDOW
    ).

%% Assert every pid exits with `{idle_timeout, no_activity}` within the window.
%% All monitors are armed before any is awaited so the two sessions' exits
%% (which may be microseconds apart) cannot be missed as a `noproc` DOWN.
expect_idle_exit(Pids) ->
    Refs = [{erlang:monitor(process, Pid), Pid} || Pid <- Pids],
    lists:foreach(
        fun({MRef, Pid}) ->
            receive
                {'DOWN', MRef, process, Pid, {idle_timeout, no_activity}} ->
                    ok;
                {'DOWN', MRef, process, Pid, Other} ->
                    erlang:error({unexpected_exit, Pid, Other})
            after 5000 ->
                erlang:error({not_idle_reaped, Pid})
            end
        end,
        Refs
    ).

alice_local() ->
    {APub, APriv} = i2p_crypto:x25519_keygen(),
    {SignPub, Seed} = i2p_crypto:ed25519_keygen(),
    IntroKey = crypto:strong_rand_bytes(32),
    Identity = i2p_keys:from_keys(APub, SignPub),
    Addr = i2p_router_info:ssu2_address(<<"127.0.0.1">>, 19150, APub, IntroKey),
    Opts = #{<<"netId">> => <<"2">>, <<"router.version">> => <<"0.9.74">>},
    RI =
        i2p_router_info:build(
            Identity,
            erlang:system_time(millisecond),
            [Addr],
            Opts,
            Seed
        ),
    ALocal = #{static_priv => APriv, static_pub => APub, intro_key => IntroKey},
    {ALocal#{sign_seed => Seed, sign_pub => SignPub}, maps:get(binary, RI)}.
