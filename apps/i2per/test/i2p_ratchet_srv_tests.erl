-module(i2p_ratchet_srv_tests).

-include_lib("eunit/include/eunit.hrl").

%% Run a test with the session manager up. The server is unlinked so a
%% failing test does not take the test process down with it.
with_server(TestFun) ->
    flush_mailbox(),
    {ok, Pid} = i2p_ratchet_srv:start_link(),
    unlink(Pid),
    try
        TestFun()
    after
        gen_server:stop(Pid)
    end.

%% A destination identity for a known X25519 key, plus its signed LeaseSet2.
identity_and_leaseset(CPub) ->
    {SPub, Seed} = i2p_crypto:ed25519_keygen(),
    Identity = i2p_keys:from_keys(CPub, SPub),
    Now = erlang:system_time(second),
    Lease = #{
        gateway => crypto:strong_rand_bytes(32),
        tunnel_id => 1,
        end_date => (Now + 60) * 1000
    },
    LS = i2p_leaset:build(Identity, Now, 600, [Lease], Seed),
    {Identity, i2p_leaset:to_binary(LS)}.

%% Payload blocks carrying one I2NP Data clove.
data_blocks(Payload) ->
    Clove = i2p_garlic:encode_clove(#{
        delivery => local,
        type => 20,
        msg_id => <<0, 0, 0, 0>>,
        expiration => 1000,
        data => Payload
    }),
    [#{type => garlic_clove, data => Clove}].

setup_pair() ->
    {APub, APriv} = i2p_crypto:x25519_keygen(),
    {BPub, BPriv} = i2p_crypto:x25519_keygen(),
    ADest = crypto:strong_rand_bytes(32),
    BDest = crypto:strong_rand_bytes(32),
    {AIdentity, ALS} = identity_and_leaseset(APub),
    {BIdentity, BLS} = identity_and_leaseset(BPub),
    Self = self(),
    ok = i2p_ratchet_srv:register_destination(ADest, #{
        crypto_priv => APriv,
        pid => Self,
        send_fun => fun(Bin, Body) -> Self ! {sent, a, Bin, Body} end,
        leaseset_fun => fun() -> ALS end
    }),
    ok = i2p_ratchet_srv:register_destination(BDest, #{
        crypto_priv => BPriv,
        pid => Self,
        send_fun => fun(Bin, Body) -> Self ! {sent, b, Bin, Body} end,
        leaseset_fun => fun() -> BLS end
    }),
    #{
        a_dest => ADest,
        b_dest => BDest,
        a_pub => APub,
        b_pub => BPub,
        a_identity => AIdentity,
        b_identity => BIdentity
    }.

%% EUnit runs the tests of a module in one process: drop what earlier
%% tests left in the mailbox.
flush_mailbox() ->
    receive
        _ -> flush_mailbox()
    after 0 ->
        ok
    end.

next_sent(Side) ->
    receive
        {sent, Side, Bin, Body} -> {Bin, Body}
    after 2000 ->
        error({no_sent_message, Side})
    end.

next_stream_data() ->
    receive
        {stream_data, Payload} -> Payload
    after 2000 ->
        error(no_stream_data)
    end.

%% Full handshake and both directions of an established session.
session_round_trip_test() ->
    with_server(fun() ->
        #{a_dest := ADest, b_dest := BDest, a_pub := APub, b_pub := BPub, a_identity := AId} =
            setup_pair(),
        {ok, NsWire} = i2p_ratchet_srv:send(ADest, BPub, data_blocks(<<"one">>)),
        ok = i2p_ratchet_srv:receive_message(NsWire),
        %% B received the new-session payload and replied to A's LeaseSet.
        ?assertEqual(<<"one">>, next_stream_data()),
        {ReplyTo, NsrWire} = next_sent(b),
        ?assertEqual(i2p_keys:to_binary(AId), ReplyTo),
        ok = i2p_ratchet_srv:receive_message(NsrWire),
        %% Established: A -> B and B -> A over existing-session messages.
        {ok, Msg1} = i2p_ratchet_srv:send(ADest, BPub, data_blocks(<<"two">>)),
        ok = i2p_ratchet_srv:receive_message(Msg1),
        ?assertEqual(<<"two">>, next_stream_data()),
        {ok, Msg2} = i2p_ratchet_srv:send(BDest, APub, data_blocks(<<"three">>)),
        ok = i2p_ratchet_srv:receive_message(Msg2),
        ?assertEqual(<<"three">>, next_stream_data())
    end).

%% Payloads offered while the reply is outstanding are queued and flushed
%% once it arrives.
pending_flush_test() ->
    with_server(fun() ->
        #{a_dest := ADest, b_pub := BPub} = setup_pair(),
        {ok, NsWire} = i2p_ratchet_srv:send(ADest, BPub, data_blocks(<<"first">>)),
        ?assertEqual(
            {error, pending}, i2p_ratchet_srv:send(ADest, BPub, data_blocks(<<"queued">>))
        ),
        ok = i2p_ratchet_srv:receive_message(NsWire),
        ?assertEqual(<<"first">>, next_stream_data()),
        {_Bin, NsrWire} = next_sent(b),
        ok = i2p_ratchet_srv:receive_message(NsrWire),
        %% The queued payload is flushed through A's send callback.
        {_Bin2, Flushed} = next_sent(a),
        ok = i2p_ratchet_srv:receive_message(Flushed),
        ?assertEqual(<<"queued">>, next_stream_data())
    end).

%% Unknown tags and garbage are refused without touching any session.
bad_message_test() ->
    with_server(fun() ->
        #{a_dest := ADest, b_pub := BPub} = setup_pair(),
        ?assertEqual(error, i2p_ratchet_srv:receive_message(<<1, 2, 3>>)),
        ?assertEqual(
            error,
            i2p_ratchet_srv:receive_message(<<0:64, 0:128>>)
        ),
        %% The session still starts fine afterwards.
        {ok, NsWire} = i2p_ratchet_srv:send(ADest, BPub, data_blocks(<<"ok">>)),
        ok = i2p_ratchet_srv:receive_message(NsWire),
        ?assertEqual(<<"ok">>, next_stream_data())
    end).

%% Sending for an unregistered destination is refused.
unknown_destination_test() ->
    with_server(fun() ->
        {BPub, _} = i2p_crypto:x25519_keygen(),
        ?assertEqual(
            {error, unknown_destination},
            i2p_ratchet_srv:send(crypto:strong_rand_bytes(32), BPub, [])
        )
    end).

%% A replayed existing-session message is labelled late, naming the session
%% and index, instead of being dropped as a stranger.
late_replay_label_test() ->
    with_server(fun() ->
        #{a_dest := ADest, b_pub := BPub} = setup_pair(),
        {ok, NsWire} = i2p_ratchet_srv:send(ADest, BPub, data_blocks(<<"late">>)),
        ok = i2p_ratchet_srv:receive_message(NsWire),
        ?assertEqual(<<"late">>, next_stream_data()),
        {_Bin, NsrWire} = next_sent(b),
        ok = i2p_ratchet_srv:receive_message(NsrWire),
        {ok, Msg} = i2p_ratchet_srv:send(ADest, BPub, data_blocks(<<"dup">>)),
        ok = i2p_ratchet_srv:receive_message(Msg),
        ?assertEqual(<<"dup">>, next_stream_data()),
        ?assertMatch(
            {late, #{kind := existing, index := 0}},
            i2p_ratchet_srv:receive_message(Msg)
        )
    end).

%% A body that no destination can open is labelled unexpected and handed
%% back whole, not discarded.
unexpected_label_test() ->
    with_server(fun() ->
        _ = setup_pair(),
        Body = <<10:32/big, 0:80>>,
        {unexpected, Body} = i2p_ratchet_srv:receive_message(Body)
    end).
