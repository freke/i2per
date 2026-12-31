-module(i2p_ratchet_tests).

-include_lib("eunit/include/eunit.hrl").

%% The payload blocks of a new-session message: a datetime and a garlic
%% clove carrying a one-block I2NP Data message.
ratchet_payload_blocks() ->
    Clove = i2p_garlic:encode_clove(#{
        delivery => local, type => 20, msg_id => <<0, 0, 0, 0>>, expiration => 1000, data => <<"x">>
    }),
    [
        #{type => datetime, data => <<1700000000:32/big>>},
        #{type => garlic_clove, data => Clove}
    ].

%% Payload block encode/decode round trip.
payload_block_round_trip_test() ->
    Blocks = [
        #{type => datetime, data => <<1:32/big>>},
        #{type => garlic_clove, data => <<9, 9>>}
    ],
    Payload = i2p_ratchet:encode_payload_blocks(Blocks),
    ?assertEqual({ok, Blocks}, i2p_ratchet:decode_payload_blocks(Payload)).

%% A payload that is not a sequence of blocks is refused.
bad_payload_block_test() ->
    ?assertEqual(error, i2p_ratchet:decode_payload_blocks(<<0, 0, 1, 2, 3>>)).

%% The new-session message carries the payload blocks, and the destination
%% opens them back.
new_session_payload_round_trip_test() ->
    {BPub, BPriv} = i2p_crypto:x25519_keygen(),
    {APub, APriv} = i2p_crypto:x25519_keygen(),
    Blocks = ratchet_payload_blocks(),
    Payload = i2p_ratchet:encode_payload_blocks(Blocks),
    {Wire, _Alice} = i2p_ratchet:new_session_message(BPub, APub, APriv, Payload),
    {ok, Blocks1, _Bob} = i2p_ratchet:handle_new_session(Wire, BPriv, BPub),
    ?assertEqual(Blocks, Blocks1).

%% The same message under the wrong static key does not open.
wrong_key_fails_test() ->
    {BPub, _BPriv} = i2p_crypto:x25519_keygen(),
    {CPub, CPriv} = i2p_crypto:x25519_keygen(),
    {APub, APriv} = i2p_crypto:x25519_keygen(),
    Blocks = ratchet_payload_blocks(),
    Payload = i2p_ratchet:encode_payload_blocks(Blocks),
    {Wire, _Alice} = i2p_ratchet:new_session_message(BPub, APub, APriv, Payload),
    ?assertEqual(
        error,
        i2p_ratchet:handle_new_session(Wire, CPriv, CPub)
    ).

%% A truncated or lying length field is refused, not crashed on.
truncated_fails_test() ->
    ?assertEqual(
        error,
        i2p_ratchet:handle_new_session(<<0, 0, 0, 5, 1, 2, 3, 4, 5>>, <<0:256>>, <<0:256>>)
    ),
    ?assertEqual(
        error,
        i2p_ratchet:handle_new_session(<<1, 2, 3>>, <<0:256>>, <<0:256>>)
    ).

%% Full ratchet handshake: new-session message, destination reply, and the
%% reply payload blocks back at the initiator.
ratchet_reply_round_trip_test() ->
    {BPub, BPriv} = i2p_crypto:x25519_keygen(),
    {APub, APriv} = i2p_crypto:x25519_keygen(),
    Blocks = ratchet_payload_blocks(),
    Payload = i2p_ratchet:encode_payload_blocks(Blocks),
    {Wire, Alice} = i2p_ratchet:new_session_message(BPub, APub, APriv, Payload),
    {ok, Blocks1, Bob} = i2p_ratchet:handle_new_session(Wire, BPriv, BPub),
    ?assertEqual(Blocks, Blocks1),
    {ok, ReplyWire, _Bob} = i2p_ratchet:new_session_reply(Bob, Blocks1),
    {ok, Blocks2, _Alice} = i2p_ratchet:handle_new_session_reply(ReplyWire, Alice, APriv, APub),
    ?assertEqual(Blocks, Blocks2).

%% The reply does not open under the wrong initiator static key.
reply_wrong_key_fails_test() ->
    {BPub, BPriv} = i2p_crypto:x25519_keygen(),
    {APub, APriv} = i2p_crypto:x25519_keygen(),
    {CPub, CPriv} = i2p_crypto:x25519_keygen(),
    Blocks = ratchet_payload_blocks(),
    Payload = i2p_ratchet:encode_payload_blocks(Blocks),
    {Wire, Alice} = i2p_ratchet:new_session_message(BPub, APub, APriv, Payload),
    {ok, Blocks1, Bob} = i2p_ratchet:handle_new_session(Wire, BPriv, BPub),
    {ok, ReplyWire, _Bob} = i2p_ratchet:new_session_reply(Bob, Blocks1),
    ?assertEqual(
        error,
        i2p_ratchet:handle_new_session_reply(ReplyWire, Alice, CPriv, CPub)
    ).

%% A truncated reply is refused, not crashed on.
reply_truncated_fails_test() ->
    {BPub, BPriv} = i2p_crypto:x25519_keygen(),
    {APub, APriv} = i2p_crypto:x25519_keygen(),
    Blocks = ratchet_payload_blocks(),
    Payload = i2p_ratchet:encode_payload_blocks(Blocks),
    {Wire, Alice} = i2p_ratchet:new_session_message(BPub, APub, APriv, Payload),
    {ok, Blocks1, Bob} = i2p_ratchet:handle_new_session(Wire, BPriv, BPub),
    {ok, <<Len:32/big, ReplyBody:Len/binary>>, _Bob} = i2p_ratchet:new_session_reply(Bob, Blocks1),
    Truncated = binary_part(ReplyBody, 0, Len - 16),
    ?assertEqual(
        error,
        i2p_ratchet:handle_new_session_reply(
            <<(byte_size(Truncated)):32/big, Truncated/binary>>, Alice, APriv, APub
        )
    ),
    ?assertEqual(
        error,
        i2p_ratchet:handle_new_session_reply(<<1, 2, 3>>, Alice, APriv, APub)
    ).

%% An established session: both sides after a full handshake.
established_session() ->
    {BPub, BPriv} = i2p_crypto:x25519_keygen(),
    {APub, APriv} = i2p_crypto:x25519_keygen(),
    Blocks = ratchet_payload_blocks(),
    Payload = i2p_ratchet:encode_payload_blocks(Blocks),
    {Wire, Alice0} = i2p_ratchet:new_session_message(BPub, APub, APriv, Payload),
    {ok, Blocks1, Bob0} = i2p_ratchet:handle_new_session(Wire, BPriv, BPub),
    {ok, ReplyWire, Bob} = i2p_ratchet:new_session_reply(Bob0, Blocks1),
    {ok, Blocks1, Alice} =
        i2p_ratchet:handle_new_session_reply(ReplyWire, Alice0, APriv, APub),
    {Alice, Bob}.

%% An existing-session message from the initiator opens at the responder,
%% and one from the responder opens at the initiator.
existing_session_round_trip_test() ->
    {Alice0, Bob0} = established_session(),
    Blocks = ratchet_payload_blocks(),
    Payload = i2p_ratchet:encode_payload_blocks(Blocks),
    {ok, Wire1, Alice1} = i2p_ratchet:existing_session_message(Alice0, Payload),
    {ok, Blocks, Bob1} = i2p_ratchet:handle_existing_session_message(Wire1, Bob0),
    {ok, Wire2, Bob2} = i2p_ratchet:existing_session_message(Bob1, Payload),
    {ok, Blocks, Alice2} = i2p_ratchet:handle_existing_session_message(Wire2, Alice1),
    ?assertNotEqual(Alice1, Alice2),
    ?assertNotEqual(Bob1, Bob2).

%% Every message in a sequence uses a fresh tag and key.
existing_session_sequence_test() ->
    {Alice0, Bob0} = established_session(),
    Blocks = ratchet_payload_blocks(),
    Payload = i2p_ratchet:encode_payload_blocks(Blocks),
    {Wires, _Alice} = send_messages(5, Alice0, Payload),
    {BlocksList, _Bob} = receive_messages(Wires, Bob0),
    ?assertEqual(lists:duplicate(5, Blocks), BlocksList).

%% Deliver out of order: a skipped index keeps its key, the first index does
%% not (it is consumed as the chain head, as in i2pd).
existing_session_out_of_order_test() ->
    {Alice0, Bob0} = established_session(),
    Blocks = ratchet_payload_blocks(),
    Payload = i2p_ratchet:encode_payload_blocks(Blocks),
    {[W0, W1, W2, W3], _Alice} = send_messages(4, Alice0, Payload),
    {ok, Blocks, Bob1} = i2p_ratchet:handle_existing_session_message(W2, Bob0),
    {ok, Blocks, Bob2} = i2p_ratchet:handle_existing_session_message(W1, Bob1),
    {ok, Blocks, Bob3} = i2p_ratchet:handle_existing_session_message(W3, Bob2),
    ?assertMatch({error, _}, i2p_ratchet:handle_existing_session_message(W0, Bob3)).

%% An unknown tag and a truncated message are refused.
existing_session_bad_message_test() ->
    {Alice0, Bob0} = established_session(),
    Blocks = ratchet_payload_blocks(),
    Payload = i2p_ratchet:encode_payload_blocks(Blocks),
    {ok, <<Len:32, _Tag:8/binary, Ct/binary>>, _Alice} =
        i2p_ratchet:existing_session_message(Alice0, Payload),
    ?assertMatch(
        {error, _},
        i2p_ratchet:handle_existing_session_message(<<Len:32, 0:64, Ct/binary>>, Bob0)
    ),
    ?assertMatch({error, _}, i2p_ratchet:handle_existing_session_message(<<1, 2, 3>>, Bob0)).

%% A tag is single-use: replaying the same message is refused.
existing_session_replay_test() ->
    {Alice0, Bob0} = established_session(),
    Blocks = ratchet_payload_blocks(),
    Payload = i2p_ratchet:encode_payload_blocks(Blocks),
    {ok, Wire, _Alice} = i2p_ratchet:existing_session_message(Alice0, Payload),
    {ok, Blocks, Bob1} = i2p_ratchet:handle_existing_session_message(Wire, Bob0),
    ?assertMatch({error, _}, i2p_ratchet:handle_existing_session_message(Wire, Bob1)).

send_messages(0, State, _Payload) ->
    {[], State};
send_messages(N, State, Payload) ->
    {ok, Wire, State1} = i2p_ratchet:existing_session_message(State, Payload),
    {Wires, State2} = send_messages(N - 1, State1, Payload),
    {[Wire | Wires], State2}.

receive_messages(Wires, State) ->
    lists:foldl(
        fun(Wire, {Acc, S}) ->
            {ok, Blocks, S1} = i2p_ratchet:handle_existing_session_message(Wire, S),
            {Acc ++ [Blocks], S1}
        end,
        {[], State},
        Wires
    ).
