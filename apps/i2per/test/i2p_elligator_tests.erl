-module(i2p_elligator_tests).

-include_lib("eunit/include/eunit.hrl").

%% The property the ratchet relies on: what a sender encodes, a receiver
%% decodes to a key that yields the same X25519 shared secret.
round_trip_dh_test_() ->
    {timeout, 60, fun() ->
        lists:foreach(
            fun(_) ->
                {Pub, Priv} = encodable_key(),
                {ok, Rep} = i2p_elligator:encode(Pub, false, false),
                ?assertEqual(32, byte_size(Rep)),
                {ok, Decoded} = i2p_elligator:decode(Rep),
                ?assertEqual(
                    i2p_crypto:x25519_dh(Decoded, Priv),
                    i2p_crypto:x25519_dh(Pub, Priv)
                )
            end,
            lists:seq(1, 8)
        )
    end}.

%% With the randomised high bits, the two high bits of the wire form are
%% unconstrained and the decode masks them.
randomized_round_trip_test_() ->
    {timeout, 60, fun() ->
        {Pub, Priv} = encodable_key(),
        lists:foreach(
            fun(_) ->
                {ok, Rep} = i2p_elligator:encode(Pub, false, true),
                {ok, Decoded} = i2p_elligator:decode(Rep),
                ?assertEqual(
                    i2p_crypto:x25519_dh(Decoded, Priv),
                    i2p_crypto:x25519_dh(Pub, Priv)
                )
            end,
            lists:seq(1, 8)
        )
    end}.

decode_rejects_out_of_range_test() ->
    %% Representatives above (p-1)/2 are not valid.
    {ok, Ok} = i2p_elligator:decode(<<0:256>>),
    ?assertEqual(32, byte_size(Ok)),
    ?assertEqual(error, i2p_elligator:decode(binary:copy(<<16#FF>>, 32))).

%% About half of all X25519 public keys are not Elligator-encodable; the
%% ratchet retries with a fresh ephemeral key until one is.
encodable_key() ->
    {Pub, Priv} = i2p_crypto:x25519_keygen(),
    case i2p_elligator:encode(Pub, false, false) of
        {ok, _} -> {Pub, Priv};
        error -> encodable_key()
    end.

encode_rejects_short_key_test() ->
    ?assertEqual(error, i2p_elligator:encode(<<1, 2, 3>>, false, false)).

%% Fixed vector from i2pd's own Elligator2 (libi2pd/Elligator.cpp, 2.61.0):
%% encoding this key must produce exactly these bytes, and decoding them
%% must return the key.
i2pd_vector_test() ->
    Key = binary:decode_hex(
        <<"FAA776E132780FB5CFD4C58E26231396F9EDEE1A535604BC9C59C1137D5A5650">>
    ),
    Enc = binary:decode_hex(
        <<"27E06B13137E989925A8565787D3E1D1CF834BE18CEFF51A11DDAFD72C1B6F00">>
    ),
    ?assertEqual({ok, Enc}, i2p_elligator:encode(Key, false, false)),
    ?assertEqual({ok, Key}, i2p_elligator:decode(Enc)).
