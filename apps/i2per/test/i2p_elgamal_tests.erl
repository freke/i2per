-module(i2p_elgamal_tests).

-include_lib("eunit/include/eunit.hrl").

round_trip_test() ->
    {Pub, Priv} = i2p_elgamal:keygen(),
    Plain = crypto:strong_rand_bytes(222),
    Block = i2p_elgamal:encrypt(Pub, Plain),
    ?assertEqual(514, byte_size(Block)),
    ?assertEqual({ok, Plain}, i2p_elgamal:decrypt(Priv, Block)).

block_shape_test() ->
    {Pub, _Priv} = i2p_elgamal:keygen(),
    <<0, _A:256/binary, 0, _B:256/binary>> = i2p_elgamal:encrypt(Pub, <<0:222/unit:8>>).

tampered_block_test() ->
    {Pub, Priv} = i2p_elgamal:keygen(),
    Block = i2p_elgamal:encrypt(Pub, crypto:strong_rand_bytes(222)),
    <<Head:100/binary, Last, Tail/binary>> = Block,
    ?assertEqual(error, i2p_elgamal:decrypt(Priv, <<Head/binary, (Last bxor 1), Tail/binary>>)).

wrong_key_test() ->
    {Pub, _Priv} = i2p_elgamal:keygen(),
    {_Pub2, Priv2} = i2p_elgamal:keygen(),
    Block = i2p_elgamal:encrypt(Pub, crypto:strong_rand_bytes(222)),
    ?assertEqual(error, i2p_elgamal:decrypt(Priv2, Block)).
