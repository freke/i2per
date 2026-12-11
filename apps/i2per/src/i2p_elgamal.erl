-module(i2p_elgamal).

-moduledoc """
ElGamal encryption over the I2P 2048-bit MODP group.

I2P destinations with crypto type 0 (Ed25519 signing + ElGamal encryption)
receive garlic messages encrypted with ElGamal, while ECIES destinations
(crypto type 4) use the X25519 ratchet in `m:i2p_garlic`. This module is the
destination-side primitive for the former: it encrypts the 222-byte block that
carries an ElGamal/AES garlic session's key and pre-IV.

The group is the RFC 3526 2048-bit MODP group (generator 2), which is the
group i2pd's `ElGamalEncrypt` uses. The plaintext block is padded the way the
I2P ElGamal/AES format specifies:

```text
0xFF ‖ SHA256(plain(222)) ‖ plain(222)
```

and the ciphertext is two 256-byte big-endian group elements, each prefixed
with a zero byte:

```text
0x00 ‖ g^k mod p ‖ 0x00 ‖ m·y^k mod p
```

## Usage

```erlang
{Pub, Priv} = i2p_elgamal:keygen(),
Plain = crypto:strong_rand_bytes(222),
Block = i2p_elgamal:encrypt(Pub, Plain),
{ok, Plain} = i2p_elgamal:decrypt(Priv, Block).
```
""".

-export([encrypt/2, decrypt/2, keygen/0]).

-export_type([public_key/0, private_key/0, block/0, plaintext/0]).

%% The I2P group is the RFC 3526 2048-bit MODP group (i2pd's `elgp`), with
%% generator 2 (i2pd's `elgg`).
-define(P, group_prime()).
-define(G, 2).

%% The padded plaintext is 255 bytes: one 0xFF marker, the SHA-256 of the
%% 222-byte plaintext, then the plaintext itself (i2pd's `ElGamalEncrypt`).
-define(PLAINTEXT_LEN, 222).
-define(PADDED_LEN, 255).

-type public_key() :: <<_:2048>>.
-type private_key() :: <<_:2048>>.
-type plaintext() :: <<_:1776>>.
-type block() :: <<_:4112>>.

-doc """
Encrypt one 222-byte plaintext block to a 514-byte ElGamal block.

Input: `Pub` — the 256-byte ElGamal public key; `Plain` — the 222-byte
plaintext (an ElGamal/AES session key, pre-IV, and padding).
Output: the 514-byte block `0x00 ‖ a ‖ 0x00 ‖ b`, ready to prefix an
ElGamal/AES garlic body.
""".
-spec encrypt(public_key(), plaintext()) -> block().
encrypt(Pub, Plain) when byte_size(Pub) =:= 256, byte_size(Plain) =:= ?PLAINTEXT_LEN ->
    Y = binary:decode_unsigned(Pub),
    Padded = <<16#FF, (crypto:hash(sha256, Plain))/binary, Plain/binary>>,
    M = binary:decode_unsigned(Padded),
    K = random_exponent(),
    A = mod_pow(?G, K),
    B1 = mod_pow(Y, K),
    B = (B1 * M) rem ?P,
    <<0, A:2048, 0, B:2048>>.

-doc """
Decrypt a 514-byte ElGamal block with a private exponent.

The inverse of `f:encrypt/2`, used by tests and by tools that verify a
produced block. Input: `Priv` — the 256-byte private exponent; `Block` — the
514-byte ciphertext. Output: `{ok, Plain}` when the padding hash verifies,
`error` otherwise.
""".
-spec decrypt(private_key(), block()) -> {ok, plaintext()} | error.
decrypt(Priv, <<0, A:2048, 0, B:2048>>) when byte_size(Priv) =:= 256 ->
    X = binary:decode_unsigned(Priv),
    Ai = binary:decode_unsigned(<<A:2048>>),
    Bi = binary:decode_unsigned(<<B:2048>>),
    %% a^(p-1-x) is a^(-x) by Fermat, the same inverse i2pd's ElGamalDecrypt
    %% computes from its stored private key.
    Inverse = mod_pow(Ai, ?P - X - 1),
    M = (Bi * Inverse) rem ?P,
    case M < (1 bsl (?PADDED_LEN * 8)) of
        true ->
            case <<M:?PADDED_LEN/unit:8>> of
                <<16#FF, Hash:32/binary, Plain:?PLAINTEXT_LEN/binary>> ->
                    case crypto:hash(sha256, Plain) of
                        Hash -> {ok, Plain};
                        _ -> error
                    end;
                _ ->
                    error
            end;
        false ->
            error
    end;
decrypt(_, _) ->
    error.

-doc """
Generate an ElGamal key pair for tests and verification.

Output: `{Pub, Priv}` — the 256-byte public key `g^x mod p` and the 256-byte
private exponent. Not used to create router or destination identities; i2per
only generates X25519 + Ed25519 identities (`m:i2p_keys:generate_identity/0`).
""".
-spec keygen() -> {public_key(), private_key()}.
keygen() ->
    X = random_exponent(),
    {mod_pow_int(?G, X), <<X:2048>>}.

%%%%%%% %%% Internal %%%%%%%

%% A 256-bit odd exponent is plenty for the group's ~112-bit security, and it
%% keeps one encryption to a single fast modular exponentiation pass.
-spec random_exponent() -> pos_integer().
random_exponent() ->
    N = binary:decode_unsigned(crypto:strong_rand_bytes(32)),
    N bor 1.

-spec mod_pow(pos_integer(), pos_integer()) -> pos_integer().
mod_pow(Base, Exp) ->
    binary:decode_unsigned(crypto:mod_pow(Base, Exp, ?P)).

-spec mod_pow_int(pos_integer(), pos_integer()) -> public_key().
mod_pow_int(Base, Exp) ->
    <<(binary:decode_unsigned(crypto:mod_pow(Base, Exp, ?P))):2048>>.

-spec group_prime() -> pos_integer().
group_prime() ->
    binary:decode_unsigned(
        <<
            16#FF,
            16#FF,
            16#FF,
            16#FF,
            16#FF,
            16#FF,
            16#FF,
            16#FF,
            16#C9,
            16#0F,
            16#DA,
            16#A2,
            16#21,
            16#68,
            16#C2,
            16#34,
            16#C4,
            16#C6,
            16#62,
            16#8B,
            16#80,
            16#DC,
            16#1C,
            16#D1,
            16#29,
            16#02,
            16#4E,
            16#08,
            16#8A,
            16#67,
            16#CC,
            16#74,
            16#02,
            16#0B,
            16#BE,
            16#A6,
            16#3B,
            16#13,
            16#9B,
            16#22,
            16#51,
            16#4A,
            16#08,
            16#79,
            16#8E,
            16#34,
            16#04,
            16#DD,
            16#EF,
            16#95,
            16#19,
            16#B3,
            16#CD,
            16#3A,
            16#43,
            16#1B,
            16#30,
            16#2B,
            16#0A,
            16#6D,
            16#F2,
            16#5F,
            16#14,
            16#37,
            16#4F,
            16#E1,
            16#35,
            16#6D,
            16#6D,
            16#51,
            16#C2,
            16#45,
            16#E4,
            16#85,
            16#B5,
            16#76,
            16#62,
            16#5E,
            16#7E,
            16#C6,
            16#F4,
            16#4C,
            16#42,
            16#E9,
            16#A6,
            16#37,
            16#ED,
            16#6B,
            16#0B,
            16#FF,
            16#5C,
            16#B6,
            16#F4,
            16#06,
            16#B7,
            16#ED,
            16#EE,
            16#38,
            16#6B,
            16#FB,
            16#5A,
            16#89,
            16#9F,
            16#A5,
            16#AE,
            16#9F,
            16#24,
            16#11,
            16#7C,
            16#4B,
            16#1F,
            16#E6,
            16#49,
            16#28,
            16#66,
            16#51,
            16#EC,
            16#E4,
            16#5B,
            16#3D,
            16#C2,
            16#00,
            16#7C,
            16#B8,
            16#A1,
            16#63,
            16#BF,
            16#05,
            16#98,
            16#DA,
            16#48,
            16#36,
            16#1C,
            16#55,
            16#D3,
            16#9A,
            16#69,
            16#16,
            16#3F,
            16#A8,
            16#FD,
            16#24,
            16#CF,
            16#5F,
            16#83,
            16#65,
            16#5D,
            16#23,
            16#DC,
            16#A3,
            16#AD,
            16#96,
            16#1C,
            16#62,
            16#F3,
            16#56,
            16#20,
            16#85,
            16#52,
            16#BB,
            16#9E,
            16#D5,
            16#29,
            16#07,
            16#70,
            16#96,
            16#96,
            16#6D,
            16#67,
            16#0C,
            16#35,
            16#4E,
            16#4A,
            16#BC,
            16#98,
            16#04,
            16#F1,
            16#74,
            16#6C,
            16#08,
            16#CA,
            16#18,
            16#21,
            16#7C,
            16#32,
            16#90,
            16#5E,
            16#46,
            16#2E,
            16#36,
            16#CE,
            16#3B,
            16#E3,
            16#9E,
            16#77,
            16#2C,
            16#18,
            16#0E,
            16#86,
            16#03,
            16#9B,
            16#27,
            16#83,
            16#A2,
            16#EC,
            16#07,
            16#A2,
            16#8F,
            16#B5,
            16#C5,
            16#5D,
            16#F0,
            16#6F,
            16#4C,
            16#52,
            16#C9,
            16#DE,
            16#2B,
            16#CB,
            16#F6,
            16#95,
            16#58,
            16#17,
            16#18,
            16#39,
            16#95,
            16#49,
            16#7C,
            16#EA,
            16#95,
            16#6A,
            16#E5,
            16#15,
            16#D2,
            16#26,
            16#18,
            16#98,
            16#FA,
            16#05,
            16#10,
            16#15,
            16#72,
            16#8E,
            16#5A,
            16#8A,
            16#AC,
            16#AA,
            16#68,
            16#FF,
            16#FF,
            16#FF,
            16#FF,
            16#FF,
            16#FF,
            16#FF,
            16#FF
        >>
    ).
