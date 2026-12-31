-module(i2p_elligator).

-moduledoc """
Elligator2 encoding for the I2P ratchet's ephemeral keys.

The ECIES-X25519-AEAD-Ratchet new-session message starts with a 32-byte
Elligator2 representative of the sender's ephemeral X25519 public key, so the
bytes are indistinguishable from random. This is i2pd's `Elligator2`
(libi2pd/Elligator.cpp) over Curve25519: `A = 486662`, `u = 2`.

## Usage

```erlang
{Pub, _Priv} = i2p_crypto:x25519_keygen(),
{ok, Rep} = i2p_elligator:encode(Pub, false, false),
{ok, Pub} = i2p_elligator:decode(Rep).
```
""".

-export([encode/3, decode/1]).

-export_type([representative/0, key/0]).

-type representative() :: <<_:256>>.
-type key() :: <<_:256>>.

%% Curve25519: y^2 = x^3 + A x^2 + x over GF(2^255-19).
-define(P, ((1 bsl 255) - 19)).
-define(A, 486662).
-define(U, 2).

-doc """
Encode a 32-byte X25519 public key as an Elligator2 representative.

Input: `Key` - the little-endian public key; `HighY` - which square root to
use (ignored when `Random` is true); `Random` - randomise the two high bits
and the root choice, as the ratchet does on the wire.
Output: `{ok, Representative}` or `error` when the key is not encodable
(the Legendre symbol of `u*x*(x+A)` is not -1).
""".
-spec encode(key(), boolean(), boolean()) -> {ok, representative()} | error.
encode(Key, HighY, Random) when byte_size(Key) =:= 32 ->
    X = le_int(Key),
    XA = (X + ?A) rem ?P,
    XA1 = (?P - XA) rem ?P,
    UxxA = ((?U * X) rem ?P * XA1) rem ?P,
    %% i2pd proceeds when the symbol is NOT -1 (Elligator.cpp:72).
    case legendre(UxxA) of
        -1 ->
            error;
        _ ->
            RandByte =
                case Random of
                    true -> rand_byte();
                    false -> 0
                end,
            Pick =
                case Random of
                    true -> RandByte band 1 =:= 1;
                    false -> HighY
                end,
            R0 =
                case Pick of
                    true -> (inv(X) * XA1) rem ?P;
                    false -> (inv(XA1) * X) rem ?P
                end,
            R1 = (R0 * inv(?U)) rem ?P,
            R = square_root(R1),
            Big = <<R:256>>,
            <<First:8, Middle:30/binary, Last:8>> = Big,
            First1 =
                case Random of
                    true -> First bor (RandByte band 16#C0);
                    false -> First
                end,
            {ok, reverse(<<First1:8, Middle/binary, Last:8>>)}
    end;
encode(_, _, _) ->
    error.

-doc """
Decode a 32-byte Elligator2 representative back to an X25519 public key.

Input: `Rep` - the representative as it appears on the wire.
Output: `{ok, Key}` with the little-endian public key, or `error` when the
representative is out of range (it must be at most `(p-1)/2`).
""".
-spec decode(representative()) -> {ok, key()} | error.
decode(Rep) when byte_size(Rep) =:= 32 ->
    Big = reverse(Rep),
    <<First:8, Rest:31/binary>> = Big,
    R = binary:decode_unsigned(<<(First band 16#3F):8, Rest/binary>>),
    case R =< (?P - 1) div 2 of
        true ->
            V = (neg(?A) * inv((1 + ?U * R * R) rem ?P)) rem ?P,
            T = ((V * V) rem ?P * ((V + ?A) rem ?P) + V) rem ?P,
            X =
                case legendre(T) of
                    1 -> V;
                    _ -> (?P - V - ?A) rem ?P
                end,
            {ok, reverse(<<X:256>>)};
        false ->
            error
    end;
decode(_) ->
    error.

%%%%%%% %%% Internal %%%%%%%

%% Little-endian bytes to an integer, and back.
le_int(Bin) ->
    binary:decode_unsigned(reverse(Bin)).

reverse(Bin) ->
    list_to_binary(lists:reverse(binary_to_list(Bin))).

%% sqrt(-1) mod p = 2^((p-1)/4), as i2pd's Elligator2 computes it.
sqrt_n1() ->
    mod_pow(2, (?P - 1) div 4).

-doc false.
-spec legendre(non_neg_integer()) -> -1 | 0 | 1.
legendre(0) ->
    0;
legendre(A) ->
    case mod_pow(A, (?P - 1) div 2) of
        1 -> 1;
        _ -> -1
    end.

%% p = 5 mod 8: t = x^((p-1)/4); r = x^((p+3)/8) is a root when t is 1,
%% otherwise r * sqrt(-1) is, then take the smaller of r and p-r.
square_root(X) ->
    T = mod_pow(X, (?P - 1) div 4),
    R0 = mod_pow(X, (?P + 3) div 8),
    R1 =
        case (T + 1) rem ?P of
            0 -> (R0 * sqrt_n1()) rem ?P;
            _ -> R0
        end,
    case R1 > (?P - 1) div 2 of
        true -> ?P - R1;
        false -> R1
    end.

mod_pow(Base, Exp) ->
    binary:decode_unsigned(crypto:mod_pow(Base, Exp, ?P)).

inv(A) ->
    mod_pow(A rem ?P, ?P - 2).

neg(A) ->
    (?P - A) rem ?P.

rand_byte() ->
    <<B:8>> = crypto:strong_rand_bytes(1),
    B.
