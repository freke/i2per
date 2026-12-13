-module(i2p_ratchet).

-moduledoc """
Noise IK state for the ECIES-X25519-AEAD-Ratchet new-session message.

The first message to a destination is a Noise IK handshake encrypted under
the destination's static X25519 key, with the sender's ephemeral key encoded
by Elligator2 (`m:i2p_elligator`). The destination opens it
(`f:handle_new_session/3`), answers with a New Session Reply
(`f:new_session_reply/2`), and from then on the two sides exchange
tag-keyed messages. This module implements the handshake half: the Noise
symmetric state (hash, chaining key, cipher key) exactly as i2pd's
`NoiseSymmetricState` (libi2pd/Crypto.cpp) drives it, the new-session
message in both directions, and the New Session Reply.

## Wire format

New-session message body:

```text
length(4 BE) ‖ elligator(aepk)(32) ‖ AEAD(apk) ‖ AEAD(payload)
```

- `aepk` is the sender's ephemeral X25519 public key, Elligator2-encoded
  (32 bytes).
- `AEAD(apk)` is the static section: 32 bytes (the sender's static public
  key) sealed with ChaCha20-Poly1305 under the KDF key from
  `x25519(aesk, bpk)`, zero nonce, associated data `h`.
- `AEAD(payload)` seals the payload (a sequence of ratchet payload blocks)
  under the KDF key from `x25519(aesk, apk)`, zero nonce, associated data
  `h`.

New Session Reply body:

```text
tag(8) ‖ elligator(bepk)(32) ‖ AEAD(reply key section)
  ‖ AEAD(payload)
```

The reply advances both sides' Noise state with the reply's ephemeral key,
verifies the zero-length reply key section, and carries the same payload
blocks as the new-session message. Once the reply is handled both sides
hold a send and a receive tag set (`m:i2p_ratchet_tagset`), and exchange
existing-session messages:

```text
tag(8) ‖ AEAD(payload)
```

The tag selects the receive tag set index; the symmetric key for that
index seals the payload with the tag's index as nonce and the tag as
associated data.

## Payload blocks

The payload of a new-session message (and of its reply) is a sequence of
ratchet payload blocks: `block type (1) ‖ block size (2, BE) ‖ data`.
Block type numbers: datetime 0, session_id 1, termination 4, options 5,
next_key 7, ack 8, ack_request 9, garlic_clove 11, padding 254.

## Usage

```erlang
{Wire, Alice} = i2p_ratchet:new_session_message(RemotePub, MyPub, MyPriv, Payload),
{ok, PayloadBlocks, Bob} = i2p_ratchet:handle_new_session(Wire, MyPriv, MyPub),
{ok, ReplyWire, Bob} = i2p_ratchet:new_session_reply(Bob, PayloadBlocks),
{ok, PayloadBlocks, Alice} =
    i2p_ratchet:handle_new_session_reply(ReplyWire, Alice, MyPriv, MyPub),
{ok, MsgWire, Alice} = i2p_ratchet:existing_session_message(Alice, Payload),
{ok, PayloadBlocks, Bob} = i2p_ratchet:handle_existing_session_message(MsgWire, Bob).
```
""".

-export([
    new_session_message/4,
    handle_new_session/3,
    new_session_reply/2,
    new_session_reply_tags/2,
    handle_new_session_reply/4,
    existing_session_message/2,
    handle_existing_session_message/2,
    encode_payload_block/1,
    encode_payload_blocks/1,
    decode_payload_blocks/1
]).

-export_type([state/0, payload_block/0, payload_block_type/0]).

-type state() :: map().

%% The ratchet's Noise protocol name, and the derived constants i2pd caches:
%% protocolNameHash = SHA256(name), hh = SHA256(protocolNameHash).
-define(PROTOCOL_NAME, <<"Noise_IKelg2+hs2_25519_ChaChaPoly_SHA256">>).

%% Ratchet payload block type numbers (ECIESX25519AEADRatchetSession.h).
-define(RATCHET_BLK_DATETIME, 0).
-define(RATCHET_BLK_SESSION_ID, 1).
-define(RATCHET_BLK_TERMINATION, 4).
-define(RATCHET_BLK_OPTIONS, 5).
-define(RATCHET_BLK_NEXT_KEY, 7).
-define(RATCHET_BLK_ACK, 8).
-define(RATCHET_BLK_ACK_REQUEST, 9).
-define(RATCHET_BLK_GARLIC_CLOVE, 11).
-define(RATCHET_BLK_PADDING, 254).

%% HKDF info strings (i2pd ECIESX25519AEADRatchetSession.cpp).
-define(HKDF_SESSION_REPLY_TAGS, <<"SessionReplyTags">>).
-define(HKDF_KDFDHRatchetStep, <<"KDFDHRatchetStep">>).
-define(HKDF_TAGANDKEYGENKEYS, <<"TagAndKeyGenKeys">>).
-define(HKDF_STINITIALIZATION, <<"STInitialization">>).
-define(HKDF_SESSION_TAGKEYGEN, <<"SessionTagKeyGen">>).
-define(HKDF_ATTACHPAYLOADKDF, <<"AttachPayloadKDF">>).

-type payload_block_type() ::
    datetime
    | session_id
    | termination
    | options
    | next_key
    | ack
    | ack_request
    | garlic_clove
    | padding
    | {unknown, non_neg_integer()}.

-type payload_block() :: #{type := payload_block_type(), data := binary()}.

-doc """
Encode one payload block: type (1 byte), size (2 bytes, big endian), data.
""".
-spec encode_payload_block(payload_block()) -> binary().
encode_payload_block(#{type := Type, data := Data}) ->
    <<(block_type_number(Type)):8, (byte_size(Data)):16/big, Data/binary>>.

-doc """
Encode a list of payload blocks into the payload byte sequence.
""".
-spec encode_payload_blocks([payload_block()]) -> binary().
encode_payload_blocks(Blocks) ->
    iolist_to_binary([encode_payload_block(B) || B <- Blocks]).

-doc """
Decode a payload byte sequence into a list of payload blocks.
""".
-spec decode_payload_blocks(binary()) -> {ok, [payload_block()]} | error.
decode_payload_blocks(Bin) ->
    decode_payload_blocks(Bin, []).

-doc """
Create the first message of a ratchet session to a destination.

Input: `RemoteStatic` - the destination's X25519 static key (from its
LeaseSet); `LocalStaticPub` / `LocalStaticPriv` - our own static key pair,
sent encrypted in the static section; `Payload` - the payload byte
sequence (a sequence of ratchet payload blocks, see `f:encode_payload_blocks/1`).
Output: `{Wire, State}` - the I2NP garlic body (`length(4) ‖ data`) and
the session state.
""".
-spec new_session_message(
    i2p_crypto:x25519_public_key(),
    i2p_crypto:x25519_public_key(),
    i2p_crypto:x25519_private_key(),
    binary()
) -> {binary(), state()}.
new_session_message(RemoteStatic, LocalStaticPub, LocalStaticPriv, Payload) ->
    {Encoded, EphPub, EphPriv} = ephemeral(),
    {H0, Ck0} = noise_ik_init(RemoteStatic),
    H1 = mixhash(H0, EphPub),
    {Ck1, K1} = i2p_crypto:mixkey(Ck0, i2p_crypto:x25519_dh(EphPriv, RemoteStatic)),
    StaticCt = i2p_crypto:chacha20_poly1305_seal(K1, zero_nonce(), LocalStaticPub, H1),
    H2 = mixhash(H1, StaticCt),
    {Ck2, K2} = i2p_crypto:mixkey(Ck1, i2p_crypto:x25519_dh(LocalStaticPriv, RemoteStatic)),
    PayloadCt = i2p_crypto:chacha20_poly1305_seal(K2, zero_nonce(), Payload, H2),
    H3 = mixhash(H2, PayloadCt),
    Body = <<Encoded/binary, StaticCt/binary, PayloadCt/binary>>,
    {<<(byte_size(Body)):32/big, Body/binary>>, #{
        role => initiator,
        h => H3,
        ck => Ck2,
        key => K2,
        eph_priv => EphPriv,
        remote_static => RemoteStatic,
        local_static_pub => LocalStaticPub,
        local_static_priv => LocalStaticPriv
    }}.

-doc """
Open a new-session message as the destination.

Input: `Wire` - the I2NP garlic body; `LocalStaticPriv` / `LocalStaticPub` -
the destination's static key pair; Output: `{ok, PayloadBlocks, State}` -
the payload blocks the message carried - or `error` when the message is
not a valid handshake for this key.
""".
-spec handle_new_session(
    binary(),
    i2p_crypto:x25519_private_key(),
    i2p_crypto:x25519_public_key()
) -> {ok, [payload_block()], state()} | error.
handle_new_session(<<Len:32/big, Body:Len/binary>>, LocalStaticPriv, LocalStaticPub) when
    byte_size(Body) >= 32 + 48 + 16
->
    <<Encoded:32/binary, Rest0/binary>> = Body,
    case i2p_elligator:decode(Encoded) of
        {ok, Aepk} ->
            {H0, Ck0} = noise_ik_init(LocalStaticPub),
            H1 = mixhash(H0, Aepk),
            {Ck1, K1} = i2p_crypto:mixkey(Ck0, i2p_crypto:x25519_dh(LocalStaticPriv, Aepk)),
            case Rest0 of
                <<StaticCt:48/binary, PayloadCtAndTag/binary>> ->
                    case
                        i2p_crypto:chacha20_poly1305_open(
                            K1, zero_nonce(), StaticCt, H1
                        )
                    of
                        {ok, Apk} ->
                            H2 = mixhash(H1, StaticCt),
                            {Ck2, K2} = i2p_crypto:mixkey(
                                Ck1, i2p_crypto:x25519_dh(LocalStaticPriv, Apk)
                            ),
                            case
                                i2p_crypto:chacha20_poly1305_open(
                                    K2, zero_nonce(), PayloadCtAndTag, H2
                                )
                            of
                                {ok, Payload} ->
                                    case decode_payload_blocks(Payload) of
                                        {ok, PayloadBlocks} ->
                                            {ok, PayloadBlocks, #{
                                                role => responder,
                                                h => mixhash(H2, PayloadCtAndTag),
                                                ck => Ck2,
                                                key => K2,
                                                remote_static => Apk,
                                                local_static_pub => LocalStaticPub,
                                                local_static_priv => LocalStaticPriv,
                                                remote_eph_pub => Aepk
                                            }};
                                        error ->
                                            error
                                    end;
                                error ->
                                    error
                            end;
                        _ ->
                            error
                    end;
                _ ->
                    error
            end;
        error ->
            error
    end;
handle_new_session(_, _, _) ->
    error.

-doc """
Create the New Session Reply to a new-session message the destination
already opened.

Input: `State` - the destination's session state (from
`f:handle_new_session/3`), and `PayloadBlocks` - the payload blocks the
destination received in the new-session message; the reply carries the
same blocks. Output: `{ok, ReplyWire, NewState}`.
""".
-spec new_session_reply(state(), [payload_block()]) ->
    {ok, binary(), state()}.
new_session_reply(State, PayloadBlocks) ->
    PayloadBin = encode_payload_blocks(PayloadBlocks),
    Tag = nrs_send_tag(maps:get(ck, State)),
    {BepkEnc, BepkPub, BepkPriv} = ephemeral(),
    H1 = mixhash(mixhash(maps:get(h, State), Tag), BepkPub),
    SS1 = i2p_crypto:x25519_dh(BepkPriv, maps:get(remote_eph_pub, State)),
    {Ck1, _K1} = i2p_crypto:mixkey(maps:get(ck, State), SS1),
    SS2 = i2p_crypto:x25519_dh(BepkPriv, maps:get(remote_static, State)),
    {Ck2, Key2} = i2p_crypto:mixkey(Ck1, SS2),
    ReplyKeySection = i2p_crypto:chacha20_poly1305_seal(Key2, zero_nonce(), <<>>, H1),
    H2 = mixhash(H1, ReplyKeySection),
    KeyData = i2p_crypto:hkdf_sha256(Ck2, <<>>, <<>>, 64),
    NSRKey = i2p_crypto:hkdf_sha256(binary_part(KeyData, 32, 32), <<>>, ?HKDF_ATTACHPAYLOADKDF, 32),
    PayloadSection = i2p_crypto:chacha20_poly1305_seal(NSRKey, zero_nonce(), PayloadBin, H2),
    ReplyBody = <<Tag/binary, BepkEnc/binary, ReplyKeySection/binary, PayloadSection/binary>>,
    Wire = <<(byte_size(ReplyBody)):32/big, ReplyBody/binary>>,
    {SendTagset, ReceiveTagset, ReceiveTags} = session_tagsets(Ck2, KeyData, responder),
    {ok, Wire, #{
        role => responder,
        h => H2,
        ck => Ck2,
        key => Key2,
        send_tagset => SendTagset,
        receive_tagset => ReceiveTagset,
        receive_tags => ReceiveTags,
        remote_static => maps:get(remote_static, State),
        local_static_pub => maps:get(local_static_pub, State),
        local_static_priv => maps:get(local_static_priv, State),
        remote_eph_pub => maps:get(remote_eph_pub, State)
    }}.

-doc """
The New Session Reply tags the initiator expects to receive.

Input: `N` - how many tags to generate; `Ck` - the session's chain key
right after the new-session message was created (the same value the
responder derives when it opens that message). Output: the 8-byte tags,
in generation order. The responder's first reply tag is the head.
""".
-spec new_session_reply_tags(non_neg_integer(), binary()) -> [binary()].
new_session_reply_tags(N, Ck) ->
    TagsetKey = i2p_crypto:hkdf_sha256(Ck, <<>>, ?HKDF_SESSION_REPLY_TAGS, 32),
    Tagset0 = i2p_ratchet_tagset:next_session_tag_ratchet(
        i2p_ratchet_tagset:init(Ck, TagsetKey)
    ),
    {Tags, _Tagset} = i2p_ratchet_tagset:generate_tags(N, Tagset0),
    [Tag || {Tag, _Index} <- Tags].

-doc """
Handle a New Session Reply as the initiator.

Input: `Wire` - the reply body (`length(4) ‖ data`); `State` - the
initiator's session state (from `f:new_session_message/4`); `MyStaticPriv` /
`MyStaticPub` - the initiator's static key pair. Output: `{ok, PayloadBlocks,
NewState}` - the payload blocks the reply carried - or `error` when the
reply does not open under this key.
""".
-spec handle_new_session_reply(
    binary(),
    state(),
    i2p_crypto:x25519_private_key(),
    i2p_crypto:x25519_public_key()
) -> {ok, [payload_block()], state()} | error.
handle_new_session_reply(<<Len:32/big, Body:Len/binary>>, State, MyStaticPriv, MyStaticPub) when
    Len >= 56
->
    case Body of
        <<Tag:8/binary, BepkEnc:32/binary, ReplyKey:16/binary, PayloadSec/binary>> ->
            case i2p_elligator:decode(BepkEnc) of
                {ok, BobEphPub} ->
                    H1 = mixhash(mixhash(maps:get(h, State), Tag), BobEphPub),
                    SS1 = i2p_crypto:x25519_dh(maps:get(eph_priv, State), BobEphPub),
                    {Ck1, _K1} = i2p_crypto:mixkey(maps:get(ck, State), SS1),
                    SS2 = i2p_crypto:x25519_dh(MyStaticPriv, BobEphPub),
                    {Ck2, Key2} = i2p_crypto:mixkey(Ck1, SS2),
                    case
                        i2p_crypto:chacha20_poly1305_open(
                            Key2, zero_nonce(), ReplyKey, H1
                        )
                    of
                        {ok, <<>>} ->
                            H2 = mixhash(H1, ReplyKey),
                            KeyData = i2p_crypto:hkdf_sha256(Ck2, <<>>, <<>>, 64),
                            NSRKey = i2p_crypto:hkdf_sha256(
                                binary_part(KeyData, 32, 32), <<>>, ?HKDF_ATTACHPAYLOADKDF, 32
                            ),
                            case
                                i2p_crypto:chacha20_poly1305_open(
                                    NSRKey, zero_nonce(), PayloadSec, H2
                                )
                            of
                                {ok, Payload} ->
                                    case decode_payload_blocks(Payload) of
                                        {ok, PayloadBlocks} ->
                                            {SendTagset, ReceiveTagset, ReceiveTags} =
                                                session_tagsets(Ck2, KeyData, initiator),
                                            {ok, PayloadBlocks, #{
                                                role => initiator,
                                                h => H2,
                                                ck => Ck2,
                                                key => Key2,
                                                send_tagset => SendTagset,
                                                receive_tagset => ReceiveTagset,
                                                receive_tags => ReceiveTags,
                                                eph_priv => maps:get(eph_priv, State),
                                                remote_static => maps:get(remote_static, State),
                                                local_static_pub => MyStaticPub,
                                                local_static_priv => MyStaticPriv
                                            }};
                                        error ->
                                            error
                                    end;
                                error ->
                                    error
                            end;
                        _ ->
                            error
                    end;
                error ->
                    error
            end;
        _ ->
            error
    end;
handle_new_session_reply(_, _, _, _) ->
    error.

-doc """
Seal a payload in an existing-session message.

Input: `State` - an established session state (both sides hold one after
the New Session Reply); `Payload` - the payload byte sequence (see
`f:encode_payload_blocks/1`). Output: `{ok, Wire, NewState}` where `Wire`
is `tag(8) ‖ AEAD(payload)` - or `{error, tagset_empty}` when the send tag
set is exhausted.
""".
-spec existing_session_message(state(), binary()) ->
    {ok, binary(), state()} | {error, tagset_empty}.
existing_session_message(State, Payload) ->
    case i2p_ratchet_tagset:next_tag(maps:get(send_tagset, State)) of
        {ok, Index, Tag, Tagset1} ->
            case i2p_ratchet_tagset:symm_key(Index, Tagset1) of
                {ok, Key, Tagset2} ->
                    Ct = i2p_crypto:chacha20_poly1305_seal(Key, nonce(Index), Payload, Tag),
                    Body = <<Tag/binary, Ct/binary>>,
                    {ok, <<(byte_size(Body)):32/big, Body/binary>>, State#{send_tagset => Tagset2}};
                {error, missing_key} ->
                    {error, tagset_empty}
            end;
        {error, empty} ->
            {error, tagset_empty}
    end.

-doc """
Open an existing-session message.

Input: `Wire` - `tag(8) ‖ AEAD(payload)`; `State` - the receiving side's
session state. Output: `{ok, PayloadBlocks, NewState}` with the decoded
payload blocks, or `{error, NewState}` when the tag is unknown or the
message does not open. A tag is single-use: the returned state is
advanced even on error and must replace the old one, as i2pd consumes the
tag before decrypting.
""".
-spec handle_existing_session_message(binary(), state()) ->
    {ok, [payload_block()], state()} | {error, state()}.
handle_existing_session_message(<<Len:32/big, Body:Len/binary>>, State) when Len >= 24 ->
    <<Tag:8/binary, Ct/binary>> = Body,
    case maps:take(Tag, maps:get(receive_tags, State)) of
        {Index, RemainingTags} ->
            Tagset = maps:get(receive_tagset, State),
            case i2p_ratchet_tagset:symm_key(Index, Tagset) of
                {ok, Key, Tagset1} ->
                    case i2p_crypto:chacha20_poly1305_open(Key, nonce(Index), Ct, Tag) of
                        {ok, Payload} ->
                            case decode_payload_blocks(Payload) of
                                {ok, PayloadBlocks} ->
                                    {Tags1, Tagset2} = refill_receive_tags(
                                        Index, Tagset1, RemainingTags
                                    ),
                                    {ok, PayloadBlocks, State#{
                                        receive_tagset => Tagset2,
                                        receive_tags => trim_tags(Tags1, Index)
                                    }};
                                error ->
                                    {error, State#{receive_tags => RemainingTags}}
                            end;
                        error ->
                            {error, State#{receive_tags => RemainingTags}}
                    end;
                {error, missing_key} ->
                    {error, State#{receive_tags => RemainingTags}}
            end;
        error ->
            {error, State}
    end;
handle_existing_session_message(_, State) ->
    {error, State}.

%%%%%%% %%% Internal %%%%%%%

%% How many receive tags to keep generated ahead of the last message, and
%% how far behind it to trim the tag map (i2pd's MIN/MAX generated tags).
-define(TAG_WINDOW, 24).
-define(TAG_TRIM, 800).

%% The two tag sets after the New Session Reply: k_ab (initiator to
%% responder) and k_ba (responder to initiator), each ratcheted once, plus
%% the first window of receive tags as a tag-to-index map.
session_tagsets(Ck, KeyData, Role) ->
    Kab = i2p_ratchet_tagset:next_session_tag_ratchet(
        i2p_ratchet_tagset:init(Ck, binary_part(KeyData, 0, 32))
    ),
    Kba = i2p_ratchet_tagset:next_session_tag_ratchet(
        i2p_ratchet_tagset:init(Ck, binary_part(KeyData, 32, 32))
    ),
    {Send, Receive} =
        case Role of
            initiator -> {Kab, Kba};
            responder -> {Kba, Kab}
        end,
    {Tags, Receive1} = i2p_ratchet_tagset:generate_tags(?TAG_WINDOW, Receive),
    {Send, Receive1, maps:from_list(Tags)}.

%% The existing-session nonce: 4 zero bytes and the tag index, little endian.
nonce(Index) ->
    <<0:32, Index:64/little>>.

%% Keep the receive tag map a full window ahead of the last message index.
refill_receive_tags(Index, Tagset, Tags) ->
    Target = Index + ?TAG_WINDOW + 1,
    case maps:get(next_index, Tagset) < Target of
        true ->
            NewTags = i2p_ratchet_tagset:generate_tags(
                Target - maps:get(next_index, Tagset), Tagset
            ),
            {Generated, Tagset1} = NewTags,
            refill_receive_tags(Index, Tagset1, maps:merge(Tags, maps:from_list(Generated)));
        false ->
            {Tags, Tagset}
    end.

%% Drop tags far behind the last message index.
trim_tags(Tags, Index) ->
    Threshold = Index - ?TAG_TRIM,
    case Threshold > 0 of
        true -> maps:filter(fun(_Tag, I) -> I >= Threshold end, Tags);
        false -> Tags
    end.

%% The ratchet payload block type atom to its wire type number.
block_type_number(datetime) -> ?RATCHET_BLK_DATETIME;
block_type_number(session_id) -> ?RATCHET_BLK_SESSION_ID;
block_type_number(termination) -> ?RATCHET_BLK_TERMINATION;
block_type_number(options) -> ?RATCHET_BLK_OPTIONS;
block_type_number(next_key) -> ?RATCHET_BLK_NEXT_KEY;
block_type_number(ack) -> ?RATCHET_BLK_ACK;
block_type_number(ack_request) -> ?RATCHET_BLK_ACK_REQUEST;
block_type_number(garlic_clove) -> ?RATCHET_BLK_GARLIC_CLOVE;
block_type_number(padding) -> ?RATCHET_BLK_PADDING;
block_type_number({unknown, N}) -> N.

%% The ratchet payload block wire type number to its atom.
block_type(0) -> datetime;
block_type(1) -> session_id;
block_type(4) -> termination;
block_type(5) -> options;
block_type(7) -> next_key;
block_type(8) -> ack;
block_type(9) -> ack_request;
block_type(11) -> garlic_clove;
block_type(254) -> padding;
block_type(N) -> {unknown, N}.

decode_payload_blocks(<<>>, Acc) ->
    {ok, lists:reverse(Acc)};
decode_payload_blocks(<<Type:8, Size:16/big, Data:Size/binary, Rest/binary>>, Acc) ->
    decode_payload_blocks(Rest, [#{type => block_type(Type), data => Data} | Acc]);
decode_payload_blocks(_, _) ->
    error.

%% Noise IK initialisation, i2pd's InitNoiseIKState: h = SHA256(hh ‖ bpk) and
%% ck = protocolNameHash, where hh = SHA256(protocolNameHash).
noise_ik_init(RemoteStaticPub) ->
    NameHash = crypto:hash(sha256, ?PROTOCOL_NAME),
    Hh = crypto:hash(sha256, NameHash),
    {mixhash(Hh, RemoteStaticPub), NameHash}.

mixhash(H, Data) ->
    crypto:hash(sha256, <<H/binary, Data/binary>>).

zero_nonce() ->
    <<0:96>>.

%% The first tag of the New Session Reply tag set.
nrs_send_tag(Ck) ->
    hd(new_session_reply_tags(1, Ck)).

%% i2pd retries ephemeral key generation until Elligator can encode it.
ephemeral() ->
    {Pub, Priv} = i2p_crypto:x25519_keygen(),
    case i2p_elligator:encode(Pub, false, true) of
        {ok, Encoded} -> {Encoded, Pub, Priv};
        error -> ephemeral()
    end.
