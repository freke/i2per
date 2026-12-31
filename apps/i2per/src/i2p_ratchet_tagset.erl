-module(i2p_ratchet_tagset).

-moduledoc """
Ratchet tag sets: the session tags and symmetric keys of an established
ECIES-X25519-AEAD-Ratchet session.

After the New Session Reply both sides hold two tag sets: one for the
messages they send and one for the messages they receive
(`m:i2p_ratchet`). A tag set produces two independent chains
(libi2pd/ECIESX25519AEADRatchetSession.cpp, `RatchetTagSet`):

- the *session tags*, 8-byte identifiers placed at the front of every
  existing-session message, one per message, generated from
  `sessTag_ck` with `SESSTAG_CONSTANT`;
- the *symmetric keys*, one per message index, generated from
  `symmKey_ck` by the `SymmetricRatchet` step.

Both chains start from `DH_INITIALIZE(rootKey, k)` and are deterministic:
the sender's tag set for a direction and the receiver's tag set for the
same direction produce the same tags and keys at the same index. Keys
for indices skipped out of order are kept so a late message still opens.

## Usage

```erlang
Tagset0 = i2p_ratchet_tagset:init(RootKey, K),
Tagset1 = i2p_ratchet_tagset:next_session_tag_ratchet(Tagset0),
{ok, Index, Tag, Tagset2} = i2p_ratchet_tagset:next_tag(Tagset1),
{ok, Key, Tagset3} = i2p_ratchet_tagset:symm_key(Index, Tagset2).
```
""".

-export([
    init/2,
    next_session_tag_ratchet/1,
    next_tag/1,
    symm_key/2,
    generate_tags/2,
    next_root_key/1
]).

-export_type([tagset/0]).

-type tagset() :: map().

%% HKDF info strings (i2pd ECIESX25519AEADRatchetSession.cpp).
-define(HKDF_KDFDHRatchetStep, <<"KDFDHRatchetStep">>).
-define(HKDF_TAGANDKEYGENKEYS, <<"TagAndKeyGenKeys">>).
-define(HKDF_STINITIALIZATION, <<"STInitialization">>).
-define(HKDF_SESSION_TAGKEYGEN, <<"SessionTagKeyGen">>).
-define(HKDF_SYMMETRIC_RATCHET, <<"SymmetricRatchet">>).

%% The tag chain is exhausted at 65535 tags (i2pd).
-define(MAX_TAGS, 65535).

-doc """
Initialise a tag set: `DH_INITIALIZE(RootKey, K)`.

Input: `RootKey` - the session's chaining key `Ck`; `K` - the 32-byte
key-material half (`k_ab` for the initiator-to-destination direction,
`k_ba` for the other). Output: the tag set, before
`f:next_session_tag_ratchet/1`.
""".
-spec init(binary(), binary()) -> tagset().
init(RootKey, K) ->
    KeyData = hkdf(RootKey, K, ?HKDF_KDFDHRatchetStep, 64),
    SessionTagKeyData = hkdf(
        binary_part(KeyData, 32, 32), <<>>, ?HKDF_TAGANDKEYGENKEYS, 64
    ),
    #{
        next_root_key => binary_part(KeyData, 0, 32),
        sess_tag_key_data => SessionTagKeyData,
        sess_tag_constant => <<>>,
        next_index => 0,
        symm_key_ck => binary_part(SessionTagKeyData, 32, 32),
        current_symm_key => <<>>,
        next_symm_key_index => 0,
        intermediate => #{}
    }.

-doc """
The next root key `keydata[0:31]` from `f:init/2`, used by the DH ratchet.
""".
-spec next_root_key(tagset()) -> binary().
next_root_key(Tagset) ->
    maps:get(next_root_key, Tagset).

-doc """
Ratchet the session tag chain: `NextSessionTagRatchet`.

`[sessTag_ck, sesstag_constant] = HKDF(sessTag_ck, ZEROLEN,
"STInitialization", 64)`; the constant is kept and the index restarts at
0. Called once after `f:init/2` and again for every new tag set.
""".
-spec next_session_tag_ratchet(tagset()) -> tagset().
next_session_tag_ratchet(Tagset) ->
    %% i2pd hands OpenSSL the 64-byte buffer as salt but only its first 32
    %% bytes are used.
    KeyData = hkdf(
        binary_part(maps:get(sess_tag_key_data, Tagset), 0, 32),
        <<>>,
        ?HKDF_STINITIALIZATION,
        64
    ),
    Tagset#{
        sess_tag_key_data => KeyData,
        sess_tag_constant => binary_part(KeyData, 32, 32),
        next_index => 0
    }.

-doc """
Generate the next session tag.

Output: `{ok, Index, Tag, Tagset}` - the message index the tag belongs
to, the 8-byte tag - or `{error, empty}` when the 65535-tag chain is
exhausted.
""".
-spec next_tag(tagset()) -> {ok, non_neg_integer(), binary(), tagset()} | {error, empty}.
next_tag(Tagset) ->
    Index = maps:get(next_index, Tagset),
    case Index + 1 >= ?MAX_TAGS of
        true ->
            {error, empty};
        false ->
            KeyData = hkdf(
                binary_part(maps:get(sess_tag_key_data, Tagset), 0, 32),
                maps:get(sess_tag_constant, Tagset),
                ?HKDF_SESSION_TAGKEYGEN,
                64
            ),
            {ok, Index, binary_part(KeyData, 32, 8), Tagset#{
                sess_tag_key_data => KeyData, next_index => Index + 1
            }}
    end.

-doc """
Generate `N` session tags.

Output: `{Tags, Tagset}` with `Tags = [{Tag, Index}]`, suitable for a
tag-to-index lookup map.
""".
-spec generate_tags(non_neg_integer(), tagset()) -> {[{binary(), non_neg_integer()}], tagset()}.
generate_tags(N, Tagset) ->
    generate_tags(N, Tagset, []).

-doc """
The symmetric key for a message index.

The key chain is ratcheted lazily to the requested index and the keys
for the indices passed on the way are kept, so an out-of-order request
still finds its key (`{error, missing_key}` when it was already
consumed).
""".
-spec symm_key(non_neg_integer(), tagset()) -> {ok, binary(), tagset()} | {error, missing_key}.
symm_key(Index, Tagset) ->
    Next = maps:get(next_symm_key_index, Tagset),
    case Index >= Next of
        true ->
            {Current, Num, Next1, Intermediate} = symm_key_start(Index, Next, Tagset),
            {Current1, Next2, Intermediate1} = symm_ratchet(
                Num, Current, Next1, Intermediate
            ),
            {ok, binary_part(Current1, 32, 32), Tagset#{
                current_symm_key => Current1,
                next_symm_key_index => Next2,
                intermediate => Intermediate1
            }};
        false ->
            case maps:take(Index, maps:get(intermediate, Tagset)) of
                {Key, Intermediate} ->
                    {ok, Key, Tagset#{intermediate => Intermediate}};
                error ->
                    {error, missing_key}
            end
    end.

%%%%%%% %%% Internal %%%%%%%

generate_tags(0, Tagset, Acc) ->
    {lists:reverse(Acc), Tagset};
generate_tags(N, Tagset, Acc) ->
    case next_tag(Tagset) of
        {ok, Index, Tag, Tagset1} ->
            generate_tags(N - 1, Tagset1, [{Tag, Index} | Acc]);
        {error, empty} ->
            {lists:reverse(Acc), Tagset}
    end.

%% The first symmetric key step also initialises the chain: i2pd ratchets
%% `symmKey_ck` once before serving index 0.
symm_key_start(_Index, 0, Tagset) ->
    KeyData = hkdf(maps:get(symm_key_ck, Tagset), <<>>, ?HKDF_SYMMETRIC_RATCHET, 64),
    {KeyData, _Index, 1, #{}};
symm_key_start(Index, Next, Tagset) ->
    {maps:get(current_symm_key, Tagset), Index + 1 - Next, Next, maps:get(intermediate, Tagset)}.

%% Ratchet `N` steps, remembering the key of every index we pass: the last
%% step's key is the requested one, the earlier ones are intermediate.
symm_ratchet(0, Current, Next, Intermediate) ->
    {Current, Next, Intermediate};
symm_ratchet(N, Current, Next, Intermediate) ->
    %% Only the first 32 bytes of the 64-byte buffer are the salt.
    KeyData = hkdf(binary_part(Current, 0, 32), <<>>, ?HKDF_SYMMETRIC_RATCHET, 64),
    Intermediate1 =
        case N > 1 of
            true -> Intermediate#{Next => binary_part(KeyData, 32, 32)};
            false -> Intermediate
        end,
    symm_ratchet(N - 1, KeyData, Next + 1, Intermediate1).

hkdf(Salt, IKM, Info, Len) ->
    i2p_crypto:hkdf_sha256(Salt, IKM, Info, Len).
