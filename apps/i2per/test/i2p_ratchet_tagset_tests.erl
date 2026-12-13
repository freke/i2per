-module(i2p_ratchet_tagset_tests).

-include_lib("eunit/include/eunit.hrl").

%% A tag set after DH_INITIALIZE and the first session-tag ratchet.
tagset(RootKey, K) ->
    i2p_ratchet_tagset:next_session_tag_ratchet(i2p_ratchet_tagset:init(RootKey, K)).

%% The next RootKey is keydata[0:32] of DH_INITIALIZE, deterministic per input.
next_root_key_test() ->
    {RootKey, K} = keys(),
    Tagset = tagset(RootKey, K),
    ?assertEqual(
        i2p_ratchet_tagset:next_root_key(Tagset),
        i2p_ratchet_tagset:next_root_key(tagset(RootKey, K))
    ),
    ?assertEqual(32, byte_size(i2p_ratchet_tagset:next_root_key(Tagset))).

%% Two tag sets from the same root key and k produce the same tags: this is
%% the sender/receiver symmetry the session relies on.
tag_sequence_matches_test() ->
    {RootKey, K} = keys(),
    {Tags1, _} = i2p_ratchet_tagset:generate_tags(16, tagset(RootKey, K)),
    {Tags2, _} = i2p_ratchet_tagset:generate_tags(16, tagset(RootKey, K)),
    ?assertEqual(Tags1, Tags2),
    ?assertEqual(lists:seq(0, 15), [Index || {_Tag, Index} <- Tags1]),
    ?assertEqual(16, length(lists:usort([Tag || {Tag, _Index} <- Tags1]))).

%% Different k values give different tag sequences (the two directions).
directions_differ_test() ->
    {RootKey, K} = keys(),
    {Tags1, _} = i2p_ratchet_tagset:generate_tags(8, tagset(RootKey, K)),
    {Tags2, _} = i2p_ratchet_tagset:generate_tags(8, tagset(RootKey, <<K/binary, 1>>)),
    ?assertNotEqual([Tag || {Tag, _} <- Tags1], [Tag || {Tag, _} <- Tags2]).

%% The symmetric key for an index does not depend on the order the indices
%% are requested in.
symm_key_out_of_order_test() ->
    {RootKey, K} = keys(),
    Expected = in_order_keys(6, tagset(RootKey, K)),
    {ok, K5, T5} = i2p_ratchet_tagset:symm_key(5, tagset(RootKey, K)),
    {ok, K3, T3} = i2p_ratchet_tagset:symm_key(3, T5),
    {ok, K1, _T1} = i2p_ratchet_tagset:symm_key(1, T3),
    ?assertEqual(maps:get(5, Expected), K5),
    ?assertEqual(maps:get(3, Expected), K3),
    ?assertEqual(maps:get(1, Expected), K1).

%% A key consumed out of order is gone from the intermediate store.
symm_key_missing_test() ->
    {RootKey, K} = keys(),
    {ok, _K5, T5} = i2p_ratchet_tagset:symm_key(5, tagset(RootKey, K)),
    {ok, _K3, T3} = i2p_ratchet_tagset:symm_key(3, T5),
    ?assertEqual({error, missing_key}, i2p_ratchet_tagset:symm_key(3, T3)).

%% Generating tags advances the index by exactly the number generated.
generate_tags_advances_index_test() ->
    {RootKey, K} = keys(),
    {Tags, Tagset} = i2p_ratchet_tagset:generate_tags(4, tagset(RootKey, K)),
    ?assertEqual(4, length(Tags)),
    ?assertEqual(4, maps:get(next_index, Tagset)).

%% The symmetric keys, requested in order, are all distinct.
symm_keys_distinct_test() ->
    {RootKey, K} = keys(),
    Keys = maps:values(in_order_keys(8, tagset(RootKey, K))),
    ?assertEqual(8, length(lists:usort(Keys))).

%% Cross-check of both chains against i2pd's algorithm, re-derived from
%% libi2pd/ECIESX25519AEADRatchetSession.cpp (RatchetTagSet::DHInitialize,
%% NextSessionTagRatchet, GetNextSessionTag, GetSymmKey). The self-consistency
%% tests above cannot catch a mistake shared by both of our sides; this can.
i2pd_tag_vector_test() ->
    Tagset0 = i2p_ratchet_tagset:init(
        i2pd_tagset_root_key(),
        i2pd_tagset_key()
    ),
    Tagset = i2p_ratchet_tagset:next_session_tag_ratchet(Tagset0),
    {Tags, _} = i2p_ratchet_tagset:generate_tags(3, Tagset),
    ?assertEqual(
        [<<"27B3D9D15B51FE7A">>, <<"C8FAE3B30036FE16">>, <<"CAB2700215726E73">>],
        [binary:encode_hex(Tag) || {Tag, _Index} <- Tags]
    ).

i2pd_symm_key_vector_test() ->
    Tagset0 = i2p_ratchet_tagset:init(
        i2pd_tagset_root_key(),
        i2pd_tagset_key()
    ),
    {Keys, _} = lists:foldl(
        fun(Index, {Acc, T}) ->
            {ok, Key, T1} = i2p_ratchet_tagset:symm_key(Index, T),
            {Acc ++ [binary:encode_hex(Key)], T1}
        end,
        {[], Tagset0},
        lists:seq(0, 3)
    ),
    ?assertEqual(
        [
            <<"4C3553893B9F18194C55FB2892C513B19CFABF7D937B0B49C78D6C093BBCDCBA">>,
            <<"A8C0530069C5730FAA1362EFCBFCEC7284B625EF69A5B69A3E6A58DDC9B82C7C">>,
            <<"C6931C15E8ACB7976CCB5DAF08884541A849650404D97A2BB37C44B4200B4CB5">>,
            <<"CC3CF1395CBA2F6FF1F85E0B90FD04A818A893AB31E8E4762D00F721DC54F75D">>
        ],
        Keys
    ).

i2pd_tagset_root_key() ->
    binary:decode_hex(<<"71D8934BD5A67813412A3F3F6D1E8C016C5F7750E3B9325C3246FB54E923C479">>).

i2pd_tagset_key() ->
    binary:decode_hex(<<"DEC6A505814C8BB834918BB2F56F1E1E67004C7B43C731359F594F525EDAE599">>).

keys() ->
    {crypto:strong_rand_bytes(32), crypto:strong_rand_bytes(32)}.

in_order_keys(N, Tagset) ->
    {Keys, _} = lists:foldl(
        fun(Index, {Acc, T}) ->
            {ok, Key, T1} = i2p_ratchet_tagset:symm_key(Index, T),
            {Acc#{Index => Key}, T1}
        end,
        {#{}, Tagset},
        lists:seq(0, N - 1)
    ),
    Keys.
