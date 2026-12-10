-module(i2p_tunnel_tests).

-include_lib("eunit/include/eunit.hrl").

%%%%%%%%% Build request record %%%%%%%%%

build_request_record_basic_test() ->
    RecvID = 1234,
    NextID = 5678,
    NextHash = crypto:strong_rand_bytes(32),
    Rec = i2p_tunnel:build_request_record(RecvID, NextID, NextHash, #{}),
    ?assertEqual(154, byte_size(Rec)),
    <<R:32/big, N:32/big, HHash:32/binary, _Flag:8, _Rest/binary>> = Rec,
    ?assertEqual(RecvID, R),
    ?assertEqual(NextID, N),
    ?assertEqual(NextHash, HHash).

build_request_record_gateway_endpoint_test() ->
    Rec = i2p_tunnel:build_request_record(
        1,
        2,
        crypto:strong_rand_bytes(32),
        #{gateway => true, endpoint => true}
    ),
    <<_:64/big, _H:32/binary, Flag:8, _/binary>> = Rec,
    ?assertEqual(16#C0, Flag band 16#C0).

%%%%%%%%% Single-hop layer encrypt/decrypt roundtrip %%%%%%%%%

single_hop_layer_roundtrip_test() ->
    LK = crypto:strong_rand_bytes(32),
    IVK = crypto:strong_rand_bytes(32),
    TunnelID = 42,
    Payload = crypto:strong_rand_bytes(1024),
    Msg = <<TunnelID:32/big, Payload/binary>>,
    Enc = i2p_tunnel:encrypt_layer(Msg, LK, IVK),
    ?assertEqual(1028, byte_size(Enc)),
    Dec = i2p_tunnel:decrypt_layer(Enc, LK, IVK),
    ?assertEqual(Msg, Dec).

single_hop_layer_different_keys_test() ->
    LK = crypto:strong_rand_bytes(32),
    IVK = crypto:strong_rand_bytes(32),
    LK2 = crypto:strong_rand_bytes(32),
    IVK2 = crypto:strong_rand_bytes(32),
    Body = crypto:strong_rand_bytes(1024),
    Msg = <<1:32, Body/binary>>,
    Enc = i2p_tunnel:encrypt_layer(Msg, LK, IVK),
    Dec = i2p_tunnel:decrypt_layer(Enc, LK2, IVK2),
    ?assertNotEqual(Msg, Dec).

%%%%%%%%% Outbound gateway prep + participant-encrypt chain %%%%%%%%%

%%
%% Spec semantics (tunnel-message spec, "Participant Processing"): every
%% transit participant ENCRYPTS one layer; the outbound gateway pre-applies
%% the inverse (iterative CBC decreptions, endpoint's key first), so the
%% plaintext pops out exactly at the endpoint after its own encryption.
%%

multi_hop_obgw_participant_roundtrip_test() ->
    NHops = 3,
    Hops = [
        #{
            layer_key => crypto:strong_rand_bytes(32),
            iv_key => crypto:strong_rand_bytes(32)
        }
     || _ <- lists:seq(1, NHops)
    ],
    Body = crypto:strong_rand_bytes(1024),
    PlainFrame = <<77:32, Body/binary>>,
    Wire0 = i2p_tunnel:obgw_prep(PlainFrame, Hops),
    ?assertEqual(1028, byte_size(Wire0)),
    %% Each participant encrypts one layer in forward order
    Final = lists:foldl(
        fun(Hop, M) ->
            {ok, M1} = i2p_tunnel:process_tunnel_data(M, Hop, 77, <<0, 0, 0, 0>>),
            M1
        end,
        Wire0,
        Hops
    ),
    %% After the endpoint's own encryption the gateway's plaintext is back
    %% (the tunnel ID field was rewritten by the last participant)
    <<_:32/big, FinalIV:16/binary, FinalData:1008/binary>> = Final,
    <<_:32/big, OrigIV:16/binary, OrigData:1008/binary>> = PlainFrame,
    ?assertEqual({OrigIV, OrigData}, {FinalIV, FinalData}).

%%%%%%%%% Inbound gateway single layer + endpoint unwrap roundtrip %%%%%%%%%

multi_hop_ibgw_ibep_roundtrip_test() ->
    NHops = 3,
    Hops = [
        #{
            layer_key => crypto:strong_rand_bytes(32),
            iv_key => crypto:strong_rand_bytes(32)
        }
     || _ <- lists:seq(1, NHops)
    ],
    IV = crypto:strong_rand_bytes(16),
    Body = crypto:strong_rand_bytes(1008),
    PlainFrame = <<88:32, IV/binary, Body/binary>>,
    %% The inbound gateway applies ONE layer (its own keys) and forwards
    [#{layer_key := LK1, iv_key := IVK1} | Rest] = Hops,
    Wire1 = i2p_tunnel:encrypt_layer(PlainFrame, LK1, IVK1),
    %% Intermediate participants each add their layer
    Final =
        lists:foldl(
            fun(Hop, M) ->
                {ok, M1} = i2p_tunnel:process_tunnel_data(M, Hop, 88, <<0, 0, 0, 0>>),
                M1
            end,
            Wire1,
            Rest
        ),
    %% The creator-endpoint unwinds everything in reverse order
    {ok, Plain} = i2p_tunnel:ibep_unwrap(Final, Hops),
    ?assertEqual(PlainFrame, Plain).

%%%%%%%%% process_tunnel_data (participant encrypts one layer) %%%%%%%%%

process_tunnel_data_roundtrip_test() ->
    LK = crypto:strong_rand_bytes(32),
    IVK = crypto:strong_rand_bytes(32),
    HopConfig = #{layer_key => LK, iv_key => IVK},
    NextID = 9999,
    MsgID = crypto:strong_rand_bytes(4),
    Body = crypto:strong_rand_bytes(1024),
    Msg = <<123:32, Body/binary>>,
    {ok, Forward} = i2p_tunnel:process_tunnel_data(Msg, HopConfig, NextID, MsgID),
    ?assertEqual(1028, byte_size(Forward)),
    <<FwdID:32/big, _/binary>> = Forward,
    ?assertEqual(NextID, FwdID),
    %% decrypt_layer is the exact inverse of the participant step: the
    %% original IV and payload come back, only the tunnel ID stays rewritten
    Dec = i2p_tunnel:decrypt_layer(Forward, LK, IVK),
    <<_:32/big, DecIV:16/binary, DecData:1008/binary>> = Dec,
    <<_:32/big, OrigIV:16/binary, OrigData:1008/binary>> = Msg,
    ?assertEqual({OrigIV, OrigData}, {DecIV, DecData}).

process_tunnel_data_wrong_size_test() ->
    HopConfig = #{layer_key => <<0:256>>, iv_key => <<0:256>>},
    ?assertEqual(error, i2p_tunnel:process_tunnel_data(<<0:100>>, HopConfig, 1, <<0, 0, 0, 0>>)).

%%%%%%%%% Gateway fragmentation roundtrip (local delivery) %%%%%%%%%

gateway_local_single_fragment_test() ->
    TunnelID = 42,
    Msg = crypto:strong_rand_bytes(100),
    FragMap0 = #{},
    {ok, WireMsg, _State1} = i2p_tunnel:gateway(TunnelID, local, undefined, Msg, #{
        frag_map => FragMap0
    }),
    ?assertEqual(1028, byte_size(WireMsg)),
    <<GotTID:32/big, IV:16/binary, EncPayload:1008/binary>> = WireMsg,
    ?assertEqual(TunnelID, GotTID),
    %% Verify checksum: the first 4 bytes of SHA-256(fragments || IV), where
    %% the fragments start after the 0x00 delimiter (i2pd's convention).
    <<Cksum:4/binary, Rest:1004/binary>> = EncPayload,
    [_, Fragments] = binary:split(Rest, <<0>>),
    Hash = crypto:hash(sha256, <<Fragments/binary, IV/binary>>),
    <<CksumExpected:4/binary, _/binary>> = Hash,
    ?assertEqual(CksumExpected, Cksum).

gateway_local_empty_msg_test() ->
    ?assertEqual(done, i2p_tunnel:gateway(1, local, undefined, <<>>, #{})).

gateway_local_multi_fragment_test() ->
    TunnelID = 42,
    %% A message larger than one fragment can hold for local delivery
    %% MaxDataNoID = 1003 - 1(flag) - 0(base) - 2(size) = 1000
    %% First fragmented: MaxData = 1000 - 4(msgID) = 996
    %% Follow-on: MaxData = 1000 - 4(msgID) = 996
    %% 2000 bytes needs 3 fragments: 996 + 996 + 8
    Msg = crypto:strong_rand_bytes(2000),
    FragMap0 = #{},
    {ok, Wire1, State1} = i2p_tunnel:gateway(TunnelID, local, undefined, Msg, #{
        frag_map => FragMap0
    }),
    ?assertEqual(1028, byte_size(Wire1)),
    %% Second fragment
    {ok, Wire2, State2} = i2p_tunnel:gateway(TunnelID, local, undefined, <<>>, State1),
    ?assertEqual(1028, byte_size(Wire2)),
    %% Third fragment
    {ok, Wire3, State3} = i2p_tunnel:gateway(TunnelID, local, undefined, <<>>, State2),
    ?assertEqual(1028, byte_size(Wire3)),
    %% Fourth call should be done
    ?assertEqual(done, i2p_tunnel:gateway(TunnelID, local, undefined, <<>>, State3)).

%%%%%%%%% Gateway tunnel delivery %%%%%%%%%

gateway_tunnel_first_fragment_test() ->
    TunnelID = 42,
    TargetHash = crypto:strong_rand_bytes(32),
    Target = {9999, TargetHash},
    Msg = crypto:strong_rand_bytes(100),
    FragMap0 = #{},
    {ok, Wire, _State} = i2p_tunnel:gateway(TunnelID, tunnel, Target, Msg, #{frag_map => FragMap0}),
    ?assertEqual(1028, byte_size(Wire)),
    <<GotTID:32/big, _/binary>> = Wire,
    ?assertEqual(TunnelID, GotTID).

%%%%%%%%% Gateway router delivery %%%%%%%%%

gateway_router_first_fragment_test() ->
    TunnelID = 42,
    TargetHash = crypto:strong_rand_bytes(32),
    Msg = crypto:strong_rand_bytes(100),
    FragMap0 = #{},
    {ok, Wire, _State} = i2p_tunnel:gateway(TunnelID, router, TargetHash, Msg, #{
        frag_map => FragMap0
    }),
    ?assertEqual(1028, byte_size(Wire)).

%%%%%%%%% parse_tunnel_data roundtrip with gateway output %%%%%%%%%

parse_tunnel_data_local_roundtrip_test() ->
    TunnelID = 42,
    Msg = crypto:strong_rand_bytes(50),
    FragMap0 = #{},
    {ok, WireMsg, _State} = i2p_tunnel:gateway(TunnelID, local, undefined, Msg, #{
        frag_map => FragMap0
    }),
    %% Extract IV and EncPayload from the 1028-byte wire message
    <<_:32/big, IV:16/binary, EncPayload:1008/binary>> = WireMsg,
    FragMap1 = #{},
    case i2p_tunnel:parse_tunnel_data(EncPayload, IV, FragMap1) of
        {ok, Fragments, _FragMap2} ->
            ?assert(length(Fragments) >= 1),
            First = hd(Fragments),
            ?assertEqual(Msg, maps:get(data, First));
        error ->
            ?assert(false)
    end.

parse_tunnel_data_checksum_error_test() ->
    Payload = crypto:strong_rand_bytes(1004),
    IV = crypto:strong_rand_bytes(16),
    ?assertEqual(error, i2p_tunnel:parse_tunnel_data(Payload, IV, #{})).

parse_tunnel_data_wrong_size_test() ->
    ?assertEqual(error, i2p_tunnel:parse_tunnel_data(<<0:800>>, crypto:strong_rand_bytes(16), #{})).

%%%%%%%%% Gateway + parse roundtrip (tunnel delivery, multi-fragment) %%%%%%%%%

gateway_tunnel_multi_fragment_roundtrip_test() ->
    TunnelID = 42,
    TargetHash = crypto:strong_rand_bytes(32),
    Target = {9999, TargetHash},
    %% Tunnel first fragment header = 1(flag) + 4(tunID) + 32(hash) + 4(msgID) + 2(size) = 43
    %% MaxDataNoID first = 1003 - 43 = 960; follow-on MaxDataNoID = 1003 - 7 = 996
    %% 2000 bytes needs 3 fragments: 960 + 996 + 44
    Msg = crypto:strong_rand_bytes(2000),
    FragMap0 = #{},
    {ok, Wire1, State1} = i2p_tunnel:gateway(TunnelID, tunnel, Target, Msg, #{frag_map => FragMap0}),
    {ok, Wire2, State2} = i2p_tunnel:gateway(TunnelID, tunnel, Target, <<>>, State1),
    {ok, Wire3, State3} = i2p_tunnel:gateway(TunnelID, tunnel, Target, <<>>, State2),
    ?assertEqual(done, i2p_tunnel:gateway(TunnelID, tunnel, Target, <<>>, State3)),
    %% Parse all fragments
    <<_:32/big, IV1:16/binary, Payload1:1008/binary>> = Wire1,
    <<_:32/big, IV2:16/binary, Payload2:1008/binary>> = Wire2,
    <<_:32/big, IV3:16/binary, Payload3:1008/binary>> = Wire3,
    {ok, Frag1, FragMap1} = i2p_tunnel:parse_tunnel_data(Payload1, IV1, FragMap0),
    {ok, Frag2, FragMap2} = i2p_tunnel:parse_tunnel_data(Payload2, IV2, FragMap1),
    {ok, Frag3, _FragMap3} = i2p_tunnel:parse_tunnel_data(Payload3, IV3, FragMap2),
    %% Frag1 should be first, Frag2/Frag3 follow-on
    First = hd(Frag1),
    ?assertEqual(first, maps:get(type, First)),
    %% Reassemble
    AllData = [maps:get(data, F) || F <- Frag1 ++ Frag2 ++ Frag3],
    Reassembled = list_to_binary(AllData),
    ?assertEqual(Msg, Reassembled).

%%%%%%%%% parse_tunnel_data + reassemble multi-fragment %%%%%%%%%

parse_tunnel_data_reassemble_multi_fragment_test() ->
    TunnelID = 42,
    TargetHash = crypto:strong_rand_bytes(32),
    Target = {9999, TargetHash},
    Msg = crypto:strong_rand_bytes(2000),
    FragMap0 = #{},
    {ok, Wire1, State1} = i2p_tunnel:gateway(TunnelID, tunnel, Target, Msg, #{frag_map => FragMap0}),
    {ok, Wire2, State2} = i2p_tunnel:gateway(TunnelID, tunnel, Target, <<>>, State1),
    {ok, Wire3, State3} = i2p_tunnel:gateway(TunnelID, tunnel, Target, <<>>, State2),
    ?assertEqual(done, i2p_tunnel:gateway(TunnelID, tunnel, Target, <<>>, State3)),
    <<_:32/big, IV1:16/binary, Payload1:1008/binary>> = Wire1,
    <<_:32/big, IV2:16/binary, Payload2:1008/binary>> = Wire2,
    <<_:32/big, IV3:16/binary, Payload3:1008/binary>> = Wire3,
    {ok, Frag1, FragMap1} = i2p_tunnel:parse_tunnel_data(Payload1, IV1, FragMap0),
    {ok, Frag2, FragMap2} = i2p_tunnel:parse_tunnel_data(Payload2, IV2, FragMap1),
    {ok, Frag3, FragMap3} = i2p_tunnel:parse_tunnel_data(Payload3, IV3, FragMap2),
    {Msgs, _FragMap4} = i2p_tunnel_relay:reassemble(Frag1 ++ Frag2 ++ Frag3, FragMap3),
    ?assertEqual([Msg], Msgs).

%%%%%%%%% process_otbrm rejects mismatched lengths %%%%%%%%%

process_otbrm_mismatched_lengths_test() ->
    ?assertEqual(error, i2p_tunnel:process_otbrm([<<0:218>>, <<0:218>>], [#{record_index => 0}])).

%%%%%%%%% encrypt_layer rejects wrong size %%%%%%%%%

encrypt_layer_wrong_size_test() ->
    ?assertError(badarg, i2p_tunnel:encrypt_layer(<<0:100>>, <<0:32>>, <<0:32>>)).

%%%%%%%%% decrypt_layer rejects wrong size %%%%%%%%%

decrypt_layer_wrong_size_test() ->
    ?assertError(badarg, i2p_tunnel:decrypt_layer(<<0:100>>, <<0:32>>, <<0:32>>)).

%%%%%%%%% Z9K8HX7: malformed/out-of-order fragments do not crash %%%%%%%%%

%% A checksum-valid frame whose body has no 0x00 delimiter fails to parse.
z9k8hx7_checksum_valid_bad_fragment_list_test() ->
    IV = crypto:strong_rand_bytes(16),
    Rest = binary:copy(<<1>>, 1004),
    <<Cksum:4/binary, _/binary>> = crypto:hash(sha256, <<Rest/binary, IV/binary>>),
    Payload = <<Cksum/binary, Rest/binary>>,
    ?assertEqual(error, i2p_tunnel:parse_tunnel_data(Payload, IV, #{})).

%% A follow-on flagged last with missing earlier fragments does not raise badkey.
z9k8hx7_out_of_order_fragments_no_crash_test() ->
    TunnelID = 42,
    TargetHash = crypto:strong_rand_bytes(32),
    Target = {9999, TargetHash},
    Msg = crypto:strong_rand_bytes(2000),
    FragMap0 = #{},
    {ok, Wire1, State1} = i2p_tunnel:gateway(TunnelID, tunnel, Target, Msg, #{frag_map => FragMap0}),
    {ok, Wire2, State2} = i2p_tunnel:gateway(TunnelID, tunnel, Target, <<>>, State1),
    {ok, Wire3, State3} = i2p_tunnel:gateway(TunnelID, tunnel, Target, <<>>, State2),
    ?assertEqual(done, i2p_tunnel:gateway(TunnelID, tunnel, Target, <<>>, State3)),
    <<_:32/big, IV1:16/binary, Payload1:1008/binary>> = Wire1,
    <<_:32/big, _IV2:16/binary, _Payload2:1008/binary>> = Wire2,
    <<_:32/big, IV3:16/binary, Payload3:1008/binary>> = Wire3,
    %% Parse first and last only, skipping the middle fragment.
    {ok, Frag1, FragMap1} = i2p_tunnel:parse_tunnel_data(Payload1, IV1, FragMap0),
    {ok, Frag3, FragMap3} = i2p_tunnel:parse_tunnel_data(Payload3, IV3, FragMap1),
    %% Must not raise; incomplete piece set yields no message.
    {Msgs, _} = i2p_tunnel_relay:reassemble(Frag1 ++ Frag3, FragMap3),
    ?assertEqual([], Msgs).

%% Only the last fragment arriving yields no message and no crash.
z9k8hx7_last_fragment_alone_no_crash_test() ->
    TunnelID = 42,
    TargetHash = crypto:strong_rand_bytes(32),
    Target = {9999, TargetHash},
    Msg = crypto:strong_rand_bytes(2000),
    FragMap0 = #{},
    {ok, Wire1, State1} = i2p_tunnel:gateway(TunnelID, tunnel, Target, Msg, #{frag_map => FragMap0}),
    {ok, Wire2, State2} = i2p_tunnel:gateway(TunnelID, tunnel, Target, <<>>, State1),
    {ok, Wire3, State3} = i2p_tunnel:gateway(TunnelID, tunnel, Target, <<>>, State2),
    ?assertEqual(done, i2p_tunnel:gateway(TunnelID, tunnel, Target, <<>>, State3)),
    <<_:32/big, _IV1:16/binary, _Payload1:1008/binary>> = Wire1,
    <<_:32/big, _IV2:16/binary, _Payload2:1008/binary>> = Wire2,
    <<_:32/big, IV3:16/binary, Payload3:1008/binary>> = Wire3,
    {ok, Frag3, FragMap3} = i2p_tunnel:parse_tunnel_data(Payload3, IV3, #{}),
    {Msgs, _} = i2p_tunnel_relay:reassemble(Frag3, FragMap3),
    ?assertEqual([], Msgs).

%%%%%%%%% Prop168: build options (m/r/l) and the `b` reply %%%%%%%%%

parse_build_options_test() ->
    %% A "m=20" build-options Mapping ("m=20" encoded by
    %% `m:i2p_router_info:encode_mapping_pair/2`) followed by random padding:
    %% `Size ‖ KeyLen ‖ key ‖ $= ‖ ValLen ‖ value ‖ $;`.
    Pairs = <<1, $m, $=, 2, $2, $0, $;>>,
    Map = i2p_tunnel:parse_build_options(<<(byte_size(Pairs)):16/big, Pairs/binary, "pad">>),
    ?assertEqual(#{<<"m">> => <<"20">>}, Map).

parse_build_options_empty_test() ->
    ?assertEqual(#{}, i2p_tunnel:parse_build_options(<<0:16, "pad">>)).

apply_build_reply_bandwidth_reply_test() ->
    %% Request carried `m`, so the hop replies with the Prop168 `b` option:
    %% `encode_mapping(#{<<"b">> => integer_to_binary(42)})` =
    %% `7:16, 1, $b, $=, 2, $4, $2, $;` at the start of the 202-byte plaintext.
    RK = crypto:strong_rand_bytes(32),
    Hf = crypto:strong_rand_bytes(32),
    HopInfo = #{
        record_index => 0,
        reply_key => RK,
        noise_h => Hf,
        request_options => #{<<"m">> => <<"10">>}
    },
    [Own | _] =
        i2p_tunnel:apply_build_reply(HopInfo, 0, [crypto:strong_rand_bytes(218)], 42),
    {ok, Plain} = i2p_ecies:decrypt_reply_record(RK, Own, Hf, 0),
    ?assertMatch(<<7:16, 1, $b, $=, 2, $4, $2, $;>>, binary:part(Plain, 0, 9)),
    ?assertEqual(202, byte_size(Plain)).

apply_build_reply_no_bandwidth_when_no_m_or_r_test() ->
    %% Request carried only `l` (a limit, not a request): no `b` in the reply
    %% plaintext — the leading Mapping is empty and the ret code sits at
    %% offset 201.
    RK = crypto:strong_rand_bytes(32),
    Hf = crypto:strong_rand_bytes(32),
    HopInfo = #{
        record_index => 0,
        reply_key => RK,
        noise_h => Hf,
        request_options => #{<<"l">> => <<"5">>}
    },
    [Own] = i2p_tunnel:apply_build_reply(HopInfo, 0, [crypto:strong_rand_bytes(218)], 42),
    {ok, Plain} = i2p_ecies:decrypt_reply_record(RK, Own, Hf, 0),
    ?assertEqual(<<0:16>>, binary:part(Plain, 0, 2)),
    ?assertEqual(0, binary:at(Plain, 201)),
    ?assertEqual(202, byte_size(Plain)).

%%%%%%%%% Prop168: creator-side options emission (build_options/1) %%%%%%%%%

build_options_emits_m_r_and_l_test() ->
    ?assertEqual(
        #{<<"m">> => <<"10">>, <<"r">> => <<"42">>, <<"l">> => <<"50">>},
        i2p_tunnel:parse_build_options(i2p_tunnel:build_options(#{m => 10, r => 42, l => 50}))
    ).

build_options_clamps_r_to_l_test() ->
    %% The constraint is m <= r <= l: 42 over the limit 12 comes back as
    %% r = 12 = l.
    ?assertEqual(
        #{<<"m">> => <<"10">>, <<"r">> => <<"12">>, <<"l">> => <<"12">>},
        i2p_tunnel:parse_build_options(i2p_tunnel:build_options(#{m => 10, r => 42, l => 12}))
    ).

build_options_raises_r_to_m_test() ->
    %% Without l the constraint is m <= r: 3 below the minimum 10 comes
    %% back as r = 10.
    ?assertEqual(
        #{<<"m">> => <<"10">>, <<"r">> => <<"10">>, <<"l">> => <<"50">>},
        i2p_tunnel:parse_build_options(i2p_tunnel:build_options(#{m => 10, r => 3, l => 50}))
    ).

build_options_rejects_unsatisfiable_constraint_test() ->
    %% m > l is unsatisfiable — no output exists that satisfies m <= r <= l.
    ?assertError(badarg, i2p_tunnel:build_options(#{m => 20, r => 5, l => 10})).

build_options_without_l_test() ->
    ?assertEqual(
        #{<<"m">> => <<"5">>, <<"r">> => <<"7">>},
        i2p_tunnel:parse_build_options(i2p_tunnel:build_options(#{m => 5, r => 7}))
    ).

build_options_capacity_probe_test() ->
    %% The creator's zero/zero probe: both set to 0, no limit. The gateway's
    %% `b` reply then carries the capacity (see the `apply_build_reply_*`
    %% cases above).
    ?assertEqual(
        #{<<"m">> => <<"0">>, <<"r">> => <<"0">>},
        i2p_tunnel:parse_build_options(i2p_tunnel:build_options(#{m => 0, r => 0}))
    ).

%%%%%%%%% Prop168: the gateway clamps its `b` reply to the request limit %%%%%%%%%

apply_build_reply_clamps_b_to_the_limit_test() ->
    %% Request carried m=10 and l=5, so the reply is capped at the limit:
    %% `encode_mapping(#{<<"b">> => <<"5">>})` = `6:16, 1, $b, $=, 1, $5, $;`.
    RK = crypto:strong_rand_bytes(32),
    Hf = crypto:strong_rand_bytes(32),
    HopInfo = #{
        record_index => 0,
        reply_key => RK,
        noise_h => Hf,
        request_options => #{<<"m">> => <<"10">>, <<"l">> => <<"5">>}
    },
    [Own | _] =
        i2p_tunnel:apply_build_reply(HopInfo, 0, [crypto:strong_rand_bytes(218)], 42),
    {ok, Plain} = i2p_ecies:decrypt_reply_record(RK, Own, Hf, 0),
    ?assertMatch(<<6:16, 1, $b, $=, 1, $5, $;>>, binary:part(Plain, 0, 8)).

apply_build_reply_b_within_the_limit_test() ->
    %% m=10, l=50, AvailableBw=42: the limit does not bind, so the reply
    %% carries the available bandwidth as before.
    RK = crypto:strong_rand_bytes(32),
    Hf = crypto:strong_rand_bytes(32),
    HopInfo = #{
        record_index => 0,
        reply_key => RK,
        noise_h => Hf,
        request_options => #{<<"m">> => <<"10">>, <<"l">> => <<"50">>}
    },
    [Own | _] =
        i2p_tunnel:apply_build_reply(HopInfo, 0, [crypto:strong_rand_bytes(218)], 42),
    {ok, Plain} = i2p_ecies:decrypt_reply_record(RK, Own, Hf, 0),
    ?assertMatch(<<7:16, 1, $b, $=, 2, $4, $2, $;>>, binary:part(Plain, 0, 9)).
