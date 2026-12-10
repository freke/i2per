-module(i2p_tunnel_build_tests).

-moduledoc """
Tests for the Prop168 creator-side build-options emission in
`m:i2p_tunnel_build`: the gateway record of an outbound tunnel now carries
the Prop168 `options` Mapping built by `m:i2p_tunnel:build_options/1`,
while the other records carry an empty Mapping.
""".

-include_lib("eunit/include/eunit.hrl").

%%%%%%%%% Outbound build: Prop168 options emission %%%%%%%%%

outbound_gateway_record_carries_build_options_test() ->
    [First | _] = outbound_records(),
    %% Record layout after SendMsgID: the Options Mapping (raw bytes).
    <<_RecvID:32/big, _NextID:32/big, _NextHash:32/binary, _Flag:8, _More:16, _EncType:8,
        _ReqTime:32, _ReqExp:32, _SendMsgID:4/binary, Rest/binary>> = First,
    ?assertEqual(
        #{<<"m">> => <<"0">>, <<"r">> => <<"0">>},
        i2p_tunnel:parse_build_options(Rest)
    ).

outbound_non_gateway_records_carry_no_options_test() ->
    %% Only the gateway record carries the creator's build options; the
    %% other records parse to an empty Mapping.
    [_, Second | _] = outbound_records(),
    <<_RecvID:32/big, _NextID:32/big, _NextHash:32/binary, _Flag:8, _More:16, _EncType:8,
        _ReqTime:32, _ReqExp:32, _SendMsgID:4/binary, Rest/binary>> = Second,
    ?assertEqual(#{}, i2p_tunnel:parse_build_options(Rest)).

%%%%%%% Internal helpers %%%%%%%

%% Three records for a three-hop outbound tunnel: I=0 (the gateway),
%% I=1, I=2 (the endpoint).
outbound_records() ->
    TunnelIds = [1, 2, 3, 4],
    HopHashes = [crypto:strong_rand_bytes(32) || _ <- TunnelIds],
    i2p_tunnel_build:build_plaintext_records(
        TunnelIds, HopHashes, crypto:strong_rand_bytes(32), 0, 4, crypto:strong_rand_bytes(4)
    ).
