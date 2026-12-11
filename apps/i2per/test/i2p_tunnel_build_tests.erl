-module(i2p_tunnel_build_tests).

-moduledoc """
Tests for the creator-side tunnel build: the Prop168 build-options emission
in `m:i2p_tunnel_build` (the gateway record of an outbound tunnel carries the
Mapping built by `m:i2p_tunnel:build_options/1`, the other records an empty
one), and the hop-ordering rules in `f:i2p_tunnel_build:order_hops/2`.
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

%%%%%%% Hop ordering %%%%%%%%

%% The build message goes to the first hop, so a peer we already have a
%% session with is taken first even when it is not the closest.
connected_hop_first_test() ->
    [A, B, C] = [hop(1), hop(2), hop(3)],
    Candidates = [{A, false, undefined, 0}, {B, true, undefined, 0}, {C, false, undefined, 0}],
    ?assertEqual([B, A], i2p_tunnel_build:order_hops(Candidates, 2)).

%% No connected peer: distance order is untouched.
distance_order_without_connections_test() ->
    [A, B, C] = [hop(1), hop(2), hop(3)],
    Candidates = [{A, false, undefined, 0}, {B, false, undefined, 0}, {C, false, undefined, 0}],
    ?assertEqual([A, B, C], i2p_tunnel_build:order_hops(Candidates, 3)).

%% Congestion outranks distance: a clean peer goes before a reject-all one.
congestion_ranked_last_test() ->
    [A, B] = [hop(1), hop(2)],
    Candidates = [{A, false, undefined, 3}, {B, false, undefined, 0}],
    ?assertEqual([B, A], i2p_tunnel_build:order_hops(Candidates, 2)).

%% Two hops in one /16: the later one is skipped while another subnet exists.
same_subnet_skipped_test() ->
    [A, B, C] = [hop(1), hop(2), hop(3)],
    Candidates = [{A, false, {10, 0}, 0}, {B, false, {10, 0}, 0}, {C, false, {10, 1}, 0}],
    ?assertEqual([A, C], i2p_tunnel_build:order_hops(Candidates, 2)).

%% Same-subnet hops are still used when the path would otherwise be short.
same_subnet_fallback_test() ->
    [A, B] = [hop(1), hop(2)],
    Candidates = [{A, false, {10, 0}, 0}, {B, false, {10, 0}, 0}],
    ?assertEqual([A, B], i2p_tunnel_build:order_hops(Candidates, 2)).

%%%%%%% Internal helpers %%%%%%%

hop(N) ->
    <<N:256>>.

%% Three records for a three-hop outbound tunnel: I=0 (the gateway),
%% I=1, I=2 (the endpoint).
outbound_records() ->
    TunnelIds = [1, 2, 3, 4],
    HopHashes = [crypto:strong_rand_bytes(32) || _ <- TunnelIds],
    i2p_tunnel_build:build_plaintext_records(
        TunnelIds, HopHashes, crypto:strong_rand_bytes(32), 0, 4, crypto:strong_rand_bytes(4)
    ).
