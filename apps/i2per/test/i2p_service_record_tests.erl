-module(i2p_service_record_tests).

-include_lib("eunit/include/eunit.hrl").

valid_key_test() ->
    ?assert(i2p_service_record:valid_key(<<"_smtp._tcp">>)),
    ?assert(i2p_service_record:valid_key(<<"_http._udp">>)),
    ?assertNot(i2p_service_record:valid_key(<<"smtp.tcp">>)),
    ?assertNot(i2p_service_record:valid_key(<<"_SMTP._TCP">>)).

parse_self_test() ->
    {ok, [R]} = i2p_service_record:parse_value(<<"0 86400 25">>),
    ?assertEqual(self, maps:get(type, R)),
    ?assertEqual(86400, maps:get(ttl, R)),
    ?assertEqual(25, maps:get(port, R)),
    ?assertEqual(<<>>, maps:get(appoptions, R)).

parse_srv_test() ->
    {ok, [R]} = i2p_service_record:parse_value(<<"1 86400 0 0 25 example.i2p">>),
    ?assertEqual(srv, maps:get(type, R)),
    ?assertEqual(<<"example.i2p">>, maps:get(target, R)),
    ?assertEqual(0, maps:get(priority, R)).

roundtrip_test() ->
    Val = <<"1 86400 0 0 25 example.i2p,0 999999 25">>,
    {ok, Recs} = i2p_service_record:parse_value(Val),
    ?assertEqual(2, length(Recs)),
    Enc = i2p_service_record:encode_value(Recs),
    {ok, Recs2} = i2p_service_record:parse_value(Enc),
    ?assertEqual(Recs, Recs2).

validate_properties_test() ->
    Props = #{<<"_smtp._tcp">> => <<"0 86400 25">>},
    ?assertMatch({ok, _}, i2p_service_record:validate_properties(Props)),
    Bad = #{<<"_smtp._tcp">> => <<"garbage">>},
    ?assertMatch({error, _}, i2p_service_record:validate_properties(Bad)).

constructors_test() ->
    R = i2p_service_record:self(#{ttl => 10, port => 5, appoptions => <<"x">>}),
    ?assertEqual(<<"x">>, maps:get(appoptions, R)),
    V = i2p_service_record:encode_value([R]),
    ?assertEqual(<<"0 10 5 x">>, V).
