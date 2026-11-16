-module(i2p_transport_tests).

-moduledoc "EUnit checks for `m:i2p_transport:status/0`.".

-include_lib("eunit/include/eunit.hrl").

status_covers_both_known_transports_test() ->
    Status = i2p_transport:status(),
    ?assertEqual([ntcp2, ssu2], lists:sort(maps:keys(Status))),
    Ntcp2 = maps:get(ntcp2, Status),
    Ssu2 = maps:get(ssu2, Status),
    ?assertEqual(tcp, maps:get(protocol, Ntcp2)),
    ?assertEqual(udp, maps:get(protocol, Ssu2)),
    ?assert(is_boolean(maps:get(configured, Ntcp2))),
    ?assert(is_boolean(maps:get(serving, Ntcp2))),
    ?assert(is_integer(maps:get(active, Ntcp2))),
    ?assert(is_integer(maps:get(limit, Ntcp2))),
    ?assert(is_boolean(maps:get(preferred, Ssu2))),
    ?assert(is_boolean(maps:get(serving, Ssu2))),
    ?assert(is_atom(maps:get(reachability, Ssu2))).
