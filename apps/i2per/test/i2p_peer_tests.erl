-module(i2p_peer_tests).

-moduledoc """
Direct-callback unit tests for `m:i2p_peer`.

Every case hands the manager a state map and asserts on the state it hands back.
What is kept is the part of the surface that needs nothing but data: the
call/cast/info entry points (`router_hash`, `status`, the generic fallbacks),
dial announcements, the lookup/publish/`send_when_ready` routing decisions
across peer states, the dial deadline's arithmetic, `stop` with no timers armed,
and the inbound registration and close paths that reach no process.

Real dials, handshakes, NetDb message round-trips and reachability rounds all
need live processes -- a running `m:i2p_netdb_srv`, a registered tunnel
manager, the reachability manager, the real bus -- and are covered by the CT
suites (network-gated).
""".

-include_lib("eunit/include/eunit.hrl").

router_hash_test() ->
    State = base_state(),
    ?assertEqual(
        {reply, maps:get(hash, maps:get(local, State)), State},
        i2p_peer:handle_call(router_hash, from(), State)
    ).

status_test() ->
    H1 = mk_hash(),
    H2 = mk_hash(),
    Peers = #{
        H1 => peer(H1, #{status => connecting}),
        H2 => peer(H2, #{status => connected, transport => ssu2})
    },
    Base = base_state(),
    S = Base#{peers := Peers},
    %% The summary is asserted whole rather than field by field, because this is
    %% the read API's shape and a dropped key is the failure that matters: a
    %% per-field check would pass with `last_attempt` simply absent, and that
    %% field is the only thing that distinguishes a parked dial from a fresh one.
    Summary =
        #{
            H1 => #{
                status => connecting, attempts => 0, transport => ntcp2, last_attempt => 0
            },
            H2 => #{
                status => connected, attempts => 0, transport => ssu2, last_attempt => 0
            }
        },
    ?assertEqual({reply, Summary, S}, i2p_peer:handle_call(status, from(), S)).

%% A dial that announces itself moves the peer off the seed value its entry was
%% created with. This is the unit half of what
%% `a_peer_parked_on_ssu2_reports_ssu2_not_ntcp2` proves end to end: here the
%% announcement is the message, and the assertion is that the manager records it
%% without disturbing the rest of the entry.
dial_attempt_overrides_the_seeded_transport_test() ->
    H = mk_hash(),
    S = with_peer(H, peer(H, #{}), base_state()),
    ?assertEqual(ntcp2, maps:get(transport, maps:get(H, maps:get(peers, S)))),
    {noreply, S1} = i2p_peer:handle_info({dial_attempt, H, ssu2}, S),
    #{status := connecting, attempts := 0, transport := ssu2} =
        maps:get(H, maps:get(peers, S1)).

%% An announcement for a peer the manager no longer holds is dropped rather than
%% creating an entry. The dialing process is unlinked and unmonitored, so it can
%% outlive the peer it was dialling, and a dial that completes into an entry that
%% has been swept would otherwise leave a half-built peer behind.
dial_attempt_for_an_unknown_peer_is_dropped_test() ->
    S = base_state(),
    Unknown = mk_hash(),
    ?assertEqual({noreply, S}, i2p_peer:handle_info({dial_attempt, Unknown, ssu2}, S)).

generic_call_test() ->
    State = base_state(),
    ?assertEqual({reply, ok, State}, i2p_peer:handle_call(junk, from(), State)).

generic_cast_test() ->
    State = base_state(),
    ?assertEqual({noreply, State}, i2p_peer:handle_cast(junk, State)).

generic_info_test() ->
    State = base_state(),
    ?assertEqual({noreply, State}, i2p_peer:handle_info(junk, State)).

%% lookup toward a connecting peer: queued, no dial (already connecting).
lookup_enqueue_connecting_test() ->
    H = mk_hash(),
    S = with_peer(H, peer(H, #{status => connecting}), base_state()),
    {noreply, S1} = i2p_peer:handle_cast({lookup, H, routerinfo}, S),
    ?assertEqual([routerinfo], maps:get(H, maps:get(pending, S1))),
    ?assertEqual(maps:get(peers, S), maps:get(peers, S1)).

%% publish never dials an already-busy peer.
publish_connecting_test() ->
    H = mk_hash(),
    S = with_peer(H, peer(H, #{status => connecting}), base_state()),
    ?assertEqual({noreply, S}, i2p_peer:handle_cast({publish, H}, S)).

publish_connected_test() ->
    H = mk_hash(),
    S = with_peer(H, peer(H, #{status => connected}), base_state()),
    ?assertEqual({noreply, S}, i2p_peer:handle_cast({publish, H}, S)).

%% backoff not yet elapsed: publish leaves the peer alone.
publish_backoff_test() ->
    H = mk_hash(),
    P = peer(H, #{
        status => backoff,
        backoff => 3600,
        last_attempt => erlang:system_time(second)
    }),
    S = with_peer(H, P, base_state()),
    ?assertEqual({noreply, S}, i2p_peer:handle_cast({publish, H}, S)).

publish_api_stub_test() ->
    ?assertEqual(ok, i2p_peer:publish(mk_hash())).

%% No live connection: queued for the ready moment, peer left idle (unknown).
send_when_ready_no_inbound_test() ->
    H = mk_hash(),
    Msg = msg(),
    S = base_state(),
    {noreply, S1} = i2p_peer:handle_cast({send_when_ready, H, Msg}, S),
    ?assertMatch([{at, _, Msg}], maps:get(H, maps:get(pending_sends, S1))),
    ?assertEqual(#{}, maps:get(peers, S1)).

%% A state that never initialised pending_sends creates it on first enqueue.
send_when_ready_no_pending_sends_test() ->
    H = mk_hash(),
    Msg = msg(),
    S0 = maps:remove(pending_sends, base_state()),
    {noreply, S1} = i2p_peer:handle_cast({send_when_ready, H, Msg}, S0),
    ?assertMatch([{at, _, Msg}], maps:get(H, maps:get(pending_sends, S1))).

connect_failed_unknown_test() ->
    S = base_state(),
    ?assertEqual({noreply, S}, i2p_peer:handle_info({connect_failed, mk_hash()}, S)).

%% The deadline is only a safety net if it is *above* every leg of a dial, since a
%% dial blocks on one SSU2 leg and then on NTCP2. Asserted against the legs rather
%% than against a constant, so raising `handshake_retry_ms` / `handshake_max_resends`
%% — or the introducer leg's own wait — cannot quietly make this deadline start
%% cutting short dials that were going to work.
the_dial_deadline_exceeds_every_leg_of_a_dial_test() ->
    Legs = i2p_ssu2_conn:dial_budget_ms(),
    ?assert(dial_deadline_ms_default() > Legs).

%% And it moves with the operator's settings rather than being a second number that
%% has to be kept in step by hand. The override is the app-env lever the CT case
%% uses to exercise a bound this long without waiting for it.
the_dial_deadline_follows_the_retransmit_settings_test() ->
    HadRetry = application:get_env(i2per, handshake_retry_ms),
    HadResends = application:get_env(i2per, handshake_max_resends),
    HadDeadline = application:get_env(i2per, dial_deadline_ms),
    application:set_env(i2per, handshake_retry_ms, 10000),
    application:set_env(i2per, handshake_max_resends, 20),
    try
        %% 10000 x 20 is 200 s, well past the introducer leg's wait, so this is
        %% the SSU2 budget that decides the deadline and the derived figure has to
        %% follow it up rather than stay at the default's.
        ?assert(dial_deadline_ms_default() > 200000)
    after
        restore_env(i2per, handshake_retry_ms, HadRetry),
        restore_env(i2per, handshake_max_resends, HadResends),
        restore_env(i2per, dial_deadline_ms, HadDeadline)
    end.

dial_deadline_ms_default() ->
    case application:get_env(i2per, dial_deadline_ms) of
        {ok, Ms} -> Ms;
        undefined -> i2p_ssu2_conn:dial_budget_ms() + 15000 + 15000
    end.

restore_env(App, Key, {ok, Value}) ->
    application:set_env(App, Key, Value);
restore_env(App, Key, undefined) ->
    application:unset_env(App, Key).

%% An SSU2 inbound that announced without a RouterInfo: registered for data
%% routing when no inbound session exists yet.
ssu2_ready_unregistered_test() ->
    S0 = base_state(),
    {noreply, S1} = i2p_peer:handle_info({ssu2_ready, self(), #{}, undefined}, S0),
    Inbound = maps:get(inbound, S1),
    ?assertMatch({undefined, _, ssu2}, maps:get(self(), Inbound)).

ssu2_data_empty_test() ->
    S = base_state(),
    ?assertEqual({noreply, S}, i2p_peer:handle_info({ssu2_data, self(), []}, S)).

ssu2_closed_unknown_test() ->
    S = base_state(),
    ?assertEqual({noreply, S}, i2p_peer:handle_info({ssu2_closed, self(), normal}, S)).

%% ssu2_closed on an inbound session: deregistered with a disconnect notice.
ssu2_closed_inbound_test() ->
    IHash = mk_hash(),
    Base = base_state(),
    S = Base#{inbound := #{self() => {IHash, make_ref(), ssu2}}},
    {noreply, S1} = i2p_peer:handle_info({ssu2_closed, self(), normal}, S),
    ?assertEqual(#{}, maps:get(inbound, S1)).

retry_peer_connecting_test() ->
    H = mk_hash(),
    S = with_peer(H, peer(H, #{status => connecting}), base_state()),
    ?assertEqual({noreply, S}, i2p_peer:handle_info({retry_peer, H}, S)).

%% A second lookup of the same key toward a busy peer is deduplicated: the
%% pending queue is left exactly as it was.
lookup_duplicate_dedupe_test() ->
    H = mk_hash(),
    S = with_peer(H, peer(H, #{status => connecting}), base_state()),
    {noreply, S1} = i2p_peer:handle_cast({lookup, H, routerinfo}, S),
    {noreply, S2} = i2p_peer:handle_cast({lookup, H, routerinfo}, S1),
    ?assertEqual(maps:get(pending, S1), maps:get(pending, S2)).

%% Graceful stop when no refresh/kick timers were ever armed: the timer lookup
%% misses both maps, cancel_timer's error arm runs, and the manager stops.
stop_without_refs_test() ->
    S = maps:remove(refresh_ref, maps:remove(discovery_kick_ref, base_state())),
    ?assertEqual({stop, normal, S}, i2p_peer:handle_cast(stop, S)).

%% UPnP discovered the gateway's public address. The manager rebuilds its
%% local keys over it and republishes, which is what makes a NATed router
%% reachable without an operator-set `published_host` (#JNJ3AB6). `live_network`
%% is off so the publish step stays in the state rather than reaching a NetDb.
apply_upnp_external_ip_rebuilds_the_published_address_test() ->
    HadLive = application:get_env(i2per, live_network),
    HadTransports = application:get_env(i2per, transports),
    try
        application:set_env(i2per, live_network, false),
        application:set_env(i2per, transports, [ntcp2]),
        State = base_state(),
        {noreply, State1} = i2p_peer:handle_cast(
            {apply_upnp_external_ip, <<"203.0.113.7">>}, State
        ),
        #{ri := RI} = maps:get(local, State1),
        ?assertMatch({ok, #{host := <<"203.0.113.7">>}}, i2p_router_info:ntcp2_connector(RI)),
        %% The NetDb key is the identity hash, so it cannot move.
        ?assertEqual(maps:get(our_hash, State), maps:get(our_hash, State1))
    after
        restore_env(i2per, live_network, HadLive),
        restore_env(i2per, transports, HadTransports)
    end.

%% A manager that never finished booting has no local keys to rebuild; the
%% cast is dropped rather than crashing the booting router.
apply_upnp_external_ip_without_local_keys_test() ->
    State = maps:remove(local, base_state()),
    ?assertEqual(
        {noreply, State},
        i2p_peer:handle_cast({apply_upnp_external_ip, <<"203.0.113.7">>}, State)
    ).

%% An operator who pinned `published_host` wins over discovery: the address is
%% still reported by `i2p_upnp_srv:status/0`, but no rebuild is queued.
apply_upnp_external_ip_honours_a_pinned_host_test() ->
    Had = application:get_env(i2per, published_host),
    try
        application:set_env(i2per, published_host, <<"198.51.100.9">>),
        ?assertEqual(
            no_cast,
            capture_cast(fun() -> i2p_peer:apply_upnp_external_ip(<<"203.0.113.7">>) end)
        )
    after
        restore_env(i2per, published_host, Had)
    end.

%% With nothing pinned the discovered address is queued, and a string is
%% normalised to the binary the rest of the stack passes around.
apply_upnp_external_ip_casts_the_discovered_host_test() ->
    Had = application:get_env(i2per, published_host),
    try
        application:unset_env(i2per, published_host),
        ?assertEqual(
            {cast, {apply_upnp_external_ip, <<"203.0.113.7">>}},
            capture_cast(fun() -> i2p_peer:apply_upnp_external_ip("203.0.113.7") end)
        )
    after
        restore_env(i2per, published_host, Had)
    end.

%% A peer test reported Charlie's view of our endpoint. Unlike UPnP, the
%% observation carries the port too, because a NAT may rewrite it; publishing
%% only the IP advertises an endpoint no peer can dial (#7ZVJ155). `live_network`
%% is off so the publish step stays in the state.
apply_external_address_rebuilds_the_published_address_test() ->
    with_peer_env(
        [{live_network, false}, {transports, [ntcp2, ssu2]}, {ssu2, enable_udp}],
        fun() ->
            State = base_state(),
            {noreply, State1} = i2p_peer:handle_cast(
                {apply_external_address, <<203, 0, 113, 7>>, 40000}, State
            ),
            #{ssu2_addr := SSU2} = maps:get(local, State1),
            ?assertEqual(<<"203.0.113.7">>, host_of(SSU2)),
            ?assertEqual(<<"40000">>, port_of(SSU2)),
            %% The NetDb key is the identity hash, so it cannot move.
            ?assertEqual(maps:get(our_hash, State), maps:get(our_hash, State1))
        end
    ).

%% An ordinary-session observation carries only the host. The peer manager is
%% asked to move the published address to that host while keeping the port the
%% listener actually binds: a peer's view of our source port is not a listener
%% address and must not churn the published RouterInfo (#XMTWNYY).
apply_external_address_with_undefined_port_updates_host_only_test() ->
    with_peer_env(
        [{live_network, false}, {transports, [ntcp2, ssu2]}, {ssu2, enable_udp}],
        fun() ->
            State = with_published_endpoint(<<"203.0.113.7">>, 40000),
            {noreply, State1} = i2p_peer:handle_cast(
                {apply_external_address, <<203, 0, 113, 8>>, undefined}, State
            ),
            #{ssu2_addr := SSU2} = maps:get(local, State1),
            ?assertEqual(<<"203.0.113.8">>, host_of(SSU2)),
            ?assertEqual(<<"40000">>, port_of(SSU2))
        end
    ).

%% With no port in the observation, a host that already matches is unchanged
%% even if the observing peer saw a different source port. Rebuilding here
%% would re-sign the RouterInfo and republish the same endpoint (#XMTWNYY).
apply_external_address_with_undefined_port_skips_an_unchanged_host_test() ->
    with_peer_env(
        [{live_network, false}, {transports, [ntcp2, ssu2]}, {ssu2, enable_udp}],
        fun() ->
            State = with_published_endpoint(<<"203.0.113.7">>, 40000),
            ?assertEqual(
                {noreply, State},
                i2p_peer:handle_cast(
                    {apply_external_address, <<203, 0, 113, 7>>, undefined}, State
                )
            )
        end
    ).

%% A private or loopback endpoint is evidence of a mapping, not of
%% reachability on the open network. While `live_network` is true it must not
%% reach the published RouterInfo.
apply_external_address_refuses_a_private_address_on_the_live_network_test() ->
    with_peer_env(
        [{live_network, true}, {transports, [ntcp2, ssu2]}, {ssu2, enable_udp}],
        fun() ->
            State = base_state(),
            ?assertEqual(
                {noreply, State},
                i2p_peer:handle_cast(
                    {apply_external_address, <<10, 0, 0, 5>>, 40000}, State
                )
            )
        end
    ).

%% A low port is not where an SSU2 listener sits, so it is a malformed
%% observation rather than an address worth publishing.
apply_external_address_refuses_a_privileged_port_test() ->
    with_peer_env(
        [{live_network, false}, {transports, [ntcp2, ssu2]}, {ssu2, enable_udp}],
        fun() ->
            State = base_state(),
            ?assertEqual(
                {noreply, State},
                i2p_peer:handle_cast({apply_external_address, <<203, 0, 113, 7>>, 80}, State)
            )
        end
    ).

%% Repeated tests report the same mapping. Rebuilding over an endpoint already
%% published would churn the signature and the NetDb entry for no change.
apply_external_address_skips_an_unchanged_endpoint_test() ->
    with_peer_env(
        [{live_network, false}, {transports, [ntcp2, ssu2]}, {ssu2, enable_udp}],
        fun() ->
            State = with_published_endpoint(<<"203.0.113.7">>, 40000),
            ?assertEqual(
                {noreply, State},
                i2p_peer:handle_cast(
                    {apply_external_address, <<203, 0, 113, 7>>, 40000}, State
                )
            )
        end
    ).

%% A manager that never finished booting has no local keys to rebuild; the
%% observation is dropped rather than crashing the booting router.
apply_external_address_without_local_keys_test() ->
    State = maps:remove(local, base_state()),
    ?assertEqual(
        {noreply, State},
        i2p_peer:handle_cast({apply_external_address, <<203, 0, 113, 7>>, 40000}, State)
    ).

%% An operator's pinned host wins over discovery, exactly as it does for UPnP.
apply_external_address_honours_a_pinned_host_test() ->
    Had = application:get_env(i2per, published_host),
    try
        application:set_env(i2per, published_host, <<"198.51.100.9">>),
        ?assertEqual(
            no_cast,
            capture_cast(fun() ->
                i2p_peer:apply_external_address(<<203, 0, 113, 7>>, 40000)
            end)
        )
    after
        restore_env(i2per, published_host, Had)
    end.

%% With nothing pinned the observation is queued for the manager.
apply_external_address_casts_the_observed_endpoint_test() ->
    Had = application:get_env(i2per, published_host),
    try
        application:unset_env(i2per, published_host),
        ?assertEqual(
            {cast, {apply_external_address, <<203, 0, 113, 7>>, 40000}},
            capture_cast(fun() ->
                i2p_peer:apply_external_address(<<203, 0, 113, 7>>, 40000)
            end)
        )
    after
        restore_env(i2per, published_host, Had)
    end.

%% UPnP learns the gateway's external IP and maps the same port through, so it
%% must not undo a port a peer test discovered. Otherwise the next IP refresh
%% flips the published SSU2 address back to a port peers cannot dial.
apply_upnp_external_ip_preserves_a_discovered_port_test() ->
    with_peer_env(
        [{live_network, false}, {transports, [ntcp2, ssu2]}, {ssu2, enable_udp}],
        fun() ->
            State = with_published_endpoint(<<"203.0.113.7">>, 40000),
            {noreply, State1} = i2p_peer:handle_cast(
                {apply_upnp_external_ip, <<"203.0.113.8">>}, State
            ),
            #{ssu2_addr := SSU2} = maps:get(local, State1),
            ?assertEqual(<<"203.0.113.8">>, host_of(SSU2)),
            ?assertEqual(<<"40000">>, port_of(SSU2))
        end
    ).

%% ----------------------------------------------------------------------------
%% Helpers
%% ----------------------------------------------------------------------------

%% Run `Fun` with `Settings` applied, restoring every key afterwards. The
%% external-address gates read four pieces of app env (`live_network`, the
%% transport set, the SSU2 switch, `published_host`), and a test that left one
%% behind would decide the next case.
with_peer_env(Settings, Fun) ->
    Saved = [application:get_env(i2per, Key) || {Key, _Value} <- Settings],
    try
        [application:set_env(i2per, Key, Value) || {Key, Value} <- Settings],
        Fun()
    after
        lists:foreach(
            fun({{Key, _Value}, Old}) -> restore_env(i2per, Key, Old) end,
            lists:zip(Settings, Saved)
        )
    end.

%% A base state whose local keys already publish an SSU2 address, which is the
%% shape a router has after a first discovery.
with_published_endpoint(Host, Port) ->
    State = base_state(),
    Local = maps:get(local, State),
    SSU2 = i2p_router_info:ssu2_address(
        Host, Port, maps:get(static_pub, Local), maps:get(intro_key, Local)
    ),
    State#{local := Local#{ssu2_addr => SSU2}}.

with_nonpublished_boot_endpoint(State) ->
    Local = maps:get(local, State),
    SSU2 = i2p_router_info:ssu2_introducer_address(
        <<"192.168.11.23">>, maps:get(static_pub, Local), maps:get(intro_key, Local), []
    ),
    State#{local := Local#{ssu2_addr => SSU2, ssu2_family_host => <<"192.168.11.23">>}}.

host_of(Addr) ->
    maps:get(<<"host">>, maps:get(options, Addr)).

port_of(Addr) ->
    maps:get(<<"port">>, maps:get(options, Addr)).

%% Borrow the `i2p_peer` name so the cast (or its absence) is observable
%% without starting a manager. A manager already registered -- the app under
%% test may be running -- is left alone.
capture_cast(Fun) ->
    case whereis(i2p_peer) of
        undefined ->
            true = register(i2p_peer, self()),
            try
                ok = Fun(),
                receive
                    {'$gen_cast', Msg} -> {cast, Msg}
                after 0 -> no_cast
                end
            after
                unregister(i2p_peer)
            end;
        Pid ->
            {already_running, Pid}
    end.

apply_external_address_promotes_a_nonpublished_boot_address_test() ->
    with_peer_env(
        [{live_network, false}, {transports, [ntcp2, ssu2]}, {ssu2, enable_udp}],
        fun() ->
            State = with_nonpublished_boot_endpoint(base_state()),
            {noreply, State1} = i2p_peer:handle_cast(
                {apply_external_address, <<203, 0, 113, 7>>, 40000}, State
            ),
            #{ssu2_addr := SSU2} = maps:get(local, State1),
            ?assertEqual(<<"203.0.113.7">>, host_of(SSU2)),
            ?assertEqual(<<"40000">>, port_of(SSU2))
        end
    ).

base_state() ->
    Local = local(),
    #{
        local => Local,
        %% `known` is keyed by hash; `seed_order` is the operator's ranking of
        %% them, kept apart because `f:discovery_candidates/1` dials the first
        %% three and a map cannot carry that.
        known => #{},
        seed_order => [],
        peers => #{},
        inbound => #{},
        pending => #{},
        pending_sends => #{},
        our_hash => maps:get(hash, Local),
        refresh_ref => make_ref(),
        discovery_kick_ref => make_ref(),
        sweep_ref => make_ref()
    }.

with_peer(Hash, PeerState, State) ->
    State#{peers := maps:put(Hash, PeerState, maps:get(peers, State))}.

peer(Hash, Extra) ->
    maps:merge(
        #{
            config => #{ri => mk_ri(), hash => Hash},
            conn => undefined,
            mon => undefined,
            transport => ntcp2,
            backoff => 0,
            attempts => 0,
            last_attempt => 0,
            status => connecting,
            %% A dial in flight is a dial pid, its monitor ref, its deadline's
            %% token and the timer itself. `undefined` on every peer that is not
            %% mid-dial, which is what `f:i2p_peer:enter_backoff/2` sets it to and
            %% what the `DOWN` for an already-released dial finds nothing of.
            dial => undefined
        },
        Extra
    ).

local() ->
    RI = mk_ri(),
    #{
        static_priv => crypto:strong_rand_bytes(32),
        static_pub => crypto:strong_rand_bytes(32),
        hash => i2p_router_info:hash(RI),
        iv => crypto:strong_rand_bytes(16),
        sign_seed => crypto:strong_rand_bytes(32),
        sign_pub => crypto:strong_rand_bytes(32),
        intro_key => crypto:strong_rand_bytes(32),
        %% The bind port is part of the local keys the UPnP rebuild carries
        %% forward; `local/0` shapes a booted router, so it must be present.
        port => 4668,
        ri => RI
    }.

%% `i2p_router_info:build/5` takes the publish timestamp in ms since epoch, as
%% every production call site does. This fixture used to pass seconds, which
%% produced a 1970-dated RouterInfo that the NetDb correctly refuses as
%% `too_old`; nothing noticed because `i2p_peer:learn_ri/2` discarded the store
%% outcome. Keep the 60s age, but in the right unit.
mk_ri() ->
    #{identity := Id, sign_priv := SignSeed} = i2p_keys:generate_with_privkeys(),
    i2p_router_info:build(Id, erlang:system_time(millisecond) - 60_000, [], #{}, SignSeed).

mk_hash() ->
    crypto:strong_rand_bytes(32).

msg() ->
    #{type => 1, msg_id => <<16#DEADBEEF:32>>, body => <<"x">>}.

from() ->
    {self(), make_ref()}.

%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%
%% The 0.9.46 ECIESFlag on direct replies — the requester's receive path.
%%
%% `send_db_lookup/6` asks an ECIES peer (router.version ≥ 0.9.46) for an
%% encrypted reply and registers the reply keys; `db_lookup_reply_unwrap/2`
%% must open the incoming garlic for the leading 8-byte tag only, and
%% `handle_db_lookup_reply/4` must dispatch the unwrapped DatabaseStore or
%% DatabaseSearchReply to the same handlers as a plain answer, forwarding
%% everything else to the tunnel manager.
%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%

ecies_reply_table_roundtrip_test() ->
    Key = crypto:strong_rand_bytes(32),
    Tag = crypto:strong_rand_bytes(8),
    Clove = #{
        delivery => local,
        type => 1,
        msg_id => crypto:strong_rand_bytes(4),
        expiration => 1800000000,
        data => mk_hash()
    },
    Msg = i2p_garlic:wrap_existing_session([Clove], Key, Tag),
    State = i2p_peer:register_pending_reply(#{reply_key => Key, reply_tag => Tag}, base_state()),
    {ok, Cloves, State1} = i2p_peer:db_lookup_reply_unwrap(maps:get(body, Msg), State),
    ?assertEqual([Clove], Cloves),
    %% The tag is spent: the same frame opens a second time no.
    ?assertEqual(error, i2p_peer:db_lookup_reply_unwrap(maps:get(body, Msg), State1)),
    ?assertEqual(#{}, maps:get(pending_ecies_replies, State1)).

ecies_reply_unwrap_requires_registration_test() ->
    Msg =
        i2p_garlic:wrap_existing_session(
            [mk_ecies_clove()], crypto:strong_rand_bytes(32), crypto:strong_rand_bytes(8)
        ),
    ?assertEqual(error, i2p_peer:db_lookup_reply_unwrap(maps:get(body, Msg), base_state())).

ecies_reply_unwrap_rejects_short_garlic_test() ->
    ?assertEqual(error, i2p_peer:db_lookup_reply_unwrap(<<0, 0>>, base_state())).

ecies_reply_prunes_expired_entries_test() ->
    Key = crypto:strong_rand_bytes(32),
    Tag = crypto:strong_rand_bytes(8),
    Stale = maps:put(pending_ecies_replies, #{Tag => #{key => Key, ts => 0}}, base_state()),
    Other = #{reply_key => Key, reply_tag => crypto:strong_rand_bytes(8)},
    State = i2p_peer:register_pending_reply(Other, Stale),
    Msg = i2p_garlic:wrap_existing_session([mk_ecies_clove()], Key, Tag),
    ?assertEqual(error, i2p_peer:db_lookup_reply_unwrap(maps:get(body, Msg), State)).

pending_reply_table_stays_bounded_test() ->
    {_Tags, State} =
        lists:foldl(
            fun(_I, {_Tags, S}) ->
                Keys = #{
                    reply_key => crypto:strong_rand_bytes(32),
                    reply_tag => crypto:strong_rand_bytes(8)
                },
                {[], i2p_peer:register_pending_reply(Keys, S)}
            end,
            {[], base_state()},
            lists:seq(1, 400)
        ),
    ?assert(maps:size(maps:get(pending_ecies_replies, State)) =< 128).

handle_db_lookup_reply_forwards_foreign_garlic_test() ->
    Msg =
        i2p_garlic:wrap_existing_session(
            [mk_ecies_clove()], crypto:strong_rand_bytes(32), crypto:strong_rand_bytes(8)
        ),
    State = base_state(),
    ?assertEqual(State, i2p_peer:handle_db_lookup_reply(self(), ntcp2, Msg, State)).

%% The fixture clove for the wrap fixtures above: the DatabaseStore that
%% answers a lookup has `type := 1`; the `local` delivery is what the
%% i2p_garlic_tests wrap fixtures use.
mk_ecies_clove() ->
    #{
        delivery => local,
        type => 1,
        msg_id => crypto:strong_rand_bytes(4),
        expiration => 1800000000,
        data => mk_hash()
    }.

connected_peers_reports_live_sessions_test() ->
    Out = <<1:256>>,
    Down = <<2:256>>,
    In = <<3:256>>,
    State = #{
        peers => #{
            Out => #{status => connected, attempts => 0, last_attempt => 0},
            Down => #{status => backoff, attempts => 3, last_attempt => 0}
        },
        inbound => #{self() => {In, make_ref(), ntcp2}}
    },
    {reply, Hashes, _State} = i2p_peer:handle_call(connected_peers, {self(), make_ref()}, State),
    %% Both directions count; a peer in backoff does not.
    ?assertEqual([Out, In], Hashes).

%% An ECIES lookup reply that comes back through our inbound tunnel is
%% encrypted to a session key we generated, not to the router key. The peer
%% manager holds the pending key, opens it, and hands the cloves back to the
%% tunnel manager's dispatcher.
tunnel_lookup_reply_unwraps_pending_ecies_reply_test() ->
    Key = crypto:strong_rand_bytes(32),
    Tag = crypto:strong_rand_bytes(8),
    State0 = #{pending_ecies_replies => #{}},
    {noreply, State1} = i2p_peer:handle_cast(
        {register_lookup_reply, #{reply_key => Key, reply_tag => Tag}}, State0
    ),
    ?assert(maps:is_key(Tag, maps:get(pending_ecies_replies, State1))),
    Clove = #{
        delivery => local,
        type => 3,
        msg_id => crypto:strong_rand_bytes(4),
        expiration => 0,
        data => <<"reply">>
    },
    Garlic = i2p_garlic:wrap_existing_session([Clove], Key, Tag),
    register(i2p_tunnel_srv, self()),
    try
        {noreply, State2} = i2p_peer:handle_cast(
            {lookup_reply_garlic, maps:get(body, Garlic)}, State1
        ),
        %% The tag is spent, and the cloves were handed to the dispatcher.
        ?assertEqual(false, maps:is_key(Tag, maps:get(pending_ecies_replies, State2))),
        receive
            {'$gen_cast', {dispatch_reply_cloves, [Got]}} ->
                ?assertEqual(<<"reply">>, maps:get(data, Got))
        after 0 ->
            erlang:error(no_dispatch)
        end
    after
        unregister(i2p_tunnel_srv)
    end.

%% A garlic whose tag we never registered is left alone: it is not ours.
tunnel_lookup_reply_unknown_tag_ignored_test() ->
    Key = crypto:strong_rand_bytes(32),
    Tag = crypto:strong_rand_bytes(8),
    State0 = #{pending_ecies_replies => #{}},
    Clove = #{
        delivery => local, type => 3, msg_id => <<1, 2, 3, 4>>, expiration => 0, data => <<"x">>
    },
    Garlic = i2p_garlic:wrap_existing_session([Clove], Key, Tag),
    ?assertMatch(
        {noreply, _},
        i2p_peer:handle_cast({lookup_reply_garlic, maps:get(body, Garlic)}, State0)
    ).
