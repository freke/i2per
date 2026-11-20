-module(i2p_identity).

-moduledoc """
Persistent NTCP2 identity: load or generate the X25519 + Ed25519 keypairs,
IV, signing seed, and full identity bytes that make up a router's stable
identity.

The file is a versioned binary blob stored under the operator-configured
application `data_dir`. Once written it is never overwritten; deleting the file
and restarting generates a fresh
identity. The full identity bytes — including the random padding block — are
persisted so that the router hash (SHA-256 of the identity) stays stable
across restarts and RouterInfo rebuilds; it is the NetDb key and the NTCP2
message-1 AES key the network addresses us by.

When the `i2per` application env `floodfill` is `true`, the generated
RouterInfo includes the `f` capability flag, declaring this router as
floodfill-eligible on the network (see `m:i2p_floodfill`). The boot-time
`ntcp2_published` flag selects the address form: `true` publishes a reachable
NTCP2 endpoint; the default `false` publishes the firewalled cost-14 form.
""".

-export([
    ensure_identity/1,
    build_local/4,
    build_local/5,
    rebuild_router_info/1,
    rebuild_router_info/2,
    rebuild_with_published_host/2,
    rebuild_with_published_address/3,
    set_ssu2_introducers/2,
    ssu2_setting/0,
    ssu2_available/0,
    ssu2_preferred/0,
    ssu2_port/1,
    allow_private_host/0
]).

-export_type([identity_file/0, ssu2_setting/0]).

-doc "Decoded private router identity material loaded from `identity.bin`.".
-type identity_file() :: #{
    static_priv := i2p_crypto:x25519_private_key(),
    static_pub := i2p_crypto:x25519_public_key(),
    sign_pub := i2p_crypto:ed25519_public_key(),
    sign_seed := i2p_crypto:ed25519_seed(),
    iv := i2p_crypto:aes_iv(),
    identity := i2p_keys:identity()
}.

-doc """
How this router uses UDP, as application env `i2per` -> `ssu2`.

The three values are the coherent combinations of two things the glossary
separately names: whether this router *serves* a transport, and whether it
*dials* it first. `no_udp` serves none and dials none, `enable_udp` serves UDP
and still dials NTCP2 first, `prefer_udp` does both. The incoherent fourth
combination -- serve nothing, dial UDP first -- has no address to send to, so it
is not a value here rather than a value nothing selects.
""".
-type ssu2_setting() :: no_udp | enable_udp | prefer_udp.

-define(FILE_VERSION, 2).

-doc """
Ensure an identity file exists in `Dir`.

Input: `Dir` — directory path for the identity file.
Output: `{ok, identity_file()}` with the loaded or freshly-generated key
material; `{error, Reason}` on filesystem failure.
""".
-spec ensure_identity(file:filename_all()) ->
    {ok, identity_file()} | {error, term()}.
ensure_identity(Dir) ->
    Path = filename:join(Dir, "identity.bin"),
    case file:read_file(Path) of
        {ok, Bin} ->
            case decode_identity(Bin) of
                {ok, Id} -> {ok, Id};
                {error, _} -> generate_and_write(Path)
            end;
        {error, enoent} ->
            ok = filelib:ensure_dir(Path),
            generate_and_write(Path);
        {error, _} = Err ->
            Err
    end.

-doc """
Build the `m:i2p_peer` local-keys map from identity file material and the
actual listener address.

Input: `Id` — `t:identity_file/0`; `Host` — listening IP (binary); `Port` —
bound TCP port; `Seed` — Ed25519 signing seed for RouterInfo generation.
Output: a fully populated local-keys map ready for `m:i2p_peer:start_link/2`.

When the `i2per` application env `ssu2` is anything but `no_udp`
(`f:ssu2_available/0`), the RouterInfo also carries an SSU2 RouterAddress
(derived intro key + `ssu2_port`) and the local map carries the `intro_key` the
SSU2 listener needs. Which of the two values that serve UDP it is makes no
difference here, because this is the question of what the RouterInfo advertises
and not of what a dial reaches for. Otherwise the RouterInfo is NTCP2-only —
we never advertise a transport we are not serving. When
`ntcp2_published` is `false`, the NTCP2 address is the non-published form and
is intentionally not returned by `i2p_router_info:ntcp2_connector/1`.
""".
-spec build_local(
    identity_file(),
    binary(),
    pos_integer(),
    i2p_crypto:ed25519_seed()
) -> i2p_peer:local_keys().
build_local(Id, Host, Port, Seed) ->
    build_local(Id, Host, Port, Seed, erlang:system_time(millisecond)).

-doc """
Build the `m:i2p_peer` local-keys map from identity file material and the
actual listener address, with an explicit publish timestamp.

Input: `Id` — `t:identity_file/0`; `Host` — listening IP (binary); `Port` —
bound TCP port; `Seed` — Ed25519 signing seed for RouterInfo generation;
`NowMs` — publish timestamp in ms since epoch for the built RouterInfo.
Output: a fully populated local-keys map ready for `m:i2p_peer:start_link/2`,
with a RouterInfo signed at `NowMs`.
""".
-spec build_local(
    identity_file(),
    binary(),
    pos_integer(),
    i2p_crypto:ed25519_seed(),
    non_neg_integer()
) -> i2p_peer:local_keys().
build_local(
    #{static_priv := Priv, identity := Identity, iv := IV},
    Host,
    Port,
    Seed,
    NowMs
) ->
    Pub = i2p_keys:public_key(Identity),
    Configured = i2p_transport:configured(),
    Ssu2Enabled = lists:member(ssu2, Configured) andalso ssu2_available(),
    Intro = intro_key(Priv),
    %% Published addresses are collected by iterating the configured transports
    %% (Z2DRRT5): NTCP2 and SSU2 each contribute their own address when enabled,
    %% and contribute nothing when disabled or unavailable.
    PublishedHost = published_host(Host),
    TransportLocal = #{
        host => PublishedHost,
        port => Port,
        ssu2_port => ssu2_port(Port),
        static_pub => Pub,
        iv => IV,
        published => ntcp2_published(),
        ntcp2_published => ntcp2_published(),
        intro_key => Intro,
        ssu2_published => public_endpoint_known(PublishedHost),
        ssu2_introducers => [],
        ssu2_family_host => PublishedHost
    },
    Addresses = i2p_transport:published_addresses(TransportLocal),
    %% `router.version` is the I2P API compatibility marker, not the i2per
    %% application release number.
    Opts = #{
        <<"netId">> => <<"2">>,
        <<"router.version">> => <<"0.9.74">>,
        <<"caps">> => local_caps()
    },
    RI = i2p_router_info:build(Identity, NowMs, Addresses, Opts, Seed),
    Base = #{
        static_priv => Priv,
        static_pub => Pub,
        hash => i2p_router_info:hash(RI),
        iv => IV,
        port => Port,
        sign_seed => Seed,
        sign_pub => i2p_keys:signing_key(Identity),
        ri => RI
    },
    case Ssu2Enabled of
        true ->
            SSU2 = i2p_transport:published_address(ssu2, TransportLocal),
            Base#{
                intro_key => Intro,
                ssu2_addr => SSU2,
                ssu2_family_host => PublishedHost
            };
        false ->
            Base
    end.

-doc """
Re-sign a router's RouterInfo with a fresh publish timestamp.

Input: `Local` — the `t:i2p_peer:local_keys/0` map built by
`f:build_local/4` (must carry `ri`, `sign_seed` and `iv`).
Output: an updated local map whose `ri` is a newly-signed RouterInfo over the
same identity, addresses and options but a fresh `published` timestamp. The
router `hash` is unchanged (it depends only on the identity), so the router's
NetDb key stays stable while the RouterInfo no longer ages out of peer netDbs.
""".
-spec rebuild_router_info(i2p_peer:local_keys()) -> i2p_peer:local_keys().
rebuild_router_info(Local) ->
    rebuild_router_info(Local, erlang:system_time(millisecond)).

-doc """
Re-sign a router's RouterInfo with an explicit fresh publish timestamp.

Input: `Local` — the `t:i2p_peer:local_keys/0` map built by
`f:build_local/4` (must carry `ri`, `sign_seed` and `iv`); `NowMs` — publish
timestamp in ms since epoch for the re-signed RouterInfo.
Output: an updated local map whose `ri` is a newly-signed RouterInfo over the
same identity, addresses and options but the passed `published` timestamp. The
router `hash` is unchanged (it depends only on the identity), so the router's
NetDb key stays stable while the RouterInfo no longer ages out of peer netDbs.
""".
-spec rebuild_router_info(i2p_peer:local_keys(), non_neg_integer()) -> i2p_peer:local_keys().
rebuild_router_info(Local, NowMs) ->
    #{ri := RI, sign_seed := Seed} = Local,
    Identity = i2p_router_info:identity(RI),
    Addresses = i2p_router_info:addresses(RI),
    Options = (i2p_router_info:options(RI))#{<<"caps">> => local_caps()},
    Fresh = i2p_router_info:build(Identity, NowMs, Addresses, Options, Seed),
    Local#{ri => Fresh}.

-doc """
Publish this router as firewalled by swapping its published SSU2 address for a
non-published introducer address, or restore the published address.

Input: `Local` — the `t:i2p_peer:local_keys/0` map built by
`f:build_local/4` (must carry `ri`, `sign_seed`, `static_pub` and
`intro_key`; the originally published SSU2 address is kept under `ssu2_addr`
so it can be restored); `Introducers` — up to
`t:i2p_router_info:introducer/0` entries being relied on, or `[]` to restore
the originally published SSU2 address and publish as reachable again.
Output: an updated local map whose `ri` is re-signed over the new address
list with a fresh publish timestamp. The router `hash` is unchanged.
""".
-spec set_ssu2_introducers(i2p_peer:local_keys(), [i2p_router_info:introducer()]) ->
    i2p_peer:local_keys().
set_ssu2_introducers(Local = #{intro_key := Intro, static_pub := Pub}, Introducers) when
    is_list(Introducers)
->
    #{ri := RI, sign_seed := Seed} = Local,
    Identity = i2p_router_info:identity(RI),
    Addresses = i2p_router_info:addresses(RI),
    Options = (i2p_router_info:options(RI))#{<<"caps">> => local_caps()},
    Published = maps:get(ssu2_addr, Local, undefined),
    FamilyHostOpt = maps:get(ssu2_family_host, Local, undefined),
    NewAddresses = swapped_addresses(Addresses, Published, Introducers, Pub, Intro, FamilyHostOpt),
    NowMs = erlang:system_time(millisecond),
    Fresh = i2p_router_info:build(Identity, NowMs, NewAddresses, Options, Seed),
    Local#{ri => Fresh};
set_ssu2_introducers(Local, _Introducers) ->
    %% No SSU2 material (booted without SSU2): nothing to swap.
    Local.

%% Replace the first SSU2-style address in the list (there is exactly one for
%% a local router); keep every other address untouched.
swapped_addresses(Addresses, Published, [], _Pub, _Intro, _FamilyHostOpt) ->
    %% Restore: put the published SSU2 address back in place of the current
    %% (possibly non-published) one. Without a stored published address the
    %% list is left as-is.
    case Published of
        undefined -> Addresses;
        _ -> replace_first_ssu2(Addresses, Published)
    end;
swapped_addresses(Addresses, Published, Introducers, Pub, Intro, FamilyHostOpt) ->
    case first_ssu2(Addresses) of
        undefined ->
            Addresses;
        Current ->
            FamilyHost =
                case FamilyHostOpt of
                    H when is_binary(H), H =/= <<>> -> H;
                    _ -> family_host(Published, Current)
                end,
            NewAddr =
                i2p_router_info:ssu2_introducer_address(
                    FamilyHost, Pub, Intro, Introducers
                ),
            replace_first_ssu2(Addresses, NewAddr)
    end.

first_ssu2([Addr | Rest]) ->
    case maps:get(transport, Addr) of
        <<"SSU", _/binary>> -> Addr;
        _ -> first_ssu2(Rest)
    end;
first_ssu2([]) ->
    undefined.

replace_first_ssu2([Addr | Rest], NewAddr) ->
    case maps:get(transport, Addr) of
        <<"SSU", _/binary>> -> [NewAddr | Rest];
        _ -> [Addr | replace_first_ssu2(Rest, NewAddr)]
    end;
replace_first_ssu2([], _NewAddr) ->
    [].

%% The family placeholder for the non-published address: prefer the host of
%% the originally published SSU2 address (our real family), falling back to
%% the current address's host, then the IPv4 unspecified address.
family_host(Published, _Current) when Published =/= undefined ->
    maps:get(host, maps:get(options, Published), <<"0.0.0.0">>);
family_host(undefined, Current) ->
    maps:get(host, maps:get(options, Current), <<"0.0.0.0">>).

%%%%%%%% %%% Internal %%%%%%%

%% Whether a public endpoint is known for SSU2 publication. `true` when the
%% operator pinned `published_host` to a non-empty binary (authoritative, even
%% when that host is private under `allow_private_host`). Otherwise the supplied
%% host must parse as an IP literal that `i2p_addr_policy:public/1` accepts;
%% a non-literal hostname or an unparseable value is not a known public
%% endpoint.
public_endpoint_known(Host) when is_binary(Host), Host =/= <<>> ->
    case application:get_env(i2per, published_host) of
        {ok, H} when is_binary(H), H =/= <<>> ->
            true;
        _ ->
            case inet:parse_address(binary_to_list(Host)) of
                {ok, Ip} -> i2p_addr_policy:public(Ip);
                {error, _} -> false
            end
    end;
public_endpoint_known(_) ->
    false.

%% Router-level `caps` value: bandwidth class + reachability + floodfill.
%% `R` (reachable) only when NTCP2 is published and no measured peer test has
%% contradicted it. `allow_private_host` no longer gates this: it means "bind
%% to a private address", and reachability is decided by measurement (#JNJ3AB6).
%% The default bandwidth class is `L` (overridable
%% via app env `caps_bandwidth`); `f` is appended for a floodfill.
local_caps() ->
    Bandwidth = application:get_env(i2per, caps_bandwidth, $L),
    Reachable =
        ntcp2_published() andalso not measured_firewalled(),
    Floodfill = i2p_floodfill:is_floodfill(),
    i2p_router_info:caps_string(Bandwidth, Reachable, Floodfill).

%% The measured reachability verdict, written by `m:i2p_ssu2_reachability` on
%% every measured coarse change. An absent key means no test has yet
%% contradicted the operator's configured reachability — the static rule in
%% `f:local_caps/0` is the assertion, and this is what a measurement demotes.
%% Read at use time, so a demotion lands on the next published RouterInfo
%% rather than on the next restart, and the published caps can never claim
%% reachable while the measured verdict says otherwise.
measured_firewalled() ->
    case application:get_env(i2per, measured_reachability) of
        {ok, firewalled} -> true;
        _ -> false
    end.

%% Whether the NTCP2 address is published in the RouterInfo.
%%
%% A non-published (`false`) profile advertises an NTCP2 address in the
%% introducer (non-dialable) form, with no host or port. Floodfills store
%% such RouterInfos: the reserved-range / loopback rejection that stricter
%% peers (i2pd) apply to published addresses does not apply to the
%% non-published form, because there is no host to check. The cost of
%% `false` is inbound reachability -- peers cannot dial us directly -- not
%% store acceptance, so an unpublished profile is not expected to be
%% dropped by floodfills.
ntcp2_published() ->
    case application:get_env(i2per, ntcp2_published) of
        {ok, false} -> false;
        _ -> true
    end.

allow_private_host() ->
    case application:get_env(i2per, allow_private_host) of
        {ok, true} -> true;
        _ -> false
    end.

%% The host we advertise in our RouterInfo. Defaults to the bind `host`; a
%% NATed router sets `published_host` to its public address while keeping
%% `host` as the private bind address (#JNJ3AB6).
published_host(Default) ->
    case application:get_env(i2per, published_host) of
        {ok, H} when is_binary(H), H =/= <<>> -> H;
        _ -> Default
    end.

-doc """
Rebuild a router's local keys with a newly learned public address.

Input: `Local` — the `t:i2p_peer:local_keys/0` map built by `f:build_local/4`
(must carry `ri`, `sign_seed`, `static_pub`, `iv` and `port`); `NewHost` — the
public address to publish, as a non-empty binary.
Output: an updated local map whose RouterInfo is re-signed over `NewHost`,
keeping the identity, signing key and ports stable. The router `hash` is
unchanged.

Used by the UPnP path when the gateway's external IP is discovered after boot,
so a NATed router can publish a reachable address without a manual
`published_host` (#JNJ3AB6).
""".
-spec rebuild_with_published_host(i2p_peer:local_keys(), binary()) -> i2p_peer:local_keys().
rebuild_with_published_host(Local, NewHost) when is_binary(NewHost), NewHost =/= <<>> ->
    rebuild_with_published_address(Local, NewHost, undefined).

-doc """
Rebuild a router's local keys with a newly learned public address, optionally
over a different published SSU2 port.

Input: `Local` — the `t:i2p_peer:local_keys/0` map built by `f:build_local/4`
(must carry `ri`, `sign_seed`, `static_pub`, `iv` and `port`); `NewHost` — the
public address to publish, as a non-empty binary; `NewSsu2Port` — the
externally reachable UDP port, or `undefined` to keep whatever port is already
published.
Output: an updated local map whose RouterInfo is re-signed over `NewHost`,
keeping the identity, signing key, TCP port and router hash stable.

The optional port exists because the two discovery paths answer different
questions. UPnP learns the gateway's external **IP** and maps the same port
through, so it leaves the port alone. An SSU2 peer test reports the endpoint
Charlie actually saw, which may be a NAT-assigned port unlike the one the
listener bound — publishing only the IP would advertise an address that is
half right and therefore unreachable (#7ZVJ155).

Keeping the already-published port when `NewSsu2Port` is `undefined` is
deliberate: a later UPnP IP update must not undo a port a peer test discovered.
""".
-spec rebuild_with_published_address(i2p_peer:local_keys(), binary(), undefined | 1..65535) ->
    i2p_peer:local_keys().
rebuild_with_published_address(Local, NewHost, NewSsu2Port) when
    is_binary(NewHost),
    NewHost =/= <<>>,
    (NewSsu2Port =:= undefined orelse
        (is_integer(NewSsu2Port) andalso NewSsu2Port >= 1 andalso NewSsu2Port =< 65535))
->
    #{
        ri := RI,
        static_pub := Pub,
        iv := IV,
        port := Port,
        sign_seed := Seed
    } = Local,
    Intro = maps:get(intro_key, Local, <<>>),
    Identity = i2p_router_info:identity(RI),
    Configured = i2p_transport:configured(),
    Ssu2Enabled = lists:member(ssu2, Configured) andalso ssu2_available(),
    TransportLocal = #{
        host => NewHost,
        port => Port,
        ssu2_port => published_ssu2_port(Local, Port, NewSsu2Port),
        static_pub => Pub,
        iv => IV,
        published => ntcp2_published(),
        ntcp2_published => ntcp2_published(),
        intro_key => Intro,
        ssu2_published => true,
        ssu2_introducers => [],
        ssu2_family_host => NewHost
    },
    Addresses = i2p_transport:published_addresses(TransportLocal),
    Opts = #{
        <<"netId">> => <<"2">>,
        <<"router.version">> => <<"0.9.74">>,
        <<"caps">> => local_caps()
    },
    Fresh = i2p_router_info:build(Identity, erlang:system_time(millisecond), Addresses, Opts, Seed),
    SSU2 =
        case Ssu2Enabled of
            true -> i2p_transport:published_address(ssu2, TransportLocal);
            false -> undefined
        end,
    Local#{
        ri => Fresh,
        ssu2_addr =>
            case SSU2 of
                undefined -> maps:get(ssu2_addr, Local, undefined);
                _ -> SSU2
            end,
        ssu2_published => true,
        ssu2_introducers => [],
        ssu2_family_host => NewHost
    }.

%% The UDP port to publish: the caller's when it has one, otherwise the port
%% already in the published SSU2 address, otherwise the configured default.
published_ssu2_port(Local, TcpPort, undefined) ->
    case published_ssu2_port(Local) of
        undefined -> ssu2_port(TcpPort);
        Port -> Port
    end;
published_ssu2_port(_Local, _TcpPort, Port) ->
    Port.

published_ssu2_port(Local) ->
    case maps:get(ssu2_addr, Local, undefined) of
        #{options := Options} ->
            case maps:get(<<"port">>, Options, undefined) of
                P when is_integer(P), P >= 1, P =< 65535 ->
                    P;
                P when is_binary(P), P =/= <<>> ->
                    case string:to_integer(binary_to_list(P)) of
                        {N, []} when N >= 1, N =< 65535 -> N;
                        _ -> undefined
                    end;
                _ ->
                    undefined
            end;
        _ ->
            undefined
    end.

%% SSU2 introduction key: deterministically derived from the router's static
%% X25519 private key so it is stable across restarts without a file-format
%% bump, yet secret (only the holder of the static key can derive it).
intro_key(StaticPriv) ->
    crypto:hash(sha256, <<StaticPriv/binary, "i2p-ssu2-intro">>).

-doc """
The UDP transport setting in force.

Mirrors app env `i2per` -> `ssu2` (default `no_udp`). The three values are
`t:ssu2_setting/0`; see the type for what they mean.

**Unknown values are refused rather than defaulted.** A typo would otherwise
give an operator who asked for `prefer_udp` a router that publishes no SSU2
address at all and quietly declines every UDP dial, with nothing in the log to
say so -- and the boot line reports this key, so a setting that was read as
something else is a setting nobody can account for at 3am.

**`ssu2_enabled` is still read, and only as a fallback.** A configuration
written before the enum still means what it meant: `true` was serving UDP *and*
reaching for it first, which is `prefer_udp`, and `false` is `no_udp`. So nothing
silently changes meaning. `ssu2` wins when both are set, because the enum is the
key an operator is being asked to edit.
""".
-spec ssu2_setting() -> ssu2_setting().
ssu2_setting() ->
    case application:get_env(i2per, ssu2) of
        undefined -> legacy_ssu2_setting();
        {ok, Setting} -> known_ssu2_setting(Setting)
    end.

%% The deprecated boolean, at the meaning it always had. `true` gated both the
%% published address and the outbound preference together, so it is `prefer_udp`
%% and not `enable_udp`; reading it as the weaker value would silently change
%% which transport a live router dials, which is the one thing the mapping has to
%% preserve.
legacy_ssu2_setting() ->
    case application:get_env(i2per, ssu2_enabled) of
        {ok, true} -> prefer_udp;
        _ -> no_udp
    end.

known_ssu2_setting(no_udp) -> no_udp;
known_ssu2_setting(enable_udp) -> enable_udp;
known_ssu2_setting(prefer_udp) -> prefer_udp;
known_ssu2_setting(Unknown) -> erlang:error({unknown_ssu2_setting, Unknown}).

-doc """
Whether this router serves the SSU2 transport.

Input: none.
Output: `true` when `f:ssu2_setting/0` is `enable_udp` or `prefer_udp`.

The first half of the transport terms: this router binds a listener and
publishes an address, so peers *may* reach it over UDP. Nothing about whether
they do -- a peer behind a stateful firewall publishes an address and is served
and unreachable at once, which is why **measured reachability** is a separate
term with its own ladder.

`m:i2per_sup` consults this to decide whether to bring SSU2 up at boot, and
`f:build_local/5` to decide whether the RouterInfo carries the address. Both are
questions about what this router serves, which is why both ask this and neither
asks `f:ssu2_preferred/0`.
""".
-spec ssu2_available() -> boolean().
ssu2_available() ->
    ssu2_setting() =/= no_udp.

-doc """
Whether this router reaches for SSU2 first when dialing.

Input: none.
Output: `true` only when `f:ssu2_setting/0` is `prefer_udp`.

The second half of the transport terms, and deliberately a separate question
from `f:ssu2_available/0`: under `enable_udp` this router serves UDP and still
dials NTCP2 first, which is the state i2p-java's bid values describe once it has
a session. A router may serve both transports and reach for one of them.
""".
-spec ssu2_preferred() -> boolean().
ssu2_preferred() ->
    case application:get_env(i2per, ssu2_preferred) of
        {ok, V} when is_boolean(V) -> V;
        _ -> ssu2_setting() =:= prefer_udp
    end.

-doc """
The UDP port the SSU2 listener binds, given the router's TCP port.

Input: the router's TCP port.
Output: app env `i2per` -> `ssu2_port` when it is a valid port, the TCP port
otherwise. One default, restated nowhere.
""".
%% SSU2 UDP port: defaults to the configured TCP port (like real routers,
%% which serve both transports on the same port number).
ssu2_port(TcpPort) ->
    case application:get_env(i2per, ssu2_port) of
        {ok, P} when is_integer(P), P >= 1, P =< 65535 -> P;
        _ -> TcpPort
    end.

generate_and_write(Path) ->
    {StaticPub, StaticPriv} = i2p_crypto:x25519_keygen(),
    {SignPub, SignSeed} = i2p_crypto:ed25519_keygen(),
    IV = crypto:strong_rand_bytes(16),
    Id = #{
        static_priv => StaticPriv,
        static_pub => StaticPub,
        sign_pub => SignPub,
        sign_seed => SignSeed,
        iv => IV,
        identity => i2p_keys:from_keys(StaticPub, SignPub)
    },
    Bin = encode_identity(Id),
    case file:write_file(Path, Bin) of
        ok -> {ok, Id};
        {error, _} = Err -> Err
    end.

encode_identity(#{
    static_priv := SPriv,
    sign_seed := SigSeed,
    iv := IV,
    identity := Identity
}) ->
    IdentityBin = i2p_keys:to_binary(Identity),
    <<?FILE_VERSION:8, (byte_size(IdentityBin)):16, IdentityBin/binary, SPriv/binary,
        SigSeed/binary, IV/binary>>.

decode_identity(
    <<?FILE_VERSION:8, IdLen:16, IdentityBin:IdLen/binary, SPriv:32/binary, SigSeed:32/binary,
        IV:16/binary>>
) ->
    case i2p_keys:parse(IdentityBin) of
        {ok, Identity} ->
            {ok, #{
                static_priv => SPriv,
                static_pub => i2p_keys:public_key(Identity),
                sign_pub => i2p_keys:signing_key(Identity),
                sign_seed => SigSeed,
                iv => IV,
                identity => Identity
            }};
        {error, _} ->
            {error, bad_identity_file}
    end;
decode_identity(_) ->
    {error, bad_identity_file}.
