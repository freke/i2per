-module(i2p_client).

-moduledoc """
Client-side tunnel usage: lease selection and end-to-end garlic payloads.

Pure helpers shared by the SAM bridge and the tunnel manager's client paths.
A sender resolves a remote destination to its freshest unexpired lease
(`f:pick_lease/1`), wraps raw stream bytes into a destination-addressed
garlic message (`f:wrap_payload/2`), and injects the result into one of its
outbound tunnels (`f:send_wire/2`) naming the lease's gateway and tunnel ID.
The receiver opens the arriving garlic with the destination's ECIES private
key (`f:unwrap_payload/2`) and feeds the bytes to the owning session.

## Usage

```erlang
{ok, {Gateway, TunnelID}} = i2p_client:pick_lease(LS),
{ok, Body} = i2p_client:wrap_payload(DestPub, <<"hello">>),
StdMsg = i2p_i2np:encode_std(#{type => 11, msg_id => ID,
                               expiration_ms => erlang:system_time(millisecond) + 60_000,
                               body => Body}),
%% The caller plays the outbound-gateway role itself, so the framing and the
%% inverse-layer crypto cost the tunnel manager nothing.
{ok, Injection} = i2p_tunnel_srv:outbound_injection(TunID),
ok = i2p_tunnel_srv:inject(Injection, {tunnel, Gateway, TunnelID}, StdMsg).
```
""".
-export([
    pick_lease/1,
    pick_lease/2,
    pick_lease_v1/1,
    pick_lease_v1/2,
    wrap_payload/2,
    unwrap_payload/2,
    route_to_dest/1,
    find_lease_set_identity/1,
    send_wire/2,
    send_datagram/5,
    send_raw/2,
    datagram_wire/5
]).

-export_type([route/0]).

-doc """
A pinned end-to-end stream route: one of our outbound tunnels plus the
remote destination's freshest lease and identity fields. Built by
`f:route_to_dest/1`, consumed by `f:send_wire/2`.
""".
-type route() :: #{
    out_tid := 0..16#FFFFFFFF,
    gw := i2p_crypto:hash(),
    tid := 0..16#FFFFFFFF,
    dest_pub := binary(),
    dest_crypt => 0 | 4,
    dest_bin => binary(),
    dest_hash => i2p_crypto:hash(),
    local_dest => binary()
}.

-doc """
The lease a sender picked: the gateway router hash and the inbound tunnel
ID to address the payload to.
""".
-type selected_lease() :: {i2p_crypto:hash(), 0..16#FFFFFFFF}.

%% I2NP Data message type (i2pd's `eI2NPData`): the payload carrier inside the
%% end-to-end clove. It is 20 on the I2NP wire, not the 7 some older
%% documentation shows.
-define(DATA_TYPE, 20).
%% Clove lifetime in seconds from creation.
-define(CLOVE_LIFETIME_S, 60).

-doc """
Pick the freshest unexpired lease of a LeaseSet, at the current wall clock.

Output: `{ok, SelectedLease}` or `error` when every lease has expired.
""".
-spec pick_lease(i2p_leaset:lease_set()) -> {ok, selected_lease()} | error.
pick_lease(LS) ->
    pick_lease(LS, erlang:system_time(millisecond)).

%% The I2P date fields on the wire are 4-byte milliseconds (see
%% `m:i2p_leaset`), so expiry uses serial-number arithmetic modulo 2^32:
%% a lease is fresh when its end_date lands in the first half of the
%% window after now.
-define(DATE_MASK, 16#FFFFFFFF).
-define(DATE_HALF_WINDOW, 16#80000000).

-doc """
Pick the freshest unexpired lease of a LeaseSet against a fixed clock.

Input: `LS` — the decoded LeaseSet; `NowMs` — the reference time in ms.
Output: `{ok, SelectedLease}` or `error` when every lease has expired.
""".
-spec pick_lease(i2p_leaset:lease_set(), non_neg_integer()) ->
    {ok, selected_lease()} | error.
pick_lease(LS, NowMs) ->
    pick_lease_generic(
        i2p_leaset:leases(LS),
        NowMs,
        fun(EndDate, Now) ->
            Delta = (EndDate - Now) band ?DATE_MASK,
            Delta > 0 andalso Delta < ?DATE_HALF_WINDOW
        end
    ).

-doc """
Pick the freshest unexpired lease of a v1 LeaseSet, at the current wall clock.

Output: `{ok, SelectedLease}` or `error` when every lease has expired.
""".
-spec pick_lease_v1(i2p_leaset_v1:lease_set()) -> {ok, selected_lease()} | error.
pick_lease_v1(LS) ->
    pick_lease_v1(LS, erlang:system_time(millisecond)).

-doc """
Pick the freshest unexpired lease of a v1 LeaseSet against a fixed clock.

Input: `LS` — the decoded v1 LeaseSet; `NowMs` — the reference time in ms.
Output: `{ok, SelectedLease}` or `error` when every lease has expired.
""".
-spec pick_lease_v1(i2p_leaset_v1:lease_set(), non_neg_integer()) ->
    {ok, selected_lease()} | error.
pick_lease_v1(LS, NowMs) ->
    pick_lease_generic(
        i2p_leaset_v1:leases(LS),
        NowMs,
        fun(EndDate, Now) -> EndDate > Now end
    ).

%% Shared lease-selection core used by both LeaseSet versions. `FreshPred`
%% decides whether a lease is still usable against `NowMs`; the v2 version
%% wraps the 4-byte end_date, the v1 version compares its 8-byte end_date
%% directly.
pick_lease_generic(Leases, NowMs, FreshPred) ->
    Fresh = [L || L <- Leases, FreshPred(maps:get(end_date, L), NowMs)],
    case Fresh of
        [] ->
            error;
        _ ->
            Sorted = lists:sort([{maps:get(end_date, L), L} || L <- Fresh]),
            {_MaxEnd, Best} = lists:last(Sorted),
            {ok, {maps:get(gateway, Best), maps:get(tunnel_id, Best)}}
    end.

-doc """
Wrap raw stream payload for a remote destination.

Builds one local-delivery clove carrying an I2NP Data message with the raw
bytes, Noise-N wrapped to the destination's ECIES static key — the same
one-shot format as router-directed garlic, addressed to a client identity.

Input: `DestCryptoPub` — the remote destination's X25519 public key;
`Payload` — the raw stream bytes.
Output: `{ok, GarlicBody}` — the garlic I2NP body ready to send as a
type-11 standard-header message through an outbound tunnel.
""".
-spec wrap_payload(i2p_crypto:x25519_public_key(), binary()) -> {ok, <<_:8, _:_*8>>}.
wrap_payload(DestCryptoPub, Payload) ->
    #{body := Body} = i2p_garlic:wrap_router([data_clove(Payload)], DestCryptoPub),
    {ok, Body}.

%% One local-delivery clove carrying `Payload` as an I2NP Data message.
data_clove(Payload) ->
    #{
        delivery => local,
        type => ?DATA_TYPE,
        msg_id => crypto:strong_rand_bytes(4),
        %% The inner I2NP header's expiration is a 4-byte I2P Date:
        %% milliseconds since the epoch, modulo 2^32.
        expiration => (erlang:system_time(millisecond) + ?CLOVE_LIFETIME_S * 1000) band 16#FFFFFFFF,
        data => Payload
    }.

%% The payload blocks of a ratchet payload carrying `Payload`.
data_blocks(Payload) ->
    [#{type => garlic_clove, data => i2p_garlic:encode_clove(data_clove(Payload))}].

-doc """
Wrap raw stream payload for a classic Ed25519 + ElGamal destination.

`f:wrap_payload/2` seals to an X25519 key with the ECIES ratchet, which a
crypto type 0 destination cannot open. Here the payload travels as an I2NP
Data message inside a classic garlic payload, sealed with the destination's
2048-bit ElGamal key (`m:i2p_garlic:wrap_elgamal/3`).

Input: `DestElgPub` - the 256-byte ElGamal key from the v1 LeaseSet;
`DestHash` - the destination hash for the clove's delivery instructions;
`Payload` - the raw stream bytes.
Output: `{ok, GarlicBody}`.
""".
-spec wrap_elgamal(i2p_elgamal:public_key(), i2p_crypto:hash(), binary()) ->
    {ok, <<_:8, _:_*8>>}.
wrap_elgamal(DestElgPub, DestHash, Payload) ->
    Msg = i2p_i2np:encode(#{
        type => ?DATA_TYPE,
        msg_id => crypto:strong_rand_bytes(4),
        expiration => (erlang:system_time(millisecond) + ?CLOVE_LIFETIME_S * 1000) band 16#FFFFFFFF,
        body => Payload
    }),
    {ok, i2p_garlic:wrap_elgamal(DestElgPub, DestHash, Msg)}.

-doc """
Open an end-to-end garlic payload with a destination's ECIES private key.

Inverse of `f:wrap_payload/2`.

Input: `DestCryptoPriv` — the local destination's X25519 private key;
`GarlicBody` — the type-11 message body received out of an inbound tunnel.
Output: `{ok, Payload}` — the raw stream bytes; `error` when the message
was not addressed to this destination or is malformed.
""".
-spec unwrap_payload(i2p_crypto:x25519_private_key(), binary()) -> {ok, binary()} | error.
unwrap_payload(DestCryptoPriv, GarlicBody) ->
    case i2p_i2np:decode_garlic(GarlicBody) of
        {ok, #{data := Encrypted}} ->
            case i2p_garlic:unwrap_router(Encrypted, DestCryptoPriv) of
                {ok, Blocks} ->
                    case
                        [D || #{type := ?DATA_TYPE, data := D} <- i2p_garlic:extract_cloves(Blocks)]
                    of
                        [Payload] -> {ok, Payload};
                        _ -> error
                    end;
                error ->
                    error
            end;
        error ->
            error
    end.

-doc """
Resolve a return route to a remote destination.

Looks the LeaseSet up in the local NetDb first and falls back to the
tunnel-based remote lookup (`m:i2p_lookup_srv`), picks the freshest unexpired
lease and pins one of our outbound tunnels.

Input: `DestBin` — the 391-byte destination identity binary.
Output: `{ok, Route}` — see `t:route/0`; `error` when the destination does
not parse, its LeaseSet cannot be found, every lease expired, or no outbound
tunnel exists yet.
""".
-spec route_to_dest(binary()) -> {ok, route()} | error.
route_to_dest(DestBin) ->
    case i2p_keys:parse_destination(DestBin) of
        {ok, Identity} -> lease_route(Identity, DestBin);
        {error, _Reason} -> error
    end.

-doc """
Transport for streaming connections: garlic-wrap ONE encoded streaming packet
for the route's destination and inject it into the pinned outbound tunnel
toward the lease. A vanished tunnel drops the packet; the connection's resend
machinery recovers it, so this returns `ok` either way and does not propagate.

**The work runs in the caller.** `m:i2p_tunnel_srv:outbound_injection/1` is
asked only which tunnel to play the outbound-gateway role on, and answers
before any framing happens; `f:inject/3` then does the fragmentation and the
inverse-layer crypto in this process. Two client sends therefore do not
serialise behind one another, and neither waits on transit frames for other
routers or on a tunnel build -- the tunnel manager's mailbox is shared with
all of that.

**The drop is counted, not silent.** `m:i2p_counters` records it as
`client_messages_dropped_no_tunnel`, which is the companion to
`transit_frames_dropped_no_route`: that one is a frame this router could not
route, this is a message it routed and could not deliver. Not propagating is a
deliberate consequence of the resend guarantee above, not an absence of
reporting -- and the two are different, which is why the count exists.

Input: `Route` — a route from `f:route_to_dest/1`; `Wire` — one encoded
streaming packet.
Output: `ok` or `{error, term()}`.
""".
-spec send_wire(route(), binary()) -> ok | {error, term()}.
send_wire(#{out_tid := OutTid, gw := Gw, tid := Tid} = Route, Wire) ->
    case build_wire(Route, Wire) of
        {ok, GarlicBody} ->
            StdMsg =
                i2p_i2np:encode_std(#{
                    type => 11,
                    msg_id => crypto:strong_rand_bytes(4),
                    expiration_ms => erlang:system_time(millisecond) + 60000,
                    body => GarlicBody
                }),
            case i2p_tunnel_srv:outbound_injection(OutTid) of
                {ok, Injection} ->
                    i2p_tunnel_srv:inject(Injection, {tunnel, Gw, Tid}, StdMsg);
                error ->
                    i2p_counters:add(client_messages_dropped_no_tunnel, 1),
                    {error, dropped_no_tunnel}
            end;
        {error, pending} ->
            %% The New Session Reply is outstanding and this payload is
            %% queued in the ratchet server; the stream resends it.
            ok;
        {error, _} = Error ->
            Error
    end.

%% The garlic body for one wire packet: ElGamal for classic destinations,
%% the ratchet when the route names our local destination, and the one-shot
%% Noise-N wrap otherwise.
build_wire(Route, Wire) ->
    case maps:get(dest_crypt, Route, 4) of
        0 ->
            %% wrap_elgamal/3 already answers {ok, Body}.
            wrap_elgamal(maps:get(dest_pub, Route), maps:get(dest_hash, Route), Wire);
        _ ->
            case maps:find(local_dest, Route) of
                {ok, LocalDest} ->
                    case
                        i2p_ratchet_srv:send(
                            LocalDest, maps:get(dest_pub, Route), data_blocks(Wire)
                        )
                    of
                        {ok, Body} -> {ok, Body};
                        {error, Reason} -> {error, Reason}
                    end;
                error ->
                    wrap_payload(maps:get(dest_pub, Route), Wire)
            end
    end.

-doc """
Resolve `Target` and send it one datagram from `FromDest` signed by `SignPriv`.

`Kind` selects the wrapper: `repliable` wraps `Payload` in a Datagram1 clove
that carries `FromDest` and its signature, and `datagram2` uses the Datagram2
format, whose signature also covers the target's destination hash. A raw
datagram carries no sender identity at all and goes through `f:send_raw/2`.

`Target` may be a base64 destination, a `.b32.i2p` address, or an
address-book name. Output: `ok` once the wire frame enters the outbound
tunnel, `{error, no_route}` when the target does not resolve to a lease, or
`{error, encode_failed}` when the sender destination and keys cannot produce
a frame.
""".
-spec send_datagram(
    repliable | datagram2,
    binary(),
    i2p_crypto:ed25519_seed(),
    binary() | string(),
    binary() | iolist()
) -> ok | {error, term()}.
send_datagram(Kind, FromDest, SignPriv, Target, Payload) ->
    case resolve_send_target(Target) of
        {ok, Route} ->
            TargetHash = maps:get(dest_hash, Route),
            BinPayload = iolist_to_binary(Payload),
            case datagram_wire(Kind, FromDest, SignPriv, TargetHash, BinPayload) of
                {ok, Wire} ->
                    send_wire(Route, Wire);
                error ->
                    {error, encode_failed}
            end;
        error ->
            {error, no_route}
    end.

-doc """
Resolve `Target` and send it `Payload` bare, with no sender identity.

The receiver learns nothing about the sender, so a raw datagram cannot be
replied to. Output: `ok`, or `{error, no_route}` when `Target` does not
resolve to a lease.
""".
-spec send_raw(binary() | string(), binary() | iolist()) -> ok | {error, term()}.
send_raw(Target, Payload) ->
    case resolve_send_target(Target) of
        {ok, Route} ->
            send_wire(Route, iolist_to_binary(Payload));
        error ->
            {error, no_route}
    end.

-doc """
Build the Data-clove payload for one datagram without sending it.

`TargetHash` is the target destination's 32-byte hash, which only
`datagram2` signs over. Output: `{ok, Wire}` or `error` when the sender
destination, the hash, or the payload does not fit the format.
""".
-spec datagram_wire(
    repliable | datagram2, binary(), i2p_crypto:ed25519_seed(), binary(), binary()
) -> {ok, binary()} | error.
datagram_wire(repliable, FromDest, SignPriv, _TargetHash, Payload) ->
    i2p_datagram:encode(FromDest, SignPriv, Payload);
datagram_wire(datagram2, FromDest, SignPriv, TargetHash, Payload) ->
    i2p_datagram:encode2(FromDest, SignPriv, TargetHash, Payload).

%% lease_route/2 — finish route resolution once the identity parses.
-spec lease_route(i2p_keys:identity(), binary()) -> {ok, route()} | error.
lease_route(Identity, DestBin) ->
    DestHash = i2p_keys:hash(Identity),
    LS =
        case i2p_netdb_srv:find_ls(DestHash) of
            {ok, Found} ->
                {ok, {v2, Found}};
            not_found ->
                case i2p_netdb_srv:find_ls_v1(DestHash) of
                    {ok, Found1} ->
                        {ok, {v1, Found1}};
                    not_found ->
                        case i2p_lookup_srv:find_ls(DestHash) of
                            {ok, Found2} ->
                                {ok, {v2, Found2}};
                            {error, _} ->
                                case i2p_lookup_srv:find_ls_v1(DestHash) of
                                    {ok, Found3} -> {ok, {v1, Found3}};
                                    {error, _} -> error
                                end
                        end
                end
        end,
    case LS of
        {ok, {v2, LeaseSet}} ->
            case pick_lease(LeaseSet) of
                error ->
                    error;
                {ok, {Gw, Tid}} ->
                    {DestPub, DestCrypt} = destination_key(LeaseSet, Identity),
                    finish_lease_route(Gw, Tid, DestBin, DestHash, DestPub, DestCrypt)
            end;
        {ok, {v1, LeaseSet}} ->
            case pick_lease_v1(LeaseSet) of
                {ok, {Gw, Tid}} ->
                    %% A v1 LeaseSet carries its own 256-byte ElGamal
                    %% encryption key; it is the key the destination expects
                    %% garlic encrypted to, whether or not the destination
                    %% identity also has one.
                    finish_lease_route(
                        Gw, Tid, DestBin, DestHash, i2p_leaset_v1:encryption_key(LeaseSet), 0
                    );
                error ->
                    error
            end;
        error ->
            error
    end.

finish_lease_route(Gw, Tid, DestBin, DestHash, DestPub, DestCrypt) ->
    case i2p_tunnel_srv:pick_outbound() of
        {ok, OutTid, _Entry} ->
            {ok, #{
                out_tid => OutTid,
                gw => Gw,
                tid => Tid,
                dest_pub => DestPub,
                dest_crypt => DestCrypt,
                dest_bin => DestBin,
                dest_hash => DestHash
            }};
        error ->
            error
    end.

%% destination_key/2 - the key a LeaseSet2 advertises for garlic encryption,
%% and its crypto type. A destination can publish more than one key section
%% (i2pd keeps ElGamal and ECIES keys side by side), and the identity's own
%% crypto type is not the answer: an Ed25519 + ElGamal identity may publish an
%% ECIES-X25519 key, and sending it ElGamal garlic means it can never decrypt
%% (observed in the bed as supports_elgamal=0 on the i2pd destination).
-spec destination_key(i2p_leaset:lease_set(), i2p_keys:identity()) ->
    {binary(), 0 | 4}.
destination_key(LeaseSet, Identity) ->
    Keys = i2p_leaset:keys(LeaseSet),
    case [K || #{enc_type := 4, key := K} <- Keys] of
        [X25519 | _] ->
            {X25519, 4};
        [] ->
            case [K || #{enc_type := 0, key := K} <- Keys] of
                [ElGamal | _] -> {ElGamal, 0};
                [] -> {i2p_keys:public_key(Identity), i2p_keys:crypt_type(Identity)}
            end
    end.

%% resolve_send_target/1 — a datagram target as a base64 destination, a
%% .b32.i2p name, or an address-book hostname, resolved to a lease route.
-spec resolve_send_target(binary() | string()) -> {ok, route()} | error.
resolve_send_target(Target) when is_list(Target) ->
    resolve_send_target(list_to_binary(Target));
resolve_send_target(Target) when is_binary(Target) ->
    case i2p_keys:from_b64_destination(Target) of
        {ok, Identity} ->
            route_to_dest(i2p_keys:to_binary(Identity));
        {error, _} ->
            resolve_named_target(Target)
    end.

%% resolve_named_target/1 — a base64 destination did not parse. A `.b32.i2p`
%% name carries the destination hash, so resolve the hash through the NetDb or
%% the lookup service and recover the identity from the LeaseSet. Anything
%% else goes through the address book.
-spec resolve_named_target(binary()) -> {ok, route()} | error.
resolve_named_target(Target) ->
    case i2p_sam_parse:parse_b32_address(Target) of
        {ok, DestHash} ->
            case find_lease_set_identity(DestHash) of
                {ok, Identity} ->
                    route_to_dest(i2p_keys:to_binary(Identity));
                error ->
                    resolve_book_target(Target)
            end;
        error ->
            resolve_book_target(Target)
    end.

-doc """
Resolve a destination hash to its identity.

Looks the LeaseSet up in the local NetDb first (v2 then v1), and falls back to
the tunnel-based remote lookup (`m:i2p_lookup_srv`) for both versions.

Input: `DestHash` - the 32-byte destination hash (the NetDb key, also the
prefix of a `.b32.i2p` address).
Output: `{ok, Identity}` from the LeaseSet's destination, or `error`.
""".
-spec find_lease_set_identity(i2p_crypto:hash()) -> {ok, i2p_keys:identity()} | error.
find_lease_set_identity(DestHash) ->
    case i2p_netdb_srv:find_ls(DestHash) of
        {ok, Found} ->
            {ok, i2p_leaset:identity(Found)};
        not_found ->
            case i2p_netdb_srv:find_ls_v1(DestHash) of
                {ok, Found1} ->
                    {ok, i2p_leaset_v1:identity(Found1)};
                not_found ->
                    case i2p_lookup_srv:find_ls(DestHash) of
                        {ok, Found2} ->
                            {ok, i2p_leaset:identity(Found2)};
                        {error, _} ->
                            case i2p_lookup_srv:find_ls_v1(DestHash) of
                                {ok, Found3} -> {ok, i2p_leaset_v1:identity(Found3)};
                                {error, _} -> error
                            end
                    end
            end
    end.

%% resolve_book_target/1 — the base64 parse failed: retry through the
%% address book, then route to the destination it returned.
-spec resolve_book_target(binary()) -> {ok, route()} | error.
resolve_book_target(Target) ->
    case i2p_addressbook:resolve(Target) of
        {ok, DestB64} ->
            case i2p_keys:from_b64_destination(DestB64) of
                {ok, Identity} -> route_to_dest(i2p_keys:to_binary(Identity));
                {error, _} -> error
            end;
        {error, _} ->
            error
    end.
