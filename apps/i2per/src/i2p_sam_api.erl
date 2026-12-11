-module(i2p_sam_api).

-moduledoc """
Public, versioned Erlang API for companion applications.

This is the socket-free entry point that Tier 1 presentation apps
(`i2per_proxy`, `i2per_tun`, ...) use to talk to the core over the Erlang
network, per ADR 0001 and ADR 0004 (E1CHFWF). It replaces the SAM-over-TCP
client path those apps used to duplicate: instead of opening a TCP socket to
port 7656 and driving the SAM line protocol, a companion app calls these
functions (locally or via `erpc`) and gets back Erlang terms.

The API is versioned: `f:version/0` reports the contract version a caller is
compiled against, so a companion app can detect a core that is older or newer
than itself before it relies on a shape. Additions are additive within a
version; a breaking change bumps the number.

## Usage

```erlang
Vsn = i2p_sam_api:version(),
{ok, DestB64} = i2p_sam_api:naming_lookup(<<"peer.i2p">>),
{ok, Dest} = i2p_sam_api:create_destination().
```
""".

-export([
    version/0,
    naming_lookup/1,
    create_destination/0,
    create_destination/1,
    create_session/1,
    create_session/0,
    stream_connect/3,
    stream_send/2,
    stream_close/1,
    close_session/1,
    stop_session/1,
    session_dest_b64/1,
    raw_send/2,
    datagram_send/2,
    datagram_send/3,
    datagram2_send/2,
    datagram2_send/3
]).

%% The specs are contracts: these may grow beyond today's literal success
%% typing, so narrowing them would make them hand-maintained copies.
-dialyzer(
    {no_underspecs, [
        version/0,
        create_destination/0,
        create_destination/1,
        create_session/0,
        create_session/1,
        stream_connect/3,
        stream_send/2,
        stream_close/1,
        session_dest_b64/1,
        raw_send/2,
        datagram_send/2,
        datagram_send/3,
        datagram2_send/2,
        datagram2_send/3
    ]}
).

-doc "Contract version of this API.".
-spec version() -> pos_integer().
version() -> 1.

-doc """
Resolve a name to a destination base64 string.

`Name` may be a `.b32.i2p` address, a hostname known to the local
address book, or a base64 destination. Runs on the core node; a companion
app calls it via `erpc:call(RouterNode, i2p_sam_api, naming_lookup, [Name])`.

Output: `{ok, DestB64}` or `{error, Reason}`.
""".
-spec naming_lookup(binary() | string()) -> {ok, binary()} | {error, term()}.
naming_lookup(Name) when is_list(Name) ->
    naming_lookup(list_to_binary(Name));
naming_lookup(Name) when is_binary(Name) ->
    case i2p_addressbook:resolve(Name) of
        {ok, DestB64} ->
            {ok, DestB64};
        {error, Reason} ->
            %% Fall back to treating the input as an already-encoded
            %% destination: validate it parses, then echo it back.
            case i2p_keys:from_b64_destination(Name) of
                {ok, _Identity} ->
                    {ok, Name};
                {error, _} ->
                    {error, Reason}
            end
    end.

-doc """
Generate a fresh destination (identity + private keys) for a companion app.

Output: a map with `identity`, `crypto_priv`, `sign_priv`, and the
base64-encoded destination `dest_b64`. The companion app owns these keys;
the core never stores them, matching how SAM's `DEST GENERATE` behaves.
""".
-spec create_destination() -> map().
create_destination() ->
    create_destination(#{}).

-doc """
Generate a fresh destination, honoring `sig_type` in `Opts` (default 7,
Ed25519, the only type this router supports). Returns
`{error, {unsupported_sig_type, T}}` when `sig_type` is present and not 7.
""".
-spec create_destination(map()) -> map() | {error, {unsupported_sig_type, term()}}.
create_destination(Opts) ->
    case maps:get(sig_type, Opts, 7) of
        7 ->
            #{identity := Identity, crypto_priv := CPriv, sign_priv := SPriv} =
                i2p_keys:generate_with_privkeys(),
            DestB64 = i2p_keys:to_b64(Identity),
            #{
                identity => Identity,
                crypto_priv => CPriv,
                sign_priv => SPriv,
                dest_b64 => DestB64
            };
        Other ->
            {error, {unsupported_sig_type, Other}}
    end.

-doc """
Create a headless client session.

`Opts` may carry `tunnel_lengths`, a map of `in_len`/`out_len` hop counts,
and `owner`, the pid of the process that owns the session.
Returns `{ok, Pid, DestB64}` where `Pid` is the session process and
`DestB64` is this session's destination, or `{error, Reason}`.

The session is **not linked to the caller**. A companion app reaches this
function over `erpc:call/5`, and the worker erpc spawns for a call with a
timeout exits abnormally as it delivers the reply, so a link would kill
the session at creation. The caller owns it: it lives until
`f:close_session/1`, and every caller has to close it on *every* path,
including the one where the connect it was created for then fails.

Pass `owner => self()` in `Opts` and the session watches that process: if
it dies without closing the session, the session stops and takes its
connections with it. Without `owner`, a crashed companion app leaks the
session and everything behind it.
""".
-spec create_session() -> {ok, pid(), binary()} | {error, term()}.
create_session() ->
    create_session(#{}).

-spec create_session(map()) -> {ok, pid(), binary()} | {error, term()}.
create_session(Opts) ->
    Gen = i2p_keys:generate_with_privkeys(),
    #{identity := Identity, crypto_priv := CPriv, sign_priv := SPriv} = Gen,
    Args = #{
        identity => Identity,
        crypto_priv => CPriv,
        sign_priv => SPriv,
        tunnel_lengths => maps:get(tunnel_lengths, Opts, #{}),
        ephemeral => maps:get(ephemeral, Opts, false),
        owner => maps:get(owner, Opts, undefined)
    },
    case i2p_client_session:start(Args) of
        {ok, Pid} ->
            {ok, Pid, i2p_keys:to_b64(Identity)};
        {error, Reason} ->
            {error, Reason}
    end.

-doc "Destination base64 of a session created by `f:create_session/0-1`.".
-spec session_dest_b64(pid()) -> binary().
session_dest_b64(Pid) ->
    gen_server:call(Pid, dest_b64).

-doc """
Open a streaming connection from `Session` to `Target`.

`Target` is a base64 destination, a `.b32.i2p` address, or a hostname
resolvable by the address book. `Owner` receives `{stream_data, Conn, Bytes}`,
`{stream_established, Conn, PeerHash}`, `{stream_closed, Conn}` and
`{stream_reset, Conn}` messages. Returns `{ok, ConnPid}` or
`{error, Reason}`.

`Session` is normally the pid from `f:create_session/0-1`; the caller owns that
session and must close it. A destination map from `f:create_destination/0` is
also accepted, and the session spawned for that connect is ephemeral: it stops
when the connection ends, and on a failed connect it is stopped before this
function returns.
""".
-spec stream_connect(pid() | map(), binary() | string() | map(), pid()) ->
    {ok, pid()} | {error, term()}.
stream_connect(Session, Target, Owner) when is_pid(Session) ->
    gen_server:call(Session, {stream_connect, Target, Owner}, 15000);
stream_connect(SessionMap, Target, Owner) when is_map(SessionMap) ->
    %% Allow callers that kept the create_destination map to connect without
    %% a running session process: spawn an ephemeral session using the
    %% supplied identity and private keys rather than generating a new one.
    case maps:get(identity, SessionMap, undefined) of
        undefined ->
            case create_session(#{ephemeral => true, owner => Owner}) of
                {ok, Pid, _} -> stream_connect_ephemeral(Pid, Target, Owner);
                {error, R} -> {error, R}
            end;
        Identity ->
            Args = #{
                identity => Identity,
                crypto_priv => maps:get(crypto_priv, SessionMap),
                sign_priv => maps:get(sign_priv, SessionMap),
                tunnel_lengths => maps:get(tunnel_lengths, SessionMap, #{}),
                ephemeral => true,
                owner => Owner
            },
            case i2p_client_session:start(Args) of
                {ok, Pid} ->
                    stream_connect_ephemeral(Pid, Target, Owner);
                {error, R} ->
                    {error, R}
            end
    end;
stream_connect(_SessionMap, Target, Owner) ->
    case create_session(#{ephemeral => true, owner => Owner}) of
        {ok, Pid, _} -> stream_connect_ephemeral(Pid, Target, Owner);
        {error, R} -> {error, R}
    end.

stream_connect_ephemeral(Pid, Target, Owner) ->
    try stream_connect(Pid, Target, Owner) of
        {ok, _} = Ok ->
            Ok;
        {error, _} = Err ->
            close_session(Pid),
            Err
    catch
        Class:Reason ->
            close_session(Pid),
            {error, {Class, Reason}}
    end.

-doc "Send bytes on a connection returned by `f:stream_connect/3`.".
-spec stream_send(pid(), binary() | iolist()) -> ok.
stream_send(Conn, Data) ->
    i2p_stream_conn:send(Conn, iolist_to_binary(Data)).

-doc "Close a streaming connection.".
-spec stream_close(pid()) -> ok.
stream_close(Conn) ->
    i2p_stream_conn:close(Conn).

-doc "Stop a headless session created by `f:create_session/0-1`.".
-spec close_session(pid()) -> ok.
close_session(Pid) when is_pid(Pid) ->
    catch gen_server:call(Pid, stop, 5000),
    ok.

-doc "Alias for `f:close_session/1`.".
-spec stop_session(pid()) -> ok.
stop_session(Pid) ->
    close_session(Pid).

-doc """
Send an anonymous (raw) datagram to `Target`.

`Target` is a base64 destination, a `.b32.i2p` address, or a hostname
resolvable by the address book. `Payload` is sent as-is, garlic-wrapped to
the target. Returns `ok` or `{error, Reason}`.
""".
-spec raw_send(binary() | string(), binary() | iolist()) -> ok | {error, term()}.
raw_send(Target, Payload) ->
    i2p_client:send_raw(Target, Payload).

%% ---- datagram send (EK3AAZK slice 8S0YR6J) ----

-doc """
Send a repliable datagram anonymously.

A transient source identity is generated for this one datagram and signs it,
but no LeaseSet is published for that identity and the router keeps no session
for it, so the send is one-way: a reply addressed to the transient source
cannot be delivered. `Target` is a base64 destination, a `.b32.i2p` address,
or an address-book name; `Payload` is the datagram body. Returns `ok` or
`{error, Reason}`.
""".
-spec datagram_send(binary() | string(), binary() | iolist()) -> ok | {error, term()}.
datagram_send(Target, Payload) ->
    datagram_send_anonymous(repliable, Target, Payload).

-doc """
Send a datagram, from a session or anonymously.

`datagram_send(Session, Target, Payload)` sends a repliable datagram under
`Session`'s destination, where `Session` is the pid from
`f:create_session/0-1` or a destination map from `f:create_destination/0-1`.
`datagram_send(Kind, Target, Payload)` with `Kind` either `repliable` or
`datagram2` generates a transient identity and sends anonymously; no LeaseSet
is published for that identity, so the send is one-way. Raw datagrams carry
no sender identity, so they go through `f:raw_send/2`.
""".
-spec datagram_send(
    pid() | map() | repliable | datagram2, binary() | string(), binary() | iolist()
) -> ok | {error, term()}.
datagram_send(Kind, Target, Payload) when Kind =:= repliable; Kind =:= datagram2 ->
    datagram_send_anonymous(Kind, Target, Payload);
datagram_send(Session, Target, Payload) ->
    datagram_send_session(repliable, Session, Target, Payload).

-doc "Send a Datagram2 anonymously (transient source identity).".
-spec datagram2_send(binary() | string(), binary() | iolist()) -> ok | {error, term()}.
datagram2_send(Target, Payload) ->
    datagram_send_anonymous(datagram2, Target, Payload).

-doc """
Send a Datagram2 under `Session`'s destination.

`Session` is the pid from `f:create_session/0-1` or a destination map from
`f:create_destination/0-1`. Datagram2 signatures cover the target's hash as
well as the payload, so a captured frame cannot be replayed to another
destination.
""".
-spec datagram2_send(pid() | map(), binary() | string(), binary() | iolist()) ->
    ok | {error, term()}.
datagram2_send(Session, Target, Payload) ->
    datagram_send_session(datagram2, Session, Target, Payload).

%% ---- datagram helpers ----

datagram_send_anonymous(Kind, Target, Payload) ->
    #{identity := Identity, sign_priv := SignPriv} = i2p_keys:generate_with_privkeys(),
    i2p_client:send_datagram(Kind, i2p_keys:to_binary(Identity), SignPriv, Target, Payload).

datagram_send_session(Kind, Pid, Target, Payload) when is_pid(Pid) ->
    %% The session may have to resolve an uncached target, which has an
    %% 18-second lookup deadline; leave margin so the call returns the
    %% session's verdict instead of exiting the caller first.
    gen_server:call(Pid, {datagram_send, Kind, Target, Payload}, 60000);
datagram_send_session(Kind, SessionMap, Target, Payload) when is_map(SessionMap) ->
    case maps:get(identity, SessionMap, undefined) of
        undefined ->
            datagram_send_anonymous(Kind, Target, Payload);
        Identity ->
            SignPriv = maps:get(sign_priv, SessionMap),
            i2p_client:send_datagram(Kind, i2p_keys:to_binary(Identity), SignPriv, Target, Payload)
    end.
