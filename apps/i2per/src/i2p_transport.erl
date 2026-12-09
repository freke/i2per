-module(i2p_transport).

-moduledoc """
Transport behaviour for i2per (Z2DRRT5).

A transport is a module implementing this behaviour. Adding a transport is
then a new module plus an entry in the configured transport list, with no
edits to identity, peer or reachability code required once those modules
iterate over the registry instead of naming transports.

The behaviour is intentionally minimal and mirrors the existing NTCP2/SSU2
supervision entry points.
""".

-callback name() -> atom().
-callback listen(Local :: map(), Opts :: map()) -> {ok, pid()} | {error, term()}.
-callback dial(Peer :: map(), Opts :: map()) -> {ok, pid()} | {error, term()} | {ok, pid(), term()}.
-callback published_address(Local :: map()) -> map() | none.
-callback reachability() -> reachable | firewalled | unknown | not_applicable.

-optional_callbacks([dial/2]).

-export([
    configured/0,
    status/0,
    all/0,
    modules/0,
    module_for/1,
    listen/3,
    dial/3,
    published_address/2,
    published_addresses/1,
    reachability/0,
    reachability/1
]).

-doc "The configured transport list, from app env `i2per` -> `transports` (default [ntcp2, ssu2]).".
-spec configured() -> [atom()].
configured() ->
    case application:get_env(i2per, transports) of
        {ok, List} when is_list(List), List =/= [] ->
            case lists:any(fun(T) -> T =:= ntcp2 orelse T =:= ssu2 end, List) of
                true -> List;
                false -> [ntcp2, ssu2]
            end;
        _ ->
            [ntcp2, ssu2]
    end.

-doc """
The status of every transport this router knows about.

Output: a map keyed by transport atom, always containing `ntcp2` and `ssu2` so a
consumer reads one shape whether a transport is running or not. Each entry
carries:

- `protocol` -- `tcp` for NTCP2, `udp` for SSU2;
- `configured` -- the transport is in `f:configured/0`;
- `serving` -- a listener is actually bound, which is a different fact from
  being configured; a transport can be enabled and have no socket (see
  `f:i2p_ntcp2_sup:listening/0` and `f:i2p_ssu2_sup:listening/0`);
- `host` and `port` -- where it is, or would be, bound;
- `active` and `limit` -- live connections/sessions and the cap they are
  admitted against.

SSU2 additionally carries `preferred` (whether it is dialled first) and
`reachability` (its measured inbound verdict).

`active` is an instant's count rather than a cumulative total, so it belongs
beside `counters` in the read API rather than inside it.
""".
-type ntcp2_status_entry() :: #{
    protocol := tcp,
    configured := boolean(),
    serving := boolean(),
    host := term(),
    port := term(),
    active := non_neg_integer(),
    limit := non_neg_integer()
}.
-type ssu2_status_entry() :: #{
    protocol := udp,
    configured := boolean(),
    serving := boolean(),
    preferred := boolean(),
    host := term(),
    port := term(),
    active := non_neg_integer(),
    limit := non_neg_integer(),
    reachability := reachable | firewalled | unknown | not_applicable
}.
-spec status() -> #{ntcp2 := ntcp2_status_entry(), ssu2 := ssu2_status_entry()}.
status() ->
    Configured = configured(),
    #{
        ntcp2 => ntcp2_status(lists:member(ntcp2, Configured)),
        ssu2 => ssu2_status(lists:member(ssu2, Configured))
    }.

ntcp2_status(Configured) ->
    #{
        protocol => tcp,
        configured => Configured,
        serving => Configured andalso i2p_ntcp2_sup:listening(),
        host => env(host),
        port => env(port),
        active => i2p_ntcp2_sup:connection_count(),
        limit => i2p_ntcp2_sup:connection_limit()
    }.

ssu2_status(Configured) ->
    #{
        protocol => udp,
        configured => Configured,
        serving =>
            Configured andalso i2p_identity:ssu2_available() andalso i2p_ssu2_sup:listening(),
        preferred => i2p_identity:ssu2_preferred(),
        host => env(host),
        port => ssu2_port(env(port)),
        active => i2p_ssu2_sup:session_count(),
        limit => i2p_ssu2_sup:session_limit(),
        reachability => reachability(ssu2)
    }.

%% A no-listener boot has no port either, so the fallback is answered here
%% rather than asking `m:i2p_identity` to reason about an absent one.
ssu2_port(undefined) -> undefined;
ssu2_port(Port) -> i2p_identity:ssu2_port(Port).

env(Key) ->
    case application:get_env(i2per, Key) of
        {ok, Value} -> Value;
        undefined -> undefined
    end.

-doc "Resolve configured transport atoms to their implementing modules.".
-spec all() -> [module()].
all() ->
    [module_for(T) || T <- configured()].

-doc "Alias for all/0.".
-spec modules() -> [module()].
modules() ->
    all().

-doc "Map a transport atom to its module.".
-spec module_for(atom()) -> module().
module_for(ntcp2) -> i2p_transport_ntcp2;
module_for(ssu2) -> i2p_transport_ssu2;
module_for(Other) -> Other.

-doc "Start listening for a named transport.".
-spec listen(atom(), map(), map()) -> {ok, pid()} | {error, term()}.
listen(Name, Local, Opts) ->
    Mod = module_for(Name),
    try
        Mod:listen(Local, Opts)
    catch
        _:_ -> {error, not_available}
    end.

-doc "Dial via a named transport.".
-spec dial(atom(), map(), map()) -> {ok, pid()} | {error, term()} | {ok, pid(), term()}.
dial(Name, Peer, Opts) ->
    Mod = module_for(Name),
    try
        Mod:dial(Peer, Opts)
    catch
        _:_ -> {error, not_available}
    end.

-doc "Get published address for a named transport.".
-spec published_address(atom(), map()) -> map() | none.
published_address(Name, Local) ->
    Mod = module_for(Name),
    try
        Mod:published_address(Local)
    catch
        Class:Reason:Stack ->
            logger:warning(
                "i2p_transport:published_address(~p) failed: ~p:~p ~p",
                [Name, Class, Reason, Stack]
            ),
            none
    end.

-doc "Collect published addresses from all configured transports.".
-spec published_addresses(map()) -> [map()].
published_addresses(Local) ->
    lists:filtermap(
        fun(Name) ->
            case published_address(Name, Local) of
                none -> false;
                Addr -> {true, Addr}
            end
        end,
        configured()
    ).

-doc "Get reachability for a named transport.".
-spec reachability(atom()) -> reachable | firewalled | unknown | not_applicable.
reachability(Name) ->
    case lists:member(Name, configured()) of
        false ->
            not_applicable;
        true ->
            Mod = module_for(Name),
            try
                Mod:reachability()
            catch
                _:_ -> unknown
            end
    end.

-doc "Aggregate reachability over configured transports (SSU2-oriented).".
-spec reachability() -> reachable | firewalled | unknown | not_applicable.
reachability() ->
    case lists:member(ssu2, configured()) of
        true ->
            try
                i2p_ssu2_reachability:status()
            catch
                _:_ -> unknown
            end;
        false ->
            not_applicable
    end.
