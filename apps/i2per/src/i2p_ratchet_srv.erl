-module(i2p_ratchet_srv).

-moduledoc """
Ratchet session manager for destination garlic.

Owns the ECIES-X25519-AEAD-Ratchet sessions of every local destination:
the Noise handshake state (`m:i2p_ratchet`), the tag sets
(`m:i2p_ratchet_tagset`) and the session tags handed out on receive.

A destination registers itself here with its X25519 key pair and a
callback that can inject a garlic body towards a remote destination.
Outbound traffic is then sent through a session:

- the first payload to a remote destination goes out as a new-session
  message carrying a DateTime block, our LeaseSet (when the destination
  provides one) and the payload;
- payloads offered while the New Session Reply is still outstanding are
  queued, and flushed when the reply arrives;
- once the reply is handled, both sides exchange existing-session
  messages keyed by 8-byte session tags.

Arriving garlic bodies are demultiplexed here: an 8-byte prefix that
matches a receive tag identifies an existing-session message, one that
matches a New Session Reply tag identifies a reply, and anything else is
offered to the registered destinations' static keys as a new-session
message. Decrypted payload blocks are delivered to the owning
destination's pid as `{stream_data, Payload}` for I2NP Data cloves.

## Usage

```erlang
ok = i2p_ratchet_srv:register_destination(DestHash, #{
    crypto_priv => CPriv,
    pid => OwnerPid,
    send_fun => fun(RemoteDestBin, Body) -> inject(RemoteDestBin, Body) end,
    leaseset_fun => fun() -> MyLeaseSet2 end
}),
{ok, GarlicBody} = i2p_ratchet_srv:send(DestHash, RemoteCryptoPub, PayloadBlocks),
ok = i2p_ratchet_srv:receive_message(GarlicBody).
```
""".

-behaviour(gen_server).

-export([start_link/0, child_spec/1]).
-export([
    register_destination/2,
    unregister_destination/1,
    send/3,
    receive_message/1
]).
-export([init/1, handle_call/3, handle_cast/2]).

-export_type([destination_opts/0, send_result/0]).

%% I2NP message types carried inside a ratchet garlic clove.
-define(I2NP_DATA, 20).
-define(I2NP_DATABASE_STORE, 1).
%% LeaseSet2 store type in a DatabaseStore body.
-define(STORE_TYPE_LEASESET2, 3).
%% New Session Reply tags the initiator generates (i2pd
%% ECIESX25519_NSR_NUM_GENERATED_TAGS).
-define(NSR_TAGS, 12).
%% Receive tags kept generated ahead of the last message, and how far behind
%% it the tag map is trimmed (i2pd's MIN/MAX generated tags).
-define(TAG_WINDOW, 24).
-define(TAG_TRIM, 800).
-define(I2NP_EXPIRATION_TIMEOUT_S, 60).
%% How many consumed session tags are remembered, so a replay or a very late
%% message is labelled instead of being mistaken for a stranger.
-define(SEEN_HISTORY, 256).

-type destination_opts() :: #{
    crypto_priv := binary(),
    pid := pid(),
    send_fun => fun((binary() | undefined, binary()) -> any()),
    leaseset_fun => fun(() -> binary() | undefined)
}.

-type send_result() ::
    {ok, binary()} | {error, pending | unknown_destination | tagset_empty}.

-record(state, {
    destinations = #{},
    sessions = #{},
    send_sessions = #{},
    tags = #{},
    nsr_tags = #{},
    seen = #{},
    seen_order = [],
    next_id = 1
}).

-doc "Start the session manager.".
-spec start_link() -> {ok, pid()} | {error, term()}.
start_link() ->
    gen_server:start_link({local, ?MODULE}, ?MODULE, [], []).

-doc "The supervisor child specification.".
-spec child_spec(term()) -> supervisor:child_spec().
child_spec(_Arg) ->
    #{
        id => ?MODULE,
        start => {?MODULE, start_link, []},
        restart => permanent,
        shutdown => 5000,
        type => worker,
        modules => [?MODULE]
    }.

-doc """
Register (or replace) a local destination.

Input: `DestHash` - the destination's hash; `Opts` - the key pair, owner
pid and optional callbacks (`crypto_priv` is required; the public key is
derived from it).
""".
-spec register_destination(binary(), destination_opts()) -> ok | {error, not_started}.
register_destination(DestHash, Opts) ->
    call({register_destination, DestHash, Opts}).

-doc """
Forget a local destination and every session that belongs to it.
""".
-spec unregister_destination(binary()) -> ok | {error, not_started}.
unregister_destination(DestHash) ->
    call({unregister_destination, DestHash}).

-doc """
Send a payload through the session to `RemotePub`.

Input: `LocalDestHash` - the sending destination; `RemotePub` - the
remote destination's X25519 static key; `PayloadBlocks` - the payload
blocks to send. Output: `{ok, GarlicBody}` ready for an outbound tunnel,
`{error, pending}` when the New Session Reply is still outstanding (the
payload is queued and flushed when it arrives), or `{error,
unknown_destination | tagset_empty}`.
""".
-spec send(binary(), binary(), [i2p_ratchet:payload_block()]) ->
    send_result() | {error, not_started}.
send(LocalDestHash, RemotePub, PayloadBlocks) ->
    call({send, LocalDestHash, RemotePub, PayloadBlocks}).

-doc """
Handle an arriving destination garlic body.

Demultiplexes by session tag, handles new-session messages and New
Session Replies, and delivers decrypted payloads to the owning
destination. Output: `ok` when the body belonged to a session, `error`
otherwise.
""".
-spec receive_message(binary()) ->
    ok | {late, map()} | {unexpected, binary()} | error | {error, not_started}.
receive_message(Body) ->
    call({receive_message, Body}).

call(Msg) ->
    case whereis(?MODULE) of
        undefined -> {error, not_started};
        _Pid -> gen_server:call(?MODULE, Msg)
    end.

%%%%%%% %%% gen_server %%%%%%%

init([]) ->
    {ok, #state{}}.

handle_call({register_destination, DestHash, Opts}, _From, State) ->
    Pub = i2p_crypto:x25519_public_key(maps:get(crypto_priv, Opts)),
    Dest = #{
        pub => Pub,
        priv => maps:get(crypto_priv, Opts),
        pid => maps:get(pid, Opts),
        send_fun => maps:get(send_fun, Opts, undefined),
        leaseset_fun => maps:get(leaseset_fun, Opts, undefined)
    },
    {reply, ok, State#state{destinations = (State#state.destinations)#{DestHash => Dest}}};
handle_call({unregister_destination, DestHash}, _From, State) ->
    {reply, ok, drop_destination(DestHash, State)};
handle_call({send, LocalDestHash, RemotePub, PayloadBlocks}, _From, State) ->
    {Result, State1} = do_send(LocalDestHash, RemotePub, PayloadBlocks, State),
    {reply, Result, State1};
handle_call({receive_message, Body}, _From, State) ->
    {Result, State1} = do_receive(Body, State),
    {reply, Result, State1}.

handle_cast(_Msg, State) ->
    {noreply, State}.

%%%%%%% %%% Internal: destinations %%%%%%%

drop_destination(DestHash, State) ->
    Ids = [
        Id
     || {Id, #{local_dest := D}} <- maps:to_list(State#state.sessions),
        D =:= DestHash
    ],
    State1 = lists:foldl(fun drop_session/2, State, Ids),
    State1#state{destinations = maps:remove(DestHash, State1#state.destinations)}.

drop_session(Id, State) ->
    case maps:take(Id, State#state.sessions) of
        {_Session, Sessions} ->
            State#state{
                sessions = Sessions,
                tags = maps:filter(fun(_T, {S, _I}) -> S =/= Id end, State#state.tags),
                nsr_tags = maps:filter(fun(_T, S) -> S =/= Id end, State#state.nsr_tags),
                send_sessions = maps:filter(
                    fun(_P, S) -> S =/= Id end, State#state.send_sessions
                )
            };
        error ->
            State
    end.

%%%%%%% %%% Internal: sending %%%%%%%

do_send(LocalDestHash, RemotePub, PayloadBlocks, State) ->
    case maps:find(LocalDestHash, State#state.destinations) of
        {ok, Dest} ->
            case maps:find(RemotePub, State#state.send_sessions) of
                {ok, Id} ->
                    send_on_session(Id, PayloadBlocks, State);
                error ->
                    start_session(LocalDestHash, RemotePub, Dest, PayloadBlocks, State)
            end;
        error ->
            {{error, unknown_destination}, State}
    end.

send_on_session(Id, PayloadBlocks, State) ->
    #{ratchet := Ratchet, status := Status, pending := Pending} = maps:get(
        Id, State#state.sessions
    ),
    case Status of
        established ->
            Payload = i2p_ratchet:encode_payload_blocks(PayloadBlocks),
            case i2p_ratchet:existing_session_message(Ratchet, Payload) of
                {ok, Wire, Ratchet1} ->
                    i2p_log:debug(ratchet_send, #{session => Id}),
                    {{ok, Wire}, put_session(Id, #{ratchet => Ratchet1}, State)};
                {error, tagset_empty} ->
                    {{error, tagset_empty}, State}
            end;
        ns_sent ->
            {{error, pending}, put_session(Id, #{pending => Pending ++ [PayloadBlocks]}, State)}
    end.

%% The first payload to a destination: a new-session message carrying the
%% DateTime block, our LeaseSet (if any) and the payload itself.
start_session(LocalDestHash, RemotePub, Dest, PayloadBlocks, State) ->
    Blocks = [datetime_block()] ++ leaseset_blocks(Dest) ++ PayloadBlocks,
    Payload = i2p_ratchet:encode_payload_blocks(Blocks),
    {Wire, Ratchet} = i2p_ratchet:new_session_message(
        RemotePub, maps:get(pub, Dest), maps:get(priv, Dest), Payload
    ),
    NsrTags = i2p_ratchet:new_session_reply_tags(?NSR_TAGS, maps:get(ck, Ratchet)),
    Id = State#state.next_id,
    Session = #{
        id => Id,
        role => initiator,
        local_dest => LocalDestHash,
        remote_pub => RemotePub,
        ratchet => Ratchet,
        status => ns_sent,
        pending => []
    },
    i2p_log:debug(ratchet_new_session, #{dest => LocalDestHash, nsr_tags => length(NsrTags)}),
    State1 = State#state{
        sessions = (State#state.sessions)#{Id => Session},
        send_sessions = (State#state.send_sessions)#{RemotePub => Id},
        nsr_tags = lists:foldl(fun(Tag, Acc) -> Acc#{Tag => Id} end, State#state.nsr_tags, NsrTags),
        next_id = Id + 1
    },
    {{ok, Wire}, State1}.

%% Payload blocks for our LeaseSet: a garlic clove carrying a DatabaseStore
%% of the signed LeaseSet2.
leaseset_blocks(#{leaseset_fun := Fun}) when is_function(Fun, 0) ->
    case Fun() of
        undefined -> [];
        LeaseSetBuf when is_binary(LeaseSetBuf) -> [leaseset_clove(LeaseSetBuf)]
    end;
leaseset_blocks(_Dest) ->
    [].

leaseset_clove(LeaseSetBuf) ->
    {ok, LeaseSet} = i2p_leaset:decode(LeaseSetBuf),
    StoreHash = i2p_leaset:hash(LeaseSet),
    Body = <<StoreHash/binary, ?STORE_TYPE_LEASESET2:8, 0:32, LeaseSetBuf/binary>>,
    Clove = i2p_garlic:encode_clove(#{
        delivery => local,
        type => ?I2NP_DATABASE_STORE,
        msg_id => crypto:strong_rand_bytes(4),
        expiration => (erlang:system_time(second) + ?I2NP_EXPIRATION_TIMEOUT_S) band 16#FFFFFFFF,
        data => Body
    }),
    #{type => garlic_clove, data => Clove}.

datetime_block() ->
    #{type => datetime, data => <<(erlang:system_time(second)):32/big>>}.

put_session(Id, Patch, State) ->
    Session = maps:get(Id, State#state.sessions),
    State#state{sessions = (State#state.sessions)#{Id => maps:merge(Session, Patch)}}.

%%%%%%% %%% Internal: receiving %%%%%%%

do_receive(<<Len:32/big, Body:Len/binary>> = Wire, State) ->
    case Body of
        <<Tag:8/binary, _/binary>> ->
            case maps:find(Tag, State#state.tags) of
                {ok, {Id, Index}} ->
                    receive_existing(Id, Index, Tag, Wire, State);
                error ->
                    case maps:find(Tag, State#state.nsr_tags) of
                        {ok, Id} ->
                            receive_reply(Id, Tag, Wire, State);
                        error ->
                            case maps:find(Tag, State#state.seen) of
                                {ok, Info} ->
                                    {{late, Info}, State};
                                error ->
                                    receive_new_session(Wire, State)
                            end
                    end
            end;
        _ ->
            {error, State}
    end;
do_receive(_Body, State) ->
    {error, State}.

%% An existing-session message: the tag is one-shot, the symmetric key is
%% selected by the tag's index.
receive_existing(Id, Index, Tag, Body, State) ->
    #{ratchet := Ratchet} = Session = maps:get(Id, State#state.sessions),
    State1 = remember_seen(
        Tag,
        #{kind => existing, session => Id, index => Index},
        State#state{tags = maps:remove(Tag, State#state.tags)}
    ),
    case i2p_ratchet:handle_existing_session_message(Body, Ratchet) of
        {ok, PayloadBlocks, Ratchet1} ->
            i2p_log:debug(ratchet_message, #{
                session => Id, index => Index, blocks => length(PayloadBlocks)
            }),
            State2 = put_session(Id, #{ratchet => Ratchet1}, State1),
            State3 = refill_tags(Id, Index, State2),
            ok = deliver_data(PayloadBlocks, maps:get(local_dest, Session), State3),
            {ok, State3};
        {error, Ratchet1} ->
            i2p_log:debug(ratchet_message_failed, #{session => Id, index => Index}),
            {error, put_session(Id, #{ratchet => Ratchet1}, State1)}
    end.

%% A New Session Reply: advance the Noise state, establish the session and
%% flush what was queued behind it.
receive_reply(Id, Tag, Body, State) ->
    #{ratchet := Ratchet, local_dest := LocalDest} = maps:get(Id, State#state.sessions),
    Dest = maps:get(LocalDest, State#state.destinations),
    State1 = remember_seen(
        Tag,
        #{kind => reply, session => Id},
        State#state{nsr_tags = maps:remove(Tag, State#state.nsr_tags)}
    ),
    case
        i2p_ratchet:handle_new_session_reply(
            Body, Ratchet, maps:get(priv, Dest), maps:get(pub, Dest)
        )
    of
        {ok, PayloadBlocks, Ratchet1} ->
            i2p_log:debug(ratchet_reply, #{session => Id, blocks => length(PayloadBlocks)}),
            State2 = put_session(Id, #{ratchet => Ratchet1, status => established}, State1),
            State3 = seed_tags(Id, Ratchet1, State2),
            {LeaseSets, State4} = deliver_and_learn(PayloadBlocks, LocalDest, State3),
            State5 = flush_pending(Id, LeaseSets, State4),
            {ok, State5};
        error ->
            i2p_log:debug(ratchet_reply_failed, #{session => Id}),
            {error, State1}
    end.

flush_pending(Id, LeaseSets, State) ->
    #{pending := Pending, remote_pub := RemotePub, local_dest := LocalDest} = maps:get(
        Id, State#state.sessions
    ),
    State1 = put_session(Id, #{pending => []}, State),
    RemoteBin = lease_set_dest(LeaseSets),
    lists:foldl(
        fun(Blocks, S) ->
            case do_send(LocalDest, RemotePub, Blocks, S) of
                {{ok, Wire}, S1} ->
                    send_via_dest(LocalDest, RemoteBin, Wire, S1),
                    S1;
                {_Error, S1} ->
                    S1
            end
        end,
        State1,
        Pending
    ).

%% A new-session message: offer it to each registered destination in turn;
%% the first static key that opens it owns the session.
receive_new_session(Body, State) ->
    receive_new_session(maps:to_list(State#state.destinations), Body, State).

receive_new_session([], Body, State) ->
    {{unexpected, Body}, State};
receive_new_session([{DestHash, Dest} | Rest], Body, State) ->
    case
        i2p_ratchet:handle_new_session(
            Body, maps:get(priv, Dest), maps:get(pub, Dest)
        )
    of
        {ok, PayloadBlocks, Ratchet} ->
            RemotePub = maps:get(remote_static, Ratchet),
            Id = State#state.next_id,
            Session = #{
                id => Id,
                role => responder,
                local_dest => DestHash,
                remote_pub => RemotePub,
                ratchet => Ratchet,
                status => established,
                pending => []
            },
            State1 = State#state{
                sessions = (State#state.sessions)#{Id => Session},
                send_sessions = (State#state.send_sessions)#{RemotePub => Id},
                next_id = Id + 1
            },
            {LeaseSets, State2} = deliver_and_learn(PayloadBlocks, DestHash, State1),
            State3 = send_reply(Id, Dest, LeaseSets, State2),
            {ok, seed_tags(Id, maps:get(ratchet, maps:get(Id, State3#state.sessions)), State3)};
        error ->
            receive_new_session(Rest, Body, State)
    end.

%% The New Session Reply to a new-session message: our LeaseSet plus an
%% (empty) payload, sent back to the destination the new-session message
%% named.
send_reply(Id, Dest, LeaseSets, State) ->
    #{ratchet := Ratchet} = maps:get(Id, State#state.sessions),
    Blocks = [datetime_block()] ++ leaseset_blocks(Dest),
    {ok, Wire, Ratchet1} = i2p_ratchet:new_session_reply(Ratchet, Blocks),
    State1 = put_session(Id, #{ratchet => Ratchet1}, State),
    send_via_dest(
        maps:get(local_dest, maps:get(Id, State1#state.sessions)),
        lease_set_dest(LeaseSets),
        Wire,
        State1
    ),
    State1.

%%%%%%% %%% Internal: tags %%%%%%%

%% Remember a consumed tag, bounded to the most recent history.
remember_seen(Tag, Info, State) ->
    Seen = (State#state.seen)#{Tag => Info},
    Order = [Tag | State#state.seen_order],
    {Seen1, Order1} =
        case length(Order) > ?SEEN_HISTORY of
            true ->
                {Old, Rest} = lists:split(?SEEN_HISTORY, Order),
                {maps:without(Old, Seen), Rest};
            false ->
                {Seen, Order}
        end,
    State#state{seen = Seen1, seen_order = Order1}.

%% Keep a window of receive tags generated for the session.
generate_tags(Id, FromIndex, State) ->
    #{ratchet := Ratchet} = maps:get(Id, State#state.sessions),
    case maps:get(receive_tagset, Ratchet, undefined) of
        undefined ->
            State;
        Tagset ->
            Target = FromIndex + ?TAG_WINDOW,
            Next = maps:get(next_index, Tagset),
            case Next < Target of
                true ->
                    {New, Tagset1} = i2p_ratchet_tagset:generate_tags(Target - Next, Tagset),
                    Tags = lists:foldl(
                        fun({Tag, Index}, Acc) -> Acc#{Tag => {Id, Index}} end,
                        State#state.tags,
                        New
                    ),
                    put_session(
                        Id,
                        #{ratchet => Ratchet#{receive_tagset => Tagset1}},
                        State#state{tags = Tags}
                    );
                false ->
                    State
            end
    end.

refill_tags(Id, Index, State) ->
    trim_tags(Index, generate_tags(Id, Index, State)).

%% Add the receive tags a fresh session already holds to the tag map.
seed_tags(Id, Ratchet, State) ->
    Initial = maps:get(receive_tags, Ratchet, #{}),
    Tags = maps:fold(
        fun(Tag, Index, Acc) -> Acc#{Tag => {Id, Index}} end,
        State#state.tags,
        Initial
    ),
    State#state{tags = Tags}.

trim_tags(Index, State) ->
    Threshold = Index - ?TAG_TRIM,
    Tags =
        case Threshold > 0 of
            true -> maps:filter(fun(_T, {_Id, I}) -> I >= Threshold end, State#state.tags);
            false -> State#state.tags
        end,
    State#state{tags = Tags}.

%%%%%%% %%% Internal: delivery %%%%%%%

%% Deliver Data cloves to the destination owner and return the LeaseSet
%% payloads carried by DatabaseStore cloves.
deliver_and_learn(PayloadBlocks, DestHash, State) ->
    {Data, LeaseSets} = parse_blocks(PayloadBlocks),
    case maps:find(DestHash, State#state.destinations) of
        {ok, #{pid := Pid}} ->
            lists:foreach(fun(D) -> Pid ! {stream_data, D} end, Data);
        error ->
            ok
    end,
    {LeaseSets, State}.

deliver_data(PayloadBlocks, DestHash, State) ->
    {Data, _LeaseSets} = parse_blocks(PayloadBlocks),
    case maps:find(DestHash, State#state.destinations) of
        {ok, #{pid := Pid}} -> lists:foreach(fun(D) -> Pid ! {stream_data, D} end, Data);
        error -> ok
    end,
    ok.

parse_blocks(Blocks) ->
    lists:foldl(
        fun
            (#{type := garlic_clove, data := CloveBin}, {Data, LeaseSets}) ->
                case i2p_garlic:decode_clove(CloveBin) of
                    {ok, #{type := ?I2NP_DATA, data := Payload}} ->
                        {[Payload | Data], LeaseSets};
                    {ok, #{type := ?I2NP_DATABASE_STORE, data := Store}} ->
                        case parse_leaseset_store(Store) of
                            {ok, LeaseSetBuf} -> {Data, [LeaseSetBuf | LeaseSets]};
                            error -> {Data, LeaseSets}
                        end;
                    _ ->
                        {Data, LeaseSets}
                end;
            (_, Acc) ->
                Acc
        end,
        {[], []},
        Blocks
    ).

parse_leaseset_store(
    <<_Hash:32/binary, ?STORE_TYPE_LEASESET2:8, _Token:4/binary, LeaseSetBuf/binary>>
) ->
    {ok, LeaseSetBuf};
parse_leaseset_store(_) ->
    error.

%% The destination binary of a LeaseSet we received, for addressing replies.
lease_set_dest([]) ->
    undefined;
lease_set_dest([LeaseSetBuf | _Rest]) ->
    case i2p_leaset:decode(LeaseSetBuf) of
        {ok, LeaseSet} -> i2p_keys:to_binary(i2p_leaset:identity(LeaseSet));
        _ -> undefined
    end.

send_via_dest(LocalDestHash, RemoteBin, Wire, State) ->
    case maps:find(LocalDestHash, State#state.destinations) of
        {ok, #{send_fun := Fun}} when is_function(Fun, 2) -> Fun(RemoteBin, Wire);
        _ -> ok
    end,
    ok.
