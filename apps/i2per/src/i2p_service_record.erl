-module(i2p_service_record).

-moduledoc """
Service records in a LeaseSet2 `properties` Mapping (I2P Proposal 167).
""".

-export([
    valid_key/1,
    parse_key/1,
    parse_value/1,
    encode_value/1,
    parse_properties/1,
    validate_properties/1,
    self/1,
    srv/1
]).

-export_type([record/0, parsed_key/0]).

-type record() ::
    #{type := self, ttl := pos_integer(), port := non_neg_integer(), appoptions => binary()}
    | #{
        type := srv,
        ttl := pos_integer(),
        priority := non_neg_integer(),
        weight := non_neg_integer(),
        port := non_neg_integer(),
        target := binary(),
        appoptions => binary()
    }.

-type parsed_key() :: {binary(), binary()}.

-spec valid_key(binary()) -> boolean().
valid_key(Key) when is_binary(Key) ->
    case parse_key(Key) of
        {ok, _} -> true;
        {error, _} -> false
    end;
valid_key(_) ->
    false.

-spec parse_key(binary()) -> {ok, parsed_key()} | {error, term()}.
parse_key(Key) when is_binary(Key) ->
    case binary:split(Key, <<".">>) of
        [<<"_", Service/binary>>, <<"_", Proto/binary>>] ->
            case {valid_service(Service), valid_proto(Proto)} of
                {true, true} -> {ok, {<<"_", Service/binary>>, <<"_", Proto/binary>>}};
                {false, _} -> {error, {bad_service, Service}};
                {_, false} -> {error, {bad_proto, Proto}}
            end;
        _ ->
            {error, {bad_key, Key}}
    end;
parse_key(_) ->
    {error, bad_key}.

valid_service(<<>>) ->
    false;
valid_service(B) ->
    case binary:last(B) of
        $- ->
            false;
        _ ->
            case binary:first(B) of
                $- -> false;
                _ -> all_chars(B, fun is_service_char/1)
            end
    end.

valid_proto(<<"tcp">>) -> true;
valid_proto(<<"udp">>) -> true;
valid_proto(_) -> false.

is_service_char(C) when C >= $a, C =< $z -> true;
is_service_char(C) when C >= $0, C =< $9 -> true;
is_service_char($-) -> true;
is_service_char(_) -> false.

all_chars(<<>>, _) -> true;
all_chars(<<C, Rest/binary>>, Pred) -> Pred(C) andalso all_chars(Rest, Pred).

-spec parse_value(binary()) -> {ok, [record()]} | {error, term()}.
parse_value(Value) when is_binary(Value) ->
    Parts = split_trim(Value, <<",">>),
    parse_records(Parts, []);
parse_value(_) ->
    {error, bad_value}.

parse_records([], Acc) ->
    {ok, lists:reverse(Acc)};
parse_records([<<>> | Rest], Acc) ->
    parse_records(Rest, Acc);
parse_records([Part | Rest], Acc) ->
    Tokens = split_trim(Part, <<" ">>),
    case parse_one(Tokens) of
        {ok, Rec} -> parse_records(Rest, [Rec | Acc]);
        {error, _} = E -> E
    end.

parse_one([<<"0">>, TtlBin, PortBin | Rest]) ->
    case {parse_pos_int(TtlBin), parse_nonneg_int(PortBin)} of
        {{ok, Ttl}, {ok, Port}} ->
            {ok, #{type => self, ttl => Ttl, port => Port, appoptions => join_tokens(Rest)}};
        _ ->
            {error, {bad_self, TtlBin, PortBin}}
    end;
parse_one([<<"1">>, TtlBin, PrioBin, WeightBin, PortBin, Target | Rest]) ->
    case
        {
            parse_pos_int(TtlBin),
            parse_nonneg_int(PrioBin),
            parse_nonneg_int(WeightBin),
            parse_nonneg_int(PortBin)
        }
    of
        {{ok, Ttl}, {ok, Prio}, {ok, Weight}, {ok, Port}} ->
            case valid_target(Target) of
                true ->
                    {ok, #{
                        type => srv,
                        ttl => Ttl,
                        priority => Prio,
                        weight => Weight,
                        port => Port,
                        target => Target,
                        appoptions => join_tokens(Rest)
                    }};
                false ->
                    {error, {bad_target, Target}}
            end;
        _ ->
            {error, {bad_srv, TtlBin, PrioBin, WeightBin, PortBin}}
    end;
parse_one(_) ->
    {error, bad_record}.

join_tokens([]) -> <<>>;
join_tokens(Tokens) -> iolist_to_binary(lists:join(<<" ">>, Tokens)).

split_trim(Bin, Sep) ->
    Parts = binary:split(Bin, Sep, [global]),
    [trim(P) || P <- Parts].

trim(B) -> string:trim(B, both, " ").

parse_pos_int(Bin) ->
    case parse_nonneg_int(Bin) of
        {ok, N} when N > 0 -> {ok, N};
        _ -> {error, bad_int}
    end.

parse_nonneg_int(Bin) ->
    try binary_to_integer(Bin) of
        N when is_integer(N), N >= 0 -> {ok, N};
        _ -> {error, bad_int}
    catch
        _:_ -> {error, bad_int}
    end.

valid_target(Target) when is_binary(Target), byte_size(Target) > 0 ->
    Target =:= string:lowercase(Target);
valid_target(_) ->
    false.

-spec encode_value([record()]) -> binary().
encode_value(Records) ->
    iolist_to_binary(lists:join(<<",">>, [encode_one(R) || R <- Records])).

encode_one(#{type := self, ttl := Ttl, port := Port} = R) ->
    App = maps:get(appoptions, R, <<>>),
    base_self(Ttl, Port, App);
encode_one(
    #{
        type := srv,
        ttl := Ttl,
        priority := Prio,
        weight := Weight,
        port := Port,
        target := Target
    } = R
) ->
    App = maps:get(appoptions, R, <<>>),
    base_srv(Ttl, Prio, Weight, Port, Target, App).

base_self(Ttl, Port, <<>>) ->
    iolist_to_binary([<<"0 ">>, integer_to_binary(Ttl), <<" ">>, integer_to_binary(Port)]);
base_self(Ttl, Port, App) ->
    iolist_to_binary([
        <<"0 ">>, integer_to_binary(Ttl), <<" ">>, integer_to_binary(Port), <<" ">>, App
    ]).

base_srv(Ttl, Prio, Weight, Port, Target, <<>>) ->
    iolist_to_binary([
        <<"1 ">>,
        integer_to_binary(Ttl),
        <<" ">>,
        integer_to_binary(Prio),
        <<" ">>,
        integer_to_binary(Weight),
        <<" ">>,
        integer_to_binary(Port),
        <<" ">>,
        Target
    ]);
base_srv(Ttl, Prio, Weight, Port, Target, App) ->
    iolist_to_binary([
        <<"1 ">>,
        integer_to_binary(Ttl),
        <<" ">>,
        integer_to_binary(Prio),
        <<" ">>,
        integer_to_binary(Weight),
        <<" ">>,
        integer_to_binary(Port),
        <<" ">>,
        Target,
        <<" ">>,
        App
    ]).

-spec parse_properties(i2p_router_info:mapping()) -> [{binary(), [record()]}].
parse_properties(Props) when is_map(Props) ->
    lists:filtermap(
        fun({K, V}) ->
            case valid_key(K) of
                true ->
                    case parse_value(V) of
                        {ok, Recs} -> {true, {K, Recs}};
                        {error, _} -> false
                    end;
                false ->
                    false
            end
        end,
        maps:to_list(Props)
    ).

-spec validate_properties(i2p_router_info:mapping()) ->
    {ok, i2p_router_info:mapping()} | {error, term()}.
validate_properties(Props) when is_map(Props) ->
    case
        lists:filtermap(
            fun({K, V}) ->
                case valid_key(K) of
                    true ->
                        case parse_value(V) of
                            {ok, _} -> false;
                            {error, R} -> {true, {K, R}}
                        end;
                    false ->
                        false
                end
            end,
            maps:to_list(Props)
        )
    of
        [] -> {ok, Props};
        Errors -> {error, {invalid_service_records, Errors}}
    end;
validate_properties(_) ->
    {error, bad_properties}.

self(Fields) when is_map(Fields) ->
    Base = #{type => self, ttl => maps:get(ttl, Fields), port => maps:get(port, Fields)},
    case maps:find(appoptions, Fields) of
        {ok, A} -> Base#{appoptions => A};
        error -> Base
    end.

srv(Fields) when is_map(Fields) ->
    Base = #{
        type => srv,
        ttl => maps:get(ttl, Fields),
        priority => maps:get(priority, Fields, 0),
        weight => maps:get(weight, Fields, 0),
        port => maps:get(port, Fields),
        target => maps:get(target, Fields)
    },
    case maps:find(appoptions, Fields) of
        {ok, A} -> Base#{appoptions => A};
        error -> Base
    end.
