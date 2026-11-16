-module(i2per_status_sse).

-moduledoc """
Cowboy handler for `GET /events`: a Server-Sent Events stream of the observed
router's snapshot.

Each event's `data` field is the same JSON body as `GET /status.json`, so a
client that already knows how to read the snapshot can switch transports
without changing its parser. The stream stays open and pushes a new event
whenever the snapshot changes; the client reconnects automatically if it drops.
""".

-export([init/2]).

init(Req0, State) ->
    Headers = #{
        <<"content-type">> => <<"text/event-stream">>,
        <<"cache-control">> => <<"no-cache">>,
        <<"connection">> => <<"keep-alive">>
    },
    Req1 = cowboy_req:stream_reply(200, Headers, Req0),
    loop(Req1, undefined),
    {ok, Req1, State}.

loop(Req, Last) ->
    case i2per_status_state:fetch() of
        {ok, Snap} ->
            Data = iolist_to_binary([
                <<"data: ">>,
                json:encode(i2per_status_json:to_jsonable(Snap)),
                <<"\n\n">>
            ]),
            case Data of
                Last ->
                    ok;
                _ ->
                    case cowboy_req:stream_body(Data, nofin, Req) of
                        ok -> ok;
                        {error, _} -> exit(normal)
                    end
            end,
            NewLast = Data;
        {error, _} ->
            NewLast = Last
    end,
    timer:sleep(1000),
    loop(Req, NewLast).
