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

%% The stream is the response: the handler keeps the connection open and
%% pushes events until the client goes away, so neither function returns in
%% the normal course of service. That is the shape of an SSE endpoint, and the
%% suppression is the same convention `m:i2p_events` uses for its loops.
-dialyzer({nowarn_function, [init/2, loop/2]}).

init(Req0, _State) ->
    Headers = #{
        <<"content-type">> => <<"text/event-stream">>,
        <<"cache-control">> => <<"no-cache">>,
        <<"connection">> => <<"keep-alive">>
    },
    Req1 = cowboy_req:stream_reply(200, Headers, Req0),
    loop(Req1, undefined).

loop(Req, Last) ->
    NewLast =
        case i2per_status_state:fetch() of
            {ok, Snap} ->
                Data = iolist_to_binary([
                    <<"data: ">>,
                    json:encode(i2per_status_json:to_jsonable(Snap)),
                    <<"\n\n">>
                ]),
                case Data of
                    Last ->
                        Last;
                    _ ->
                        ok = cowboy_req:stream_body(Data, nofin, Req),
                        Data
                end;
            {error, _} ->
                Last
        end,
    timer:sleep(1000),
    loop(Req, NewLast).
