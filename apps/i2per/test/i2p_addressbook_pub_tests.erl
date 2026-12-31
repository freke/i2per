-module(i2p_addressbook_pub_tests).

-moduledoc """
Unit tests for `m:i2p_addressbook_pub` and the rewrite it publishes through.

The publisher has no network legs, so the whole claim `docs/parity.md` makes
for it is reachable in-process: the merged book is dumped to the configured
hosts_file as a replacement rather than an append, the rewrite is atomic, and
each attempt charges a counter and announces an event. The parity row used to
say the publisher was verified by hand; these cases are what replaced that.
""".

-include_lib("eunit/include/eunit.hrl").

%% %%%%% %%% Publication %%%%% %%%

%% The file the operator configured, not the book's own persistence file, and
%% the merged book rather than one source of it. Sorted, one `host=dest` line
%% each: the i2pd addressbook.hostsfile shape.
publisher_dumps_the_merged_book_test() ->
    with_temp_dir(fun(Dir) ->
        PubPath = filename:join([Dir, "published", "hosts.txt"]),
        Expected = <<"alpha.i2p=AAA\nzeta.i2p=ZZZ\n">>,
        with_book(undefined, fun() ->
            ok = i2p_addressbook:add(<<"zeta.i2p">>, <<"ZZZ">>),
            ok = i2p_addressbook:add(<<"alpha.i2p">>, <<"AAA">>),
            with_pub(#{hosts_file => PubPath, interval_ms => 60_000}, fun() ->
                ?assertEqual({ok, Expected}, await_file(PubPath, Expected))
            end)
        end)
    end).

%% A dump replaces the file wholesale. An entry that is not in the merged book
%% does not survive in the published file, which is what makes this a dump and
%% not an append.
publish_replaces_rather_than_appends_test() ->
    with_temp_dir(fun(Dir) ->
        PubPath = filename:join(Dir, "hosts.txt"),
        ok = file:write_file(PubPath, <<"stale.i2p=OLD\n">>),
        Expected = <<"only.i2p=NEW\n">>,
        with_book(undefined, fun() ->
            ok = i2p_addressbook:add(<<"only.i2p">>, <<"NEW">>),
            with_pub(#{hosts_file => PubPath, interval_ms => 60_000}, fun() ->
                ?assertEqual({ok, Expected}, await_file(PubPath, Expected))
            end)
        end)
    end).

%% The rewrite is write-tmp-then-rename, so a write that cannot complete leaves
%% the previous file exactly as it was rather than a truncated or half-merged
%% one. The failure is forced deterministically by making the tmp path a
%% directory: `file:write_file/2` answers eisdir before the destination is
%% touched.
atomic_rewrite_keeps_the_old_file_on_a_failed_write_test() ->
    with_temp_dir(fun(Dir) ->
        Path = filename:join(Dir, "hosts.txt"),
        Old = <<"old.i2p=OLD\n">>,
        ok = file:write_file(Path, Old),
        ok = file:make_dir(tmp_path(Path)),
        with_book(undefined, fun() ->
            ok = i2p_addressbook:add(<<"new.i2p">>, <<"NEW">>),
            ?assertEqual({error, eisdir}, i2p_addressbook:dump(Path)),
            ?assertEqual({ok, Old}, file:read_file(Path))
        end)
    end).

%% And a tmp file that cannot be renamed is removed rather than left behind:
%% here the destination is a directory, so the write succeeds and the rename
%% fails.
a_failed_rename_leaves_no_tmp_file_test() ->
    with_temp_dir(fun(Dir) ->
        Path = filename:join(Dir, "hosts.txt"),
        ok = file:make_dir(Path),
        with_book(undefined, fun() ->
            ok = i2p_addressbook:add(<<"new.i2p">>, <<"NEW">>),
            ?assertMatch({error, _}, i2p_addressbook:dump(Path)),
            ?assertEqual({error, enoent}, file:read_file(tmp_path(Path)))
        end)
    end).

%% %%%%% %%% Counters and events %%%%% %%%

%% The instrumentation convention, read back rather than inferred. Both
%% outcomes are asserted in one case on purpose: each `with_pub` is a separate
%% publisher, but the bus is started and stopped once, and a stop/start between
%% two cases races a just-spawned sampler (it registers asynchronously, so the
%% restart can lose the handover and leave the new bus without a subscriber
%% registry -- a defect of `i2p_events`'s restart, filed as 4HF6V2Q).
%%
%% The success leg announces the entry total it wrote; the failure leg
%% announces the reason and charges only the failure counter, so "published"
%% and "tried and could not write" stay distinguishable. The bad path's parent
%% is a regular file, so the write fails with enotdir deterministically.
publish_counts_and_announces_both_outcomes_test() ->
    with_bus_and_counters(fun() ->
        with_temp_dir(fun(Dir) ->
            PubPath = filename:join(Dir, "hosts.txt"),
            Blocker = filename:join(Dir, "blocker"),
            ok = file:write_file(Blocker, <<"not a directory">>),
            Unwritable = filename:join(Blocker, "hosts.txt"),
            with_book(undefined, fun() ->
                ok = i2p_addressbook:add(<<"a.i2p">>, <<"AAA">>),
                ok = i2p_addressbook:add(<<"b.i2p">>, <<"BBB">>),
                Before = i2p_counters:snapshot(),
                with_pub(#{hosts_file => PubPath, interval_ms => 60_000}, fun() ->
                    ?assertEqual(
                        {addressbook_published, 2},
                        await_event(fun addressbook_published/1, 5000)
                    )
                end),
                with_pub(#{hosts_file => Unwritable, interval_ms => 60_000}, fun() ->
                    ?assertEqual(
                        {addressbook_publish_failed, enotdir},
                        await_event(fun addressbook_publish_failed/1, 5000)
                    )
                end),
                After = i2p_counters:snapshot(),
                ?assertEqual(
                    maps:get(addressbook_published, Before) + 1,
                    maps:get(addressbook_published, After)
                ),
                ?assertEqual(
                    maps:get(addressbook_publish_failed, Before) + 1,
                    maps:get(addressbook_publish_failed, After)
                )
            end)
        end)
    end).

%% %%%%% %%% Internal helpers %%%%% %%%

with_temp_dir(Fun) ->
    Dir =
        filename:join(
            "/tmp",
            "ab-pub-" ++ integer_to_list(erlang:unique_integer([positive, monotonic]))
        ),
    ok = filelib:ensure_dir(filename:join(Dir, "x")),
    try
        Fun(Dir)
    after
        file:del_dir_r(Dir)
    end.

with_book(Path, Fun) ->
    stop_book(),
    {ok, Pid} = i2p_addressbook:start_link(Path),
    try
        Fun()
    after
        stop_if_alive(Pid, fun() -> gen_server:stop(Pid) end)
    end.

with_pub(Opts, Fun) ->
    case whereis(i2p_addressbook_pub) of
        undefined -> ok;
        Existing -> gen_server:stop(Existing)
    end,
    {ok, Pid} = i2p_addressbook_pub:start_link(Opts),
    try
        Fun()
    after
        stop_if_alive(Pid, fun() -> gen_server:stop(Pid) end)
    end.

stop_book() ->
    case whereis(i2p_addressbook) of
        undefined -> ok;
        Pid -> gen_server:stop(Pid)
    end.

stop_if_alive(Pid, Stop) ->
    case is_process_alive(Pid) of
        true -> Stop();
        false -> ok
    end.

tmp_path(Path) ->
    Path ++ ".tmp".

await_file(Path, Expected) ->
    Deadline = erlang:monotonic_time(millisecond) + 5000,
    await_file(Path, Expected, Deadline).

await_file(Path, Expected, Deadline) ->
    case file:read_file(Path) of
        {ok, Expected} ->
            {ok, Expected};
        Other ->
            case erlang:monotonic_time(millisecond) >= Deadline of
                true ->
                    Other;
                false ->
                    timer:sleep(10),
                    await_file(Path, Expected, Deadline)
            end
    end.

addressbook_published({addressbook_published, _Count}) -> true;
addressbook_published(_Event) -> false.

addressbook_publish_failed({addressbook_publish_failed, _Reason}) -> true;
addressbook_publish_failed(_Event) -> false.

await_event(Pred, Timeout) ->
    await_event_until(Pred, erlang:monotonic_time(millisecond) + Timeout).

await_event_until(Pred, Deadline) ->
    Remaining = max(0, Deadline - erlang:monotonic_time(millisecond)),
    receive
        Event ->
            case Pred(Event) of
                true -> Event;
                false -> await_event_until(Pred, Deadline)
            end
    after Remaining ->
        error(event_timeout)
    end.

%% The bus and the counter home, started only if they are not already there.
%% Whether this module started them decides whether it stops them again: a
%% running router tree owns its own children, and a test must not take them
%% away from it.
with_bus_and_counters(Fun) ->
    ok = drain(),
    EventsOwner = ensure_started(i2p_events),
    CountersOwner = ensure_started(i2p_counters),
    ok = gen_event:add_handler(i2p_events, i2p_events_tests_collector, [self()]),
    try
        Fun()
    after
        _ = gen_event:delete_handler(i2p_events, i2p_events_tests_collector, []),
        release(CountersOwner, i2p_counters),
        release(EventsOwner, i2p_events)
    end.

ensure_started(Module) ->
    case whereis(Module) of
        undefined ->
            {ok, Pid} = Module:start_link(),
            true = unlink(Pid),
            started;
        _Pid ->
            already_started
    end.

release(started, Module) ->
    case whereis(Module) of
        undefined -> ok;
        Pid -> gen_server:stop(Pid)
    end;
release(already_started, _Module) ->
    ok.

%% EUnit runs every case in one process, so a case that fails part-way leaves
%% its messages behind and the next case reads them instead of its own.
drain() ->
    receive
        _ -> drain()
    after 0 ->
        ok
    end.
