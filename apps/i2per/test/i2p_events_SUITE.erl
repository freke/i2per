%% Local lifecycle tests for the `m:i2p_events` bus.
%%
%% The registry and the sampler that owns it are process state, so this belongs in
%% Common Test rather than in the EUnit tier: a case starts and stops a real bus and
%% asserts on what survives it. `m:i2p_events_dist_SUITE` covers the far-side
%% reading; this suite covers the handover between one bus and the next.
-module(i2p_events_SUITE).

-include_lib("eunit/include/eunit.hrl").

-export([all/0, suite/0]).
-export([restart_keeps_the_sampler_and_registry/1]).

%% Enough restarts that a scheduling-dependent race shows up, small enough to stay
%% well inside the timetrap. Each pass is a full stop/start pair.
-define(RESTARTS, 25).

%% How long a fresh sampler is watched for an early death. The old sampler's bus is
%% already gone when it is watched, so a `'DOWN'` it owes arrives at once; a healthy
%% one has nothing to report for a full backlog tick.
-define(SETTLE_MS, 200).

suite() ->
    [{timetrap, 60000}].

all() ->
    [restart_keeps_the_sampler_and_registry].

%% **A restart must leave the bus with exactly one live sampler and its registry
%% (#4HF6V2Q).** `f:i2p_events:start_sampler/1` hands the registry table over by
%% stopping the previous sampler synchronously, and it can only find that sampler by
%% name -- so a sampler that had been spawned but not registered was invisible to
%% the handover while already able to create the table. The two `ets:new/2` calls
%% collided, the loser died, and the bus was left running with no sampler and no
%% registry: `f:i2p_events:subscribe/1` then silently did nothing.
%%
%% The assertion is on the sampler staying alive, not merely on it existing at one
%% instant: in the broken state the *old* sampler is the one holding the name, and
%% it dies as soon as it reads the `'DOWN'` for the bus that is already gone. A
%% monitor over a settle window distinguishes that from a healthy handover.
restart_keeps_the_sampler_and_registry(_Config) ->
    lists:foreach(fun(_) -> restart_once() end, lists:seq(1, ?RESTARTS)).

restart_once() ->
    {ok, First} = i2p_events:start_link(),
    true = unlink(First),
    ok = gen_event:stop(First),
    {ok, Second} = i2p_events:start_link(),
    true = unlink(Second),
    try
        Sampler = whereis(i2p_events_sampler),
        ?assert(is_pid(Sampler)),
        await_registry(),
        ?assertEqual(i2p_events_subscribers, ets:info(i2p_events_subscribers, name)),
        %% The row is written before the handler is added, so a subscribe that
        %% answers `ok` must be visible in the registry the sampler owns.
        ok = i2p_events:subscribe(self()),
        ?assert(lists:member(self(), i2p_events:subscribers())),
        ok = i2p_events:unsubscribe(self()),
        assert_stays_alive(Sampler)
    after
        ok = gen_event:stop(Second)
    end.

assert_stays_alive(Sampler) ->
    MRef = monitor(process, Sampler),
    receive
        {'DOWN', MRef, process, Sampler, Reason} ->
            ct:fail({sampler_died_after_restart, Reason})
    after ?SETTLE_MS ->
        demonitor(MRef, [flush]),
        ok
    end.

%% The sampler is registered before `f:i2p_events:start_link/0` returns but creates
%% the table on its own first scheduling step, so its existence is waited for with a
%% deadline rather than assumed or slept on.
await_registry() ->
    await_registry(100).

await_registry(0) ->
    ?assertEqual(i2p_events_subscribers, ets:info(i2p_events_subscribers, name));
await_registry(Tries) ->
    case ets:info(i2p_events_subscribers, name) of
        i2p_events_subscribers ->
            ok;
        undefined ->
            timer:sleep(10),
            await_registry(Tries - 1)
    end.
