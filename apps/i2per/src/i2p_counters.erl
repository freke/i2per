-module(i2p_counters).

-moduledoc """
Counter home for the router, and the clock the counters are measured against.

Every number the router reports about itself is a `counters` reference owned
here. Nothing else in the tree owns a counter, so "since start" has exactly one
answer and it does not depend on whether anybody was watching.

## Why a process owns this when nothing messages it

`f:add/2` and `f:snapshot/0` both read the counter reference out of
`persistent_term` and touch it directly. This process is in neither path: it
never receives a read, and a counter update is an atomic add on shared memory,
not a message to a server. The process exists to *own* the reference — to create
it at one point in the tree's life, build the name registry once, and tear it
down if the router stops — which is a job, not a request queue.

Keeping it a process rather than side effects in someone's `init/1` is what lets
the router's supervision tree say what is running, and what makes a counter
reference outliving a crashed process impossible to leave behind: `f:terminate/2`
erases the term.

## Volatile, and the clock moves with it

Counters are not persisted. A restart zeroes them, and the boot time is recorded
in the same breath, so a cumulative total and the uptime beside it always tell
the same story. A counter that survived a restart while the uptime reset would
make the first rate derived after that restart wrong, and wrong in a way that
looks like a burst of traffic.

`f:uptime_ms/0` is derived from a **monotonic** reading, so an NTP step or an
operator changing the wall clock cannot produce a negative uptime.
`f:boot_time/0` is the wall clock at start, which is the thing a human correlates
against a log file.

## Timer-free, on purpose

There is no periodic process and no sampling loop here, and a test asserts
that. The router publishes cumulative totals and its boot time; a consumer that
wants a rate samples twice and differences them itself. That division is what
makes this module cheap enough to sit under the hot paths, and it is why a
counter can move without ever waking a process.

## Adding a counter

Add its name to `f:counters/0` and call `f:add/2` from the path that should move
it. That is the whole procedure: the read API reports whatever is registered, so
no caller and no consumer changes, and a name that is not registered raises on
use rather than silently discarding the count.

## Usage

```erlang
ok = i2p_counters:add(events_notified, 1),
#{events_notified := 1} = maps:get(counters, i2p_status_data:view()).
```
""".

-behaviour(gen_server).

-export([
    start_link/0,
    add/2,
    subtract/2,
    set_gauge/2,
    snapshot/0,
    gauges/0,
    uptime_ms/0,
    boot_time/0,
    counters/0
]).

-export([init/1, handle_call/3, handle_cast/2, handle_info/2, terminate/2, code_change/3]).

%% One term, written once at start. `persistent_term` rather than ETS because the
%% read happens on packet paths: this is a read with no copy, no lock and no
%% message, where an ETS lookup would show up in a profile.
-define(PT_KEY, {?MODULE, state}).

%% Reported when the router is not running this process. A distinct answer
%% rather than a plausible one: 0ms uptime reads as "just started", which is a
%% different fault from "nothing is counting".
-define(NO_BOOT, undefined).

%% `underspecs` is off for this one function, deliberately. The spec is the
%% promise — "a list of registered counter names" — while the success typing is
%% today's literal list. Narrowing the spec to match would make it a fourth copy
%% of the registry that has to be edited whenever a counter is added, which is
%% the maintenance this module exists to remove. The test that reads this list is
%% what enforces agreement with `f:snapshot/0`.
-dialyzer({no_underspecs, [counters/0]}).

-doc """
The registered counter names, in index order.

The single source of truth for what the router counts. The registry built from
it is what `f:snapshot/0` reports, and the test pinning this list reads it, so
a counter cannot reach the read API without appearing here.
""".
-spec counters() -> [atom()].
counters() ->
    [
        %% Announcements made on the status bus. Not an obvious operational
        %% figure, but it is the one that answers "is anything instrumented
        %% yet", which is the first question when a status page looks empty.
        events_notified,

        %% %%%%% Blocks we received and did not handle %%%%%
        %%
        %% **Every SSU2 Data block that reached the peer manager and matched no
        %% handler**, counted once each. The count is remote-driven and
        %% undeduplicated: a peer that sends nothing but blocks we do not handle
        %% moves this as fast as it can transmit.
        %%
        %% This is the total that `ssu2_block_unhandled` used to be. The event
        %% carried it by being emitted per block, and that made the announce rate
        %% a function of what a remote peer chose to send -- which matters
        %% because a wedged `gen_event` handler parks the manager and every event
        %% queued behind it sits in the manager's mailbox. The flood rate *was*
        %% the backlog rate. The event is now announced once per peer and kind;
        %% this carries what it stopped carrying. See #HPH59JN.
        %%
        %% A counter rather than an event for the same reason as every other rate
        %% here: this is a steady state on a router being sent junk, and an event
        %% per 1028-byte block would drown the bus.
        %%
        %% Read alongside the per-peer log warning, which says *which* peer. This
        %% says how much, and neither figure answers for the other.
        ssu2_blocks_unhandled,

        %% %%%%% Bytes at the transport boundary %%%%%
        %%
        %% What is counted is what crossed the socket, in each direction, per
        %% transport. That is the useful figure for a network operator, and it is
        %% also the only one that can be taken at a single point per direction.
        %%
        %% Consequences worth stating, because a reader comparing these to a
        %% payload count will find them different:
        %%
        %%   - a **retransmit counts**, and a resend of an unacknowledged SSU2
        %%     packet counts a second time. The alternative — counting distinct
        %%     payload — needs state per peer per packet number, on a path that
        %%     cannot afford it, to produce a number that answers "how much
        %%     useful data moved" rather than "how busy was the link".
        %%   - NTCP2's outbound figure is the framed length handed to the
        %%     socket, so it includes the 16-byte header and MAC on every frame
        %%     and so runs slightly ahead of the payload total. Its inbound
        %%     figure is the raw socket read, which may hold part of a frame or
        %%     several of them; either way it is exactly what arrived.
        %%   - SSU2's figures are exact datagram sizes, since UDP preserves
        %%     message boundaries.
        %%
        %% Per-peer and per-tunnel breakdown is deliberately absent: SSU2's send
        %% carries an endpoint rather than a router hash, and the transport
        %% boundary has no tunnel identity to attribute bytes to. See #VZVB7X8.
        ntcp2_bytes_out,
        ntcp2_bytes_in,
        ssu2_bytes_out,
        ssu2_bytes_in,

        %% %%%%% SSU2 session %%%%%
        %%
        %% **Received Data packet numbers that arrived too old to record.**
        %%
        %% An SSU2 session keeps a window of the packet numbers it has received
        %% so it can recognise a retransmission and build the ACK block. The
        %% window is bounded by what an ACK block can *name*: its `acnt` field
        %% is one byte and each `{nack, ack}` pair is two, so no ACK this router
        %% sends can reach further than a fixed distance below the highest
        %% number received. A packet number below that reach is therefore
        %% unrecordable — the spec also requires retransmission to use a *fresh*
        %% number, so nothing legitimate lands there.
        %%
        %% So this counter is a fault signal, not a throughput figure, and it is
        %% the only way the condition is visible: the packet is still processed
        %% (block handling is idempotent by message identity, so a duplicate is
        %% harmless) but it can no longer be recognised as one. A peer that
        %% drives this above zero is retransmitting numbers the protocol does
        %% not permit reusing. See `m:i2p_ssu2_recv` and #7GP4A4K.
        %%
        %% Named for what the session calls the condition (`stale`) rather than
        %% for the window it fell out of: the read API reserves "window" for
        %% sliding values, and this is a plain cumulative total.
        ssu2_stale_packets,

        %% %%%%% Dials parked on SSU2 %%%%%
        %%
        %% **An outbound dial sat on SSU2, gave up, and went to NTCP2 instead.**
        %%
        %% Not a rate and not an incident: the dial's own cost is the point, and
        %% the dial recovers, so on a healthy router with a dead UDP path this is
        %% simply "the number of peers we had to fall back for". What makes it
        %% worth counting is that before it existed the cost was invisible — the
        %% dial was in `connecting`, not in backoff, and `peer_connect_failed`
        %% fires only once *both* legs have failed, so a router whose UDP was
        %% blocked everywhere looked exactly like one that was merely slow.
        %%
        %% Its own counter rather than a field on the connect failure for that
        %% reason. A peer that connects over NTCP2 never reports a failure at
        %% all, and that peer is precisely the one whose SSU2 attempt was thrown
        %% away.
        %%
        %% **Counted only when something was actually parked.** A dial that never
        %% tried SSU2 — the transport off at boot, no listener up, or the remote
        %% publishing none — is `not_attempted` and moves nothing here. Counting it
        %% would make this a count of dials, and a total that grows in proportion
        %% to traffic says nothing about UDP.
        %%
        %% Which *kind* of park is not in this number but in the bus event of the
        %% same name, which carries the reason: a `{protocol_error, _}` is a
        %% datagram that arrived and could not be used, and so is proof that UDP
        %% works that way, while a `{handshake_timeout, _}` is silence. Read
        %% across peers, the second outnumbering the first everywhere is "our UDP
        %% is blocked", which is the one an operator can act on. See #1Q4JREN.
        ssu2_dials_parked,

        %% %%%%% SSU2 datagrams the socket refused %%%%%
        %%
        %% **`gen_udp:send/4` returned an error, or raised on the endpoint.**
        %%
        %% A send can fail for an endpoint a peer asserted and cannot be reached,
        %% which is routine and needs no action -- the session's own loss recovery
        %% covers it. But it also fails when the *listener's own bind address*
        %% cannot source remote traffic at all: a socket bound to `127.0.0.1` is
        %% refused a datagram addressed to any non-loopback peer with `einval`
        %% before it reaches the wire, so every outbound handshake retransmits to
        %% its budget and dies. Until this counter existed that case was
        %% indistinguishable from a silent remote, because the send path discarded
        %% the error tuple (see #G6VD536).
        %%
        %% The total is the number of datagrams lost, not the number of peers: a
        %% handshake that retransmits onto a broken send path counts once per
        %% attempt. The warning recorded beside it carries the endpoint and the
        %% reason, which is what tells the two causes above apart.
        ssu2_send_errors,

        %% %%%%% SSU2 handshakes that ran out of retransmits %%%%%
        %%
        %% **An outbound SSU2 handshake exhausted its retransmit budget without
        %% establishing.** Routine on a live network: the peer may be offline,
        %% firewalled, or behind a NAT that never answers. Counted once per
        %% attempt, split by phase in the accompanying debug line. No crash
        %% report is raised for it (see `m:i2p_ssu2_conn`).
        ssu2_handshake_timeout,

        %% %%%%% Dials that stopped reporting %%%%%
        %%
        %% **A peer had to be released from `connecting` because its dial never
        %% said what happened.** Expected to stay at zero. It counts three
        %% situations that are one operator fact — a dial that produced no
        %% outcome — and the bus event of the same moment carries which:
        %% `{dial_died, _}` for a dial process that ended (abnormally, or normally
        %% having sent nothing), `dial_deadline` for one that outlived
        %% `f:i2p_peer:dial_deadline_ms/0`.
        %%
        %% This is not a connect failure, and the distinction is the point. Every
        %% leg of a dial bounds itself — the SSU2 handshake by its retransmit
        %% count, the introducer leg by `f:i2p_ssu2_conn`'s redirect wait, NTCP2
        %% by its handshake timeout — and each reports when it gives up, so
        %% `peer_connect_failed` is a statement about the remote. A dial that goes
        %% silent is a statement about *this* router: a raise on the dial path, or
        %% a blocking call that stopped honouring its own bound. Before these
        %% escapes existed the symptom was a peer at `connecting` for the life of
        %% the process, which `f:sweep_peers/1` deliberately never evicts, so the
        %% router would carry on as though that peer were still being dialled.
        %%
        %% One counter rather than two, because the two causes are not separately
        %% actionable and would only be told apart by eye. A non-zero value is the
        %% evidence that the backstop is what ended a dial, which is what makes it
        %% worth looking at rather than a healthy router's normal life. See #8V1Z06A.
        dials_escaped,

        %% %%%%% Bytes carried for other routers %%%%%
        %%
        %% **These are wire bytes, not client bytes, and the difference is not an
        %% approximation — it is unknowable.** A transit hop never decrypts the
        %% tunnel data it carries, so the payload inside the frame belongs to two
        %% parties who are not this router and who have not told it what is in
        %% there. The honest figure is therefore what crossed the relay, which is
        %% the full tunnel-data frame: 1028 bytes on the wire, of which the great
        %% majority is a tunnel id, an IV and a layered cipher.
        %%
        %% So these two numbers are an *upper bound* on the client traffic a
        %% router has carried, and they are not comparable with the transport
        %% figures above, which do measure real payload framing. A router that
        %% relays heavily will show transit figures orders of magnitude larger
        %% than its transport figures, and that is correct rather than a bug.
        %%
        %% Charged on acceptance and on forwarding respectively. A frame the token
        %% bucket refused is charged to neither, because it was not carried. A
        %% frame that was accepted but could not be forwarded is charged inbound
        %% only, which is the honest asymmetry. On a transit hop the two are
        %% equal frame for frame, because the hop does not alter the body.
        transit_bytes_in,
        transit_bytes_out,

        %% %%%%% Transit frames with nowhere to go %%%%%
        %%
        %% Frames we accepted, counted in `transit_bytes_in`, and then had no
        %% route for because the next hop was not in the NetDb. So it answers
        %% "why is my inbound figure not equal to my outbound figure", which is
        %% otherwise a question the two byte counters cannot answer between them.
        %%
        %% Its own counter rather than an event: this is a steady state on a
        %% transit router whose next hop has expired, and an event per 1028-byte
        %% frame would drown the bus. The peer manager owns reconnection, so a
        %% frame counted here is not recoverable and not retried.
        transit_frames_dropped_no_route,

        %% %%%%% Transit tunnels that aged out %%%%%
        %%
        %% Transit entries expire after ?TRANSIT_LIFETIME_S. Counting the
        %% expirations lets an operator tell a transit pool that is churning
        %% (entries dying before being used) from one that is stable, and
        %% correlates with `transit_bytes_in` for a "carried vs expired" view.
        %% Charged in the periodic sweep, not on the hot path.
        transit_tunnels_expired,

        %% %%%%% Our own outbound, undeliverable %%%%%
        %%
        %% One operator question with three causes, so one section: what did *we*
        %% fail to deliver after successfully routing it. The section above is the
        %% opposite -- frames that had nowhere to go at all. An operator needs
        %% both to tell a routing fault from a delivery fault, and they belong
        %% next to each other so the read API presents them as one question
        %% rather than four counters to correlate by hand.
        %%
        %% The three are a client message, a lookup request and a lookup reply,
        %% and **they are not one number**: whoever is left waiting is our user,
        %% a router that asked us a question, or a router waiting on an answer we
        %% had. The operator's response differs for each, so the sum of the three
        %% is not a fact.
        %%
        %% **Messages, not frames, and the distinction is not cosmetic.** All three
        %% are counted at the injection point, where a whole I2NP message is about to
        %% be handed to `m:i2p_tunnel_srv`. No frame exists yet --
        %% `f:outbound_frames/4` runs *after* the tunnel is found, so a message
        %% that fails here was never fragmented at all. Calling either a frame
        %% would name a unit that does not exist, and would tie these to the
        %% transit one they exist to be told apart from.
        %%
        %% `no_tunnel` and **not** `no_route`, because a route *was* resolved in
        %% both cases: a pinned outbound tunnel has since gone. That is a
        %% different cause from "no route" and collapsing them would lose
        %% exactly the distinction this section was written to keep.
        %%
        %% Counters rather than events, for the reason the section above gives: a
        %% route whose tunnel has gone fails **every** subsequent send until the
        %% route is re-resolved, so these are per-message rates on live paths
        %% rather than incidents.
        client_messages_dropped_no_tunnel,
        %% A DatabaseLookup we owed another router, injected into an exploratory
        %% outbound tunnel that went away between picking it and sending on it.
        %%
        %% **The last of the three injection sites to count anything**, and the
        %% one whose absence was a hole rather than a missing feature: with the
        %% client and reply sites charging and this one silent, a query that
        %% never left was reported as `no_answer` — indistinguishable from a
        %% query the network simply did not answer, which is the opposite
        %% diagnosis. `f:send_lookup/4` is exported so a stub can answer the two
        %% picks `{ok, _}` and the send `error`, since a real manager answers
        %% `ok` to all three and reaching this branch any other way means racing
        %% a tunnel retirement. See #G9HZK8F.
        %%
        %% Expected to stay at zero: the same two-call window
        %% `lookup_replies_dropped_no_tunnel` has, which is why all three charge
        %% at the injection point rather than at the pick.
        lookup_requests_dropped_no_tunnel,
        %% A reply we owed another router, on the other side of the router from the
        %% request above: injected into a lookup outbound tunnel that went away
        %% between picking it and sending on it.
        %%
        %% Expected to stay at zero, and that is a claim about the code rather
        %% than about traffic: both lookups resolve through the same pool map, so
        %% the id a pick returns is still present when the send re-resolves it
        %% unless a tick retires the tunnel in between. See #MCVQ6D6 -- and note
        %% that the path is **not deterministically constructible in a test**,
        %% which is why this is a counter reached through an exported helper
        %% rather than a case that races the window.
        lookup_replies_dropped_no_tunnel,
        %% A store wake-up that reached the orchestrator at all, whatever its
        %% outcome. `received` staying at zero while a lookup times out is the
        %% proof the reply never arrived; a rising `no_pending` or
        %% `store_failed` instead points at this side.
        lookup_replies_received,
        %% A wake-up for a key no pending lookup is waiting on (late, duplicate,
        %% or the sibling LeaseSet format).
        lookup_replies_no_pending,
        %% A wake-up for a pending lookup whose store was refused. The reason
        %% itself travels on the `lookup_failed` event.
        lookup_replies_store_failed,

        %% %%%%% Tunnel manager: 0.9.68 tunnel testing %%%%%
        %%
        %% One DeliveryStatus per established outbound tunnel per minute
        %% (`f:send_tunnel_test/3`); `ok` counts the receipts that matched an
        %% outstanding test, `timeouts` the receipts that never came back.
        %% `sent` vs. `ok` is the difference: sends without a receipt within
        %% the timeout, so `sent - ok` grows exactly when a path looks broken
        %% and that is the number an operator compares with "is our traffic
        %% arriving".
        tunnel_tests_sent,
        tunnel_tests_ok,
        tunnel_test_timeouts,

        %% %%%%% Peer manager: bounded structures %%%%%
        %%
        %% The peer manager holds three structures that would grow without bound
        %% if nothing reclaimed them. Each has a bound now, and each of these
        %% counts a *different* reason an entry went away, because "the peer
        %% manager shed something" is not an operator fact on its own.
        %%
        %% A frame dropped for want of queue space is a different fact from one
        %% dropped for want of a route above. This router routed the frame and
        %% could not deliver it; `transit_frames_dropped_no_route` says the
        %% opposite. A queue that is silently truncating is the thing this
        %% board has twice had to find after the fact.
        pending_sends_dropped_depth,
        %% A queued frame that aged past `?PENDING_SEND_MAX_AGE_MS` and was
        %% dropped unsent. **Distinct from the depth drop above**: a frame lost
        %% to age is a peer that was never going to be reachable in time, so
        %% this counter is the evidence that a bound, rather than congestion,
        %% is what the peer set is running into.
        pending_sends_expired,
        %% A RouterInfo evicted from the dialable set by `?MAX_KNOWN`. Non-zero
        %% on a busy router is normal; a count climbing without bound while the
        %% peer count stays low means RouterInfos are arriving faster than they
        %% are being used, which is the NetDb's story rather than this one's.
        known_evicted,
        %% A peer entry evicted by `?MAX_PEERS`. Should be rare: the cap sits well
        %% above the connection limits, so a router that evicts here is holding
        %% more peers than it can use.
        peers_evicted,

        %% %%%%% Connections and sessions refused at a cap %%%%%
        %%
        %% **Four counters for one operator question: which of my four caps am
        %% I hitting?** They are not one shared total because the four bound
        %% different things and are fixed by four different keys, so a single
        %% number cannot be acted on — the fix for a SAM session refused at
        %% `max_sam_sessions` is nothing like the fix for a peer connection
        %% refused at `max_ntcp2_connections`, and neither is like a streaming
        %% connection refused at `max_stream_connections`.
        %%
        %% Expected to stay at zero. A non-zero value is not a fault in itself:
        %% the cap did its job. It is the evidence that the cap is the thing
        %% standing between this router and a peer set or a client, and before
        %% these existed the only symptom was a connection that did not happen —
        %% indistinguishable from a peer that refused us, a NetDb that had no
        %% address, or a handshake that failed.
        %%
        %% Charged in `m:i2p_admission`, on the refusal, by the process that owns
        %% the cap, rather than by each caller: three call sites to remember is
        %% three chances to forget one, and a cap nobody counts is a cap an
        %% operator can only infer.
        %%
        %% A rate rather than an incident, which is why these are counters: at
        %% the cap the refusal fires on every inbound accept and on every
        %% reconnect attempt, so an event each time would drown the bus. The
        %% same reasoning as `transit_frames_dropped_no_route`.
        ntcp2_connections_refused_limit,
        ssu2_sessions_refused_limit,
        sam_sessions_refused_limit,
        %% A refused streaming connection, and the one refusal here whose count is
        %% driven by remote peers rather than by a local dial: a STREAM ACCEPT
        %% destination invites any number of inbound streams, so this is the rate
        %% that says a router is being sent more streams than it will hold.
        stream_conns_refused_limit,

        %% %%%%% NetDb replication %%%%%
        %%
        %% **The re-flood, and the suppression of it.** `f:m:i2p_peer` forwards a
        %% stored entry on to the 3 closest floodfills only when this router is a
        %% floodfill *and* the store arrived with a reply token, which is the
        %% condition both references use and the one `m:i2p_floodfill` states
        %% (`f:flood_requested/1`). See #EPQVQA7.
        %%
        %% One unit is **one stored entry**, not one message, in both counters,
        %% so a ratio of the two is the fraction of eligible entries withheld. An
        %% entry that is forwarded reaches up to 3 peers; the per-message volume
        %% is a transport question and the byte counters above answer it.
        %%
        %% `netdb_replications_sent` moves only when there was somebody to send
        %% to. A token that asked for a flood and found no reachable floodfill is
        %% neither a send nor a suppression, and counting it as either would make
        %% this pair disagree with what a peer received.
        %%
        %% `netdb_replications_suppressed_no_token` moves when a floodfill is
        %% handed a store that asked for nothing. That is the ordinary case, not
        %% a fault: most inbound stores are direct announcements — a peer telling
        %% us its own RouterInfo, or i2pd's "tell floodfill about us"
        %% (`NetDbRequests.cpp:503`) — and the references store those and stop.
        %% A router that forwarded them anyway would be asking the network to hold
        %% entries nobody requested, and its forwarded copies carry no token, so
        %% the next floodfill would hand them on again.
        %%
        %% Counters rather than events because the suppressed rate is a steady
        %% state driven by what peers choose to send: an event each time would be
        %% one per inbound announcement, which is exactly the traffic the gate
        %% exists to keep off the wire.
        netdb_replications_sent,
        netdb_replications_suppressed_no_token,

        %% %%%%% NetDb exploration %%%%%
        %%
        %% One per periodic exploration pass: a re-run of the boot floodfill
        %% discovery that dials up to three eligible floodfills from the current
        %% NetDb and queues exploratory RouterInfo lookups toward them. The
        %% boot kick fires once; this is the steady-state growth path that keeps
        %% a long-running router from sitting at its reseed bundle. Bounded by
        %% the three-floodfill candidate set and the peer manager's dial cap.
        netdb_explorations,

        %% %%%%% Tunnel lifecycle %%%%%
        %%
        %% Cumulative since router start, and **not** a ratio: the ratio is the
        %% consumer's to compute, by dividing these, which is what keeps this
        %% module free of a timer. Both directions are kept apart, and each
        %% failure reason gets its own counter rather than one `failed` total —
        %% a build a hop declined and a build whose records did not survive
        %% processing are different facts, and a reader who cannot tell them
        %% apart cannot act on the number.
        %%
        %% These used to live in the separate status application, zero-initialised
        %% when it started, which is why the success ratio was answerable only
        %% from the moment something attached to watch. They are here so "since
        %% start" has one answer that does not depend on who is listening.
        %%
        %% The names are derived from the event vocabulary by `m:i2p_tunnel_outcome`;
        %% this list is the authority on what exists, and a test asserts the
        %% derived set is contained here.
        tunnels_built_inbound,
        tunnels_built_outbound,
        tunnels_failed_inbound_invalid,
        tunnels_failed_inbound_rejected,
        tunnels_failed_inbound_timeout,
        tunnels_failed_outbound_invalid,
        tunnels_failed_outbound_rejected,
        tunnels_failed_outbound_timeout,
        tunnels_expired_inbound,
        tunnels_expired_outbound,

        %% One per tunnel build that asked the peer manager for a session with
        %% the hop that must hand the build reply to us directly: the nearest
        %% hop of an inbound build, or the OBEP of an outbound build using the
        %% direct reply fallback. A firewalled RouterInfo is not dialable, so
        %% without an existing session that hop drops the reply and the build
        %% times out; this counts the repair attempts, not their outcome.
        tunnel_build_reply_peer_requests,

        %% %%%%% Peer test / Charlie selection %%%%%
        %%
        %% NetDb-driven Charlie selection (0.6.0): attempted on every inbound
        %% PeerTest message 1 that finds no Charlie dialed; succeeded when a
        %% qualifying candidate was dialed; rejected when rate-limited, no
        %% candidate, or the dial failed (replied with code 2). The
        %% no-candidate count is broken out because it is the one outcome that
        %% says the NetDb had nobody to offer -- as opposed to a candidate that
        %% was offered and did not answer -- and it is what a router with too
        %% few peers sees.
        %%
        %% The dial and chain counters below make the no_charlie_report outcome
        %% diagnosable from a live run without attaching a debugger: a counter
        %% that stays at zero names the leg that never completed (#JD5CHPH).
        charlie_selections_attempted,
        charlie_selections_succeeded,
        charlie_selections_no_candidate,
        charlie_selections_rejected,
        charlie_candidates_considered,
        charlie_dials_attempted,
        charlie_dials_succeeded,
        charlie_dials_failed,
        peertest_msg1_received,
        peertest_msg2_relayed,
        peertest_msg3_received,
        peertest_msg4_relayed,
        peertest_msg4_handled,
        peertest_msg5_sent,
        peertest_msg6_sent,
        peertest_msg7_received,

        %% %%%%% Datagram2 %%%%%
        %%
        %% **Inbound Datagram2 frames.** `datagram2_received` counts frames that
        %% decoded and authenticated and were delivered to the SAM client;
        %% `datagram2_replayed` counts frames dropped as replays by the
        %% per-destination replay window; `datagram2_offline_signed` counts
        %% the delivered frames that carried an offline-signature section,
        %% signed by a transient key the target destination vouched for.
        datagram2_received,
        datagram2_replayed,
        datagram2_offline_signed,

        %% %%%%% UPnP port mapping %%%%%
        %%
        %% The four outcomes of the port-mapping service, counted where they
        %% happen rather than inferred from the event bus. `discovered` is a
        %% gateway whose device description resolved to a WAN connection
        %% service, `renewed` is a mapping that installed, and `refused` is a
        %% discovery, description fetch, or mapping request that failed. `lost`
        %% is the narrower case of discovery finding no gateway at all, kept
        %% apart because "nobody answered" and "a gateway said no" are
        %% different operator problems.
        upnp_mapping_discovered,
        upnp_mapping_renewed,
        upnp_mapping_lost,
        upnp_mapping_refused,

        %% %%%%% Addressbook publication %%%%%
        %%
        %% The merged addressbook was dumped to the publication path. Each
        %% successful write counts one publish; failures count separately.
        addressbook_published,

        %% The addressbook publication dump failed (I/O or write error).
        addressbook_publish_failed
    ].

-doc """
Add to a registered counter.

Input: a name from `f:counters/0` and a non-negative amount. Output: `ok`.

This is on packet paths, so it is a lock-free atomic add and nothing else: no
message, no allocation, no lock. A name that is not registered raises, which is
the intent — counting something nobody declared is a bug, and dropping the count
would hide it.

Returns `ok` when this process is not running, for the same reason
`m:i2p_events:notify/1` always does: telemetry must not be able to crash a
working connection. Suites that start part of the tree rely on that.
""".
-spec add(atom(), non_neg_integer()) -> ok.
add(Name, Amount) ->
    %% `counters:add/3` does not validate its amount: a negative one is applied
    %% as a subtraction and returns `ok`. That is worth catching here, because a
    %% cumulative counter that goes *backwards* is the signal a differencing
    %% consumer reads as "the router restarted", so one underflowed length
    %% difference would look exactly like a restart and poison every rate
    %% derived after it. Enforcing the spec's own claim turns a silently wrong
    %% total into a crash on the path that produced it.
    true = is_integer(Amount) andalso Amount >= 0,
    case state() of
        undefined ->
            ok;
        #{ref := Ref, index := Index} ->
            counters:add(Ref, maps:get(Name, Index), Amount)
    end.

-doc """
Subtract a previously counted amount, e.g. to roll back a count made ahead of
a send that was refused. Negative totals are not exposed through `f:add/2` (whose
amount is non-negative), so this is the only path that turns the counter down.
""".
-spec subtract(atom(), non_neg_integer()) -> ok.
subtract(Name, Amount) ->
    true = is_integer(Amount) andalso Amount >= 0,
    case state() of
        undefined ->
            ok;
        #{ref := Ref, index := Index} ->
            counters:add(Ref, maps:get(Name, Index), -Amount)
    end.

-doc """
Every registered counter, by name.

Output: a map from counter name to a non-negative total since the router
started. Empty when this process is not running. A counter is reported whether
or not it has ever moved, so a consumer distinguishes "not measured yet" (the
name is absent) from "measured, and zero" (the name is present and the value is
zero).
""".
-spec snapshot() -> #{atom() => non_neg_integer()}.
snapshot() ->
    case state() of
        undefined -> #{};
        State -> read_all(State)
    end.

-doc """
Set a live value, replacing any previous reading of the same name.

Input: a name and a number. Output: `ok`, or `ok` when this process is not running.

**Gauges are not counters, and the two are deliberately not interchangeable.** A
counter accumulates and is read by differencing it between two readings; a gauge is
a value at an instant and is overwritten. The one place the tree needs a live value
is the bus's queue depth -- see `m:i2p_events:sample_backlog/0` -- and folding it
into `f:counters/0` would break that array's one invariant: a counter that goes
backwards is indistinguishable from a router restarting, which is exactly the
ambiguity `f:add/2` refuses to create by rejecting a negative amount. A queue depth
falls every time the bus catches up, so it cannot live there.

**The write is a `persistent_term` put and that is a real cost.** `persistent_term`
rehashes every term in the system on each write, which is why this exists at all
rather than being free: it is cheap to *read*, which is the direction that happens
on every status request and on every telemetry consumer. So the rule is one write
per gauge per sampling interval and no more -- a gauge written from a packet path
would be a defect. `f:i2p_events:sample_backlog/0` writes once per tick.

Returns `ok` when the process is not running, for the same reason `f:add/2` does:
telemetry must not be able to crash a working connection.
""".
-spec set_gauge(atom(), number()) -> ok.
set_gauge(Name, Value) when is_number(Value) ->
    case state() of
        undefined ->
            ok;
        #{gauges := Gauges} = State ->
            persistent_term:put(?PT_KEY, State#{gauges => Gauges#{Name => Value}})
    end.

-doc """
Every live value, by name.

Output: a map from gauge name to its most recent reading. A gauge is reported
whether or not it has ever been set, so a consumer distinguishes "not measured yet"
(the name is absent) from "measured, and zero" (present, value zero) -- the same
distinction `f:snapshot/0` makes for counters. Empty when this process is not
running.

**Reading is one `persistent_term` fetch**, the same fetch `f:counters/0` needs, so
a consumer that wants both pays one indirection rather than two.
""".
-spec gauges() -> #{atom() => number()}.
gauges() ->
    case state() of
        undefined -> #{};
        #{gauges := Gauges} -> Gauges
    end.

-doc """
Milliseconds since the router's stats process started.

Output: a non-negative integer, or `0` when this process is not running. Derived
from a monotonic clock, so a wall-clock adjustment cannot make it go backwards.
""".
-spec uptime_ms() -> non_neg_integer().
uptime_ms() ->
    case state() of
        undefined -> 0;
        #{boot_mono := Boot} -> erlang:monotonic_time(millisecond) - Boot
    end.

-doc """
Wall-clock time the router's stats process started, in epoch milliseconds.

Output: an integer, or `undefined` when this process is not running. This is the
figure a human matches against a log file; use `f:uptime_ms/0` for arithmetic.
""".
-spec boot_time() -> integer() | undefined.
boot_time() ->
    case state() of
        undefined -> ?NO_BOOT;
        #{boot_wall := Boot} -> Boot
    end.

-doc "Start the counter home. Registered locally as `m:i2p_counters`.".
-spec start_link() -> {ok, pid()} | {error, term()}.
start_link() ->
    gen_server:start_link({local, ?MODULE}, ?MODULE, [], []).

%% %%%%% %%% gen_server %%%%% %%%

init([]) ->
    Names = counters(),
    Ref = counters:new(length(Names), []),
    State = #{
        ref => Ref,
        names => Names,
        index => maps:from_list(lists:zip(Names, lists:seq(1, length(Names)))),
        %% Live values, kept beside the counters rather than inside them. See
        %% `f:set_gauge/2` for why the two cannot be one array.
        gauges => #{},
        boot_wall => erlang:system_time(millisecond),
        boot_mono => erlang:monotonic_time(millisecond)
    },
    persistent_term:put(?PT_KEY, State),
    {ok, State}.

%% No work arrives here, and that is the design rather than an omission: reads
%% go straight to the counter reference instead of through a message, so a busy
%% monitoring client cannot make the router's own process queue grow.
handle_call(_Request, _From, State) ->
    {reply, {error, not_implemented}, State}.

handle_cast(_Msg, State) ->
    {noreply, State}.

handle_info(_Info, State) ->
    {noreply, State}.

%% Leave nothing behind. A stale term would keep a counter reference alive whose
%% creating process is gone, and the next start would overwrite it — leaving a
%% window where a counter silently accumulates into an orphaned reference.
terminate(_Reason, _State) ->
    persistent_term:erase(?PT_KEY),
    ok.

code_change(_OldVsn, State, _Extra) ->
    {ok, State}.

%% %%%%% %%% Internal %%%%% %%%

state() ->
    persistent_term:get(?PT_KEY, undefined).

%% `counters` has a per-index read and no bulk read, so this is N calls. That is
%% the right way round: the hot path is `f:add/2`, which is a single atomic, and
%% the read happens once per snapshot. Reading the whole array in one go would
%% be a saving nobody needs at the cost of a second API nobody wants to depend on.
read_all(#{ref := Ref, names := Names}) ->
    maps:from_list(lists:zip(Names, [counters:get(Ref, I) || I <- lists:seq(1, length(Names))])).
