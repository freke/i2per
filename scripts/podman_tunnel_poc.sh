#!/usr/bin/env bash
# Podman-based tunnel-creation PoC harness for i2per/i2pd.
#
# Modes:
#   mixed   - 3 i2pd containers + 1 host i2per (from source)  [default]
#   i2pd    - 3 i2pd containers only (harness/bootstrap sanity)
#   i2per   - 3 host i2per processes only (self-consistency, no i2pd)
#
# All modes use an isolated local setup with no firewall/NAT between peers.
# Default networking is host (reliable in rootless podman). Bridge is supported
# for container-to-container modes but rootless host->container routing may not.
#
# Usage:
#   scripts/podman_tunnel_poc.sh [--mode mixed|i2pd|i2per] [--window 120] [--net host|bridge]
#
# Requires: podman, python3. mixed/i2per also require a compiled i2per
# (_build/default/lib/*/ebin) and Erlang/OTP on PATH.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODE="mixed"
WINDOW=120
NET="host"
COUNT=3
BASE="${BASE:-/tmp/opencode/i2p-podman-tunnel-poc}"
I2PD_IMAGE="${I2PD_IMAGE:-docker.io/purplei2p/i2pd:latest}"
PORT_BASE=17600
I2PER_PORT=39000
SUBNET="10.89.88.0/24"
NET_NAME="i2per-poc-net"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --mode) MODE="$2"; shift 2;;
    --window) WINDOW="$2"; shift 2;;
    --net) NET="$2"; shift 2;;
    --count) COUNT="$2"; shift 2;;
    --base) BASE="$2"; shift 2;;
    *) echo "unknown arg: $1" >&2; exit 2;;
  esac
done

log() { printf '[poc] %s\n' "$*"; }
die() { printf '[poc] ERROR: %s\n' "$*" >&2; exit 1; }

need() { command -v "$1" >/dev/null 2>&1 || die "missing command: $1"; }

cleanup() {
  local rc=$?
  log "cleanup (rc=$rc)"
  for i in $(seq 1 "$COUNT"); do podman rm -f "i2pd$i" >/dev/null 2>&1 || true; done
  for i in $(seq 1 "$COUNT"); do podman rm -f "i2per$i" >/dev/null 2>&1 || true; done
  if [[ -n "${I2PER_PID:-}" ]]; then kill "$I2PER_PID" >/dev/null 2>&1 || true; fi
  if [[ "$NET" == "bridge" ]]; then podman network rm -f "$NET_NAME" >/dev/null 2>&1 || true; fi
  exit "$rc"
}
trap cleanup EXIT

need podman
need python3

podman unshare rm -rf "$BASE" 2>/dev/null || rm -rf "$BASE" 2>/dev/null || true
mkdir -p "$BASE"

start_i2pd_nodes() {
  local ip
  if [[ "$NET" == "bridge" ]]; then
    podman network rm -f "$NET_NAME" >/dev/null 2>&1 || true
    podman network create --subnet "$SUBNET" "$NET_NAME" >/dev/null
    log "created bridge network $NET_NAME ($SUBNET)"
  fi

  # pass 1: generate identities/router.infos
  for i in $(seq 1 "$COUNT"); do
    local port=$((PORT_BASE + i))
    local dir="$BASE/i2pd$i"
    mkdir -p "$dir"
    if [[ "$NET" == "bridge" ]]; then ip="10.89.88.1$i"; else ip="127.0.0.1"; fi
    cat > "$dir/i2pd.conf" <<EOF
log = stdout
loglevel = info
datadir = /var/lib/i2pd
port = $port
host = $ip
ipv4 = true
ipv6 = false
netid = 2
reservedrange = false
floodfill = true
bandwidth = X
share = 100
notransit = false
ntcp2.enabled = true
ntcp2.port = $port
ntcp2.published = true
ssu2.enabled = false
http.enabled = false
httpproxy.enabled = false
socksproxy.enabled = false
sam.enabled = false
bob.enabled = false
i2cp.enabled = false
i2pcontrol.enabled = false
upnp.enabled = false
reseed.verify = false
EOF
    chmod -R 777 "$dir" 2>/dev/null || podman unshare chmod -R 777 "$dir" 2>/dev/null || true
    local net_args=("--network=host")
    if [[ "$NET" == "bridge" ]]; then net_args=("--network=$NET_NAME" "--ip=$ip"); fi
    podman run -d --name "i2pd$i" "${net_args[@]}" \
      --entrypoint /usr/local/bin/i2pd \
      -v "$dir:/var/lib/i2pd:Z" \
      "$I2PD_IMAGE" \
      --datadir=/var/lib/i2pd --conf=/var/lib/i2pd/i2pd.conf >/dev/null
    log "started i2pd$i (ip=$ip port=$port)"
  done

  # wait for router.info (created early)
  for i in $(seq 1 "$COUNT"); do
    local dir="$BASE/i2pd$i"
    for _ in $(seq 1 60); do
      [[ -f "$dir/router.info" ]] && break
      sleep 1
    done
    [[ -f "$dir/router.info" ]] || die "i2pd$i did not create router.info"
    log "i2pd$i router.info ready"
  done

  # wait for actual NTCP2 listen (i2pd may retry reseed for minutes before binding)
  local deadline=$(( $(date +%s) + 300 ))
  local pending=""
  for i in $(seq 1 "$COUNT"); do pending="$pending $i"; done
  while [[ -n "${pending// }" ]]; do
    local still=""
    for i in $pending; do
      local port=$((PORT_BASE + i))
      if podman logs "i2pd$i" 2>&1 | grep -q "Start listening .*${port}"; then
        log "i2pd$i listening on $port"
      else
        still="$still $i"
      fi
    done
    pending="$still"
    [[ -z "${pending// }" ]] && break
    [[ $(date +%s) -lt $deadline ]] || { for i in $pending; do podman logs "i2pd$i" 2>&1 | tail -10; done; die "i2pd nodes did not start listening: $pending"; }
    sleep 2
  done

  # pass 2: cross-seed netDb and restart
  for i in $(seq 1 "$COUNT"); do podman rm -f "i2pd$i" >/dev/null; done
  for i in $(seq 1 "$COUNT"); do
    local dir="$BASE/i2pd$i"
    for j in $(seq 1 "$COUNT"); do
      [[ "$i" == "$j" ]] && continue
      podman unshare cp "$BASE/i2pd$j/router.info" "$dir/netDb/routerInfo-seed$j.dat"
    done
    podman unshare chmod -R 777 "$dir/netDb" 2>/dev/null || true
  done
  for i in $(seq 1 "$COUNT"); do
    local port=$((PORT_BASE + i))
    local dir="$BASE/i2pd$i"
    if [[ "$NET" == "bridge" ]]; then ip="10.89.88.1$i"; else ip="127.0.0.1"; fi
    local net_args=("--network=host")
    if [[ "$NET" == "bridge" ]]; then net_args=("--network=$NET_NAME" "--ip=$ip"); fi
    podman run -d --name "i2pd$i" "${net_args[@]}" \
      --entrypoint /usr/local/bin/i2pd \
      -v "$dir:/var/lib/i2pd:Z" \
      "$I2PD_IMAGE" \
      --datadir=/var/lib/i2pd --conf=/var/lib/i2pd/i2pd.conf >/dev/null
    log "restarted i2pd$i with cross-seeded netDb"
  done
  local deadline2=$(( $(date +%s) + 300 ))
  local pending2=""
  for i in $(seq 1 "$COUNT"); do pending2="$pending2 $i"; done
  while [[ -n "${pending2// }" ]]; do
    local still=""
    for i in $pending2; do
      local port=$((PORT_BASE + i))
      if podman logs "i2pd$i" 2>&1 | grep -q "Start listening .*${port}"; then
        log "i2pd$i listening on $port (after restart)"
      else
        still="$still $i"
      fi
    done
    pending2="$still"
    [[ -z "${pending2// }" ]] && break
    [[ $(date +%s) -lt $deadline2 ]] || { for i in $pending2; do podman logs "i2pd$i" 2>&1 | tail -10; done; die "i2pd nodes did not start listening after restart: $pending2"; }
    sleep 2
  done
  for i in $(seq 1 "$COUNT"); do
    local loaded
    loaded=$(podman logs "i2pd$i" 2>&1 | grep -E "routers loaded" | tail -1 || true)
    log "i2pd$i: ${loaded:-no netdb line yet}"
  done
}

run_mixed() {
  start_i2pd_nodes
  log "starting i2per (host) against $COUNT i2pd nodes"
  local pa=""
  for d in "$ROOT"/_build/default/lib/*/ebin; do pa="$pa -pa $d"; done

  cat > "$BASE/run_mixed.escript" <<ES
#!/usr/bin/env escript
%%! -noshell ${pa}
main([Base, NStr, WindowStr]) ->
    N = list_to_integer(NStr),
    Window = list_to_integer(WindowStr),
    Dirs = [filename:join([Base, "i2pd" ++ integer_to_list(I)]) || I <- lists:seq(1, N)],
    RIs = [read_ri(D) || D <- Dirs],
    io:format("loaded ~p i2pd routerinfos~n", [length(RIs)]),
    ok = boot_i2per(Base),
    Now = erlang:system_time(millisecond),
    lists:foreach(fun(RI) ->
        R = i2p_netdb_srv:store(RI, Now),
        io:format("store -> ~p~n", [R])
    end, RIs),
    io:format("netdb count=~p~n", [i2p_netdb_srv:count()]),
    catch i2p_peer:topup(),
    catch i2p_peer:discover(),
    wait_peers(30000),
    Deadline = erlang:monotonic_time(second) + Window,
    poll(Deadline).

read_ri(Dir) ->
    {ok, Bin} = file:read_file(filename:join(Dir, "router.info")),
    {ok, RI} = i2p_router_info:decode(Bin),
    RI.

boot_i2per(Base) ->
    Dir = filename:join(Base, "i2per-data"),
    ok = filelib:ensure_dir(filename:join(Dir, "identity")),
    _ = application:load(i2per),
    ok = application:set_env(i2per, data_dir, Dir),
    ok = application:set_env(i2per, seeds, []),
    ok = application:set_env(i2per, host, <<"127.0.0.1">>),
    ok = application:set_env(i2per, listen_host, <<"127.0.0.1">>),
    ok = application:set_env(i2per, port, 39000),
    ok = application:set_env(i2per, live_network, true),
    ok = application:set_env(i2per, allow_private_host, true),
    ok = application:set_env(i2per, ntcp2_published, true),
    ok = application:set_env(i2per, ssu2, no_udp),
    ok = application:set_env(i2per, upnp, false),
    ok = application:set_env(i2per, reseed, #{enabled => false}),
    ok = application:set_env(i2per, log_level, info),
    ok = application:set_env(i2per, transit_max_tunnels, 100),
    ok = application:set_env(i2per, tunnel_pool, #{outbound => 2, inbound => 2, exploratory => 2}),
    {ok, _} = application:ensure_all_started(i2per),
    io:format("i2per started~n", []),
    ok.

wait_peers(Timeout) ->
    Deadline = erlang:monotonic_time(millisecond) + Timeout,
    wait_peers_loop(Deadline).
wait_peers_loop(Deadline) ->
    S = i2p_peer:status(),
    Out = maps:get(outbound, S, 0),
    io:format("peers outbound=~p~n", [Out]),
    case Out >= 1 orelse erlang:monotonic_time(millisecond) > Deadline of
        true -> ok;
        false -> timer:sleep(2000), wait_peers_loop(Deadline)
    end.

poll(Deadline) ->
    catch i2p_peer:topup(),
    i2p_tunnel_srv ! pool_tick,
    St = i2p_tunnel_srv:status(),
    Peer = i2p_peer:status(),
    BuiltIn = maps:get(tunnels_built_inbound, St, 0),
    BuiltOut = maps:get(tunnels_built_outbound, St, 0),
    PendingOut = map_size(maps:get(pending_outbound, St, #{})),
    PendingIn = map_size(maps:get(pending_inbound, St, #{})),
    OutPeers = maps:get(outbound, Peer, 0),
    io:format("status peers_out=~p built_in=~p built_out=~p pending_in=~p pending_out=~p transit=~p~n",
              [OutPeers, BuiltIn, BuiltOut, PendingIn, PendingOut, maps:get(transit, St, 0)]),
    Done = (BuiltIn > 0 andalso BuiltOut > 0),
    Expired = erlang:monotonic_time(second) > Deadline,
    case {Done, Expired} of
        {true, _} ->
            io:format("RESULT=pass~n"),
            halt(0);
        {false, true} ->
            io:format("RESULT=timeout~n"),
            io:format("FINAL peer=~p~n", [Peer]),
            io:format("FINAL tunnels=~p~n", [St]),
            halt(1);
        _ ->
            timer:sleep(5000),
            poll(Deadline)
    end.
ES
  # shellcheck disable=SC2086
  (cd "$ROOT" && escript "$BASE/run_mixed.escript" "$BASE" "$COUNT" "$WINDOW")
}

run_i2pd_only() {
  start_i2pd_nodes
  log "pure i2pd mode: nodes started and cross-seeded. Watching for 30s..."
  sleep 30
  for i in $(seq 1 "$COUNT"); do
    echo "== i2pd$i tunnel/session lines =="
    podman logs "i2pd$i" 2>&1 | grep -iE "tunnel|session|connected|built|routers loaded" | tail -20 || true
  done
  log "pure-i2pd setup is up. For tunnel-build evidence, inspect i2pd logs/console over a longer window."
}

run_i2per_only() {
  log "pure i2per mode: starting $COUNT i2per processes (separate BEAM nodes)"
  local pa=""
  for d in "$ROOT"/_build/default/lib/*/ebin; do pa="$pa -pa $d"; done

  # Start N i2per nodes as separate processes, each with its own port/data dir.
  # Each node boots the full app; we then cross-seed RouterInfos via rpc.
  for i in $(seq 1 "$COUNT"); do
    local port=$((39000 + i))
    local dir="$BASE/i2per$i"
    mkdir -p "$dir"
    cat > "$BASE/i2per$i.sys.config" <<EOF
[
 {i2per, [
  {data_dir, "$dir"},
  {seeds, []},
  {host, <<"127.0.0.1">>},
  {listen_host, <<"127.0.0.1">>},
  {port, $port},
  {live_network, true},
  {allow_private_host, true},
  {ntcp2_published, true},
  {ssu2, no_udp},
  {upnp, false},
  {reseed, #{enabled => false}},
  {log_level, info},
  {tunnel_pool, #{outbound => 2, inbound => 2, exploratory => 2}}
 ]},
 {kernel, [{logger_level, notice}]}
].
EOF
    # shellcheck disable=SC2086
    erl -noshell -name "i2per$i@127.0.0.1" -setcookie i2perpoc $pa \
      -config "$BASE/i2per$i.sys" \
      -eval "application:ensure_all_started(i2per), receive stop -> ok end." \
      >"$BASE/i2per$i.log" 2>&1 &
    echo $! > "$BASE/i2per$i.pid"
    log "started i2per$i pid=$(cat "$BASE/i2per$i.pid") port=$port"
  done

  sleep 15
  log "collecting router infos and cross-seeding"
  # collect RIs
  for i in $(seq 1 "$COUNT"); do
    local port=$((39000 + i))
    # shellcheck disable=SC2086
    erl -noshell -name "ctl$i@127.0.0.1" -setcookie i2perpoc $pa \
      -eval "RI = rpc:call('i2per$i@127.0.0.1', i2p_peer, router_hash, []), io:format(\"hash=~p~n\",[RI]), halt()." \
      >>"$BASE/control.log" 2>&1 || true
  done

  # Cross-seed via a controller escript that rpc's into each node.
  cat > "$BASE/seed_i2per.escript" <<ES
#!/usr/bin/env escript
%%! -noshell ${pa}
main([NStr]) ->
    N = list_to_integer(NStr),
    Nodes = [list_to_atom("i2per" ++ integer_to_list(I) ++ "@127.0.0.1") || I <- lists:seq(1,N)],
    %% wait for nodes
    lists:foreach(fun(Node) -> wait_node(Node, 30) end, Nodes),
    RIs = [{Node, get_ri(Node)} || Node <- Nodes],
    io:format("collected ~p RIs~n", [length(RIs)]),
    lists:foreach(fun({Node, _}) ->
        lists:foreach(fun({Other, RI}) ->
            case Other =:= Node of
                true -> ok;
                false ->
                    R = rpc:call(Node, i2p_netdb_srv, store, [RI, erlang:system_time(millisecond)]),
                    io:format("~p <- ~p = ~p~n", [Node, Other, R])
            end
        end, RIs)
    end, Nodes),
    timer:sleep(2000),
    lists:foreach(fun(Node) -> rpc:call(Node, i2p_peer, topup, []) end, Nodes),
    poll(Nodes, erlang:monotonic_time(second) + 120).

wait_node(Node, 0) -> io:format("node not up: ~p~n", [Node]);
wait_node(Node, N) ->
    case net_adm:ping(Node) of
        pong -> io:format("node up: ~p~n", [Node]);
        pang -> timer:sleep(1000), wait_node(Node, N-1)
    end.

get_ri(Node) ->
    %% get our own RI from netdb/peer local state
    Hash = rpc:call(Node, i2p_peer, router_hash, []),
    {ok, RI} = rpc:call(Node, i2p_netdb_srv, find, [Hash]),
    RI.

poll(Nodes, Deadline) ->
    Results = [{Node,
        begin
            St = rpc:call(Node, i2p_tunnel_srv, status, []),
            P = rpc:call(Node, i2p_peer, status, []),
            {maps:get(tunnels_built_inbound, St, 0),
             maps:get(tunnels_built_outbound, St, 0),
             maps:get(outbound, P, 0)}
        end} || Node <- Nodes],
    io:format("status ~p~n", [Results]),
    AllDone = lists:all(fun({_,{In,Out,_}}) -> In > 0 andalso Out > 0 end, Results),
    case {AllDone, erlang:monotonic_time(second) > Deadline} of
        {true, _} -> io:format("RESULT=pass~n"), halt(0);
        {false, true} -> io:format("RESULT=timeout~n"), halt(1);
        _ -> lists:foreach(fun(Node) -> rpc:call(Node, i2p_tunnel_srv, pool_tick, [], 1000) catch _:_ -> ok end, Nodes),
             timer:sleep(5000), poll(Nodes, Deadline)
    end.
ES
  # shellcheck disable=SC2086
  (cd "$ROOT" && erl -noshell -name pocctl@127.0.0.1 -setcookie i2perpoc $pa -eval "escript:script(\"$BASE/seed_i2per.escript\", [\"$COUNT\"]), init:stop()." )
}

case "$MODE" in
  mixed) run_mixed;;
  i2pd) run_i2pd_only;;
  i2per) run_i2per_only;;
  *) die "unknown mode: $MODE";;
esac
