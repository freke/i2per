<script>
  import { onMount, onDestroy } from 'svelte'
  import { splitPeers } from './lib/peers.js'

  let status = $state(null)
  let error = $state(null)
  let connected = $state(false)

  let source

  onMount(() => {
    source = new EventSource('/api/events')
    source.onopen = () => {
      connected = true
      error = null
    }
    source.onmessage = (event) => {
      try {
        status = JSON.parse(event.data)
        error = null
      } catch (e) {
        error = 'bad event payload'
      }
    }
    source.onerror = () => {
      connected = false
      error = 'disconnected; reconnecting…'
    }
  })

  onDestroy(() => {
    source?.close()
  })

  const online = $derived(status?.online === true)
  const peers = $derived(splitPeers(status?.peers?.detail))
</script>

<main>
  <h1>i2per status</h1>
  <p class="conn">{connected ? 'live' : 'connecting…'}</p>

  {#if error && !status}
    <p class="error">Failed to reach status service: {error}</p>
  {:else if !status}
    <p>Loading…</p>
  {:else if !online}
    <p class="offline"><strong>router offline</strong></p>
  {:else}
    {#if status.network_phase === 'starting'}
      <p class="building">
        <strong>joining the I2P network…</strong> no routers known yet. This is normal - it
        can take a minute; nothing is wrong.
      </p>
    {:else if status.network_phase === 'building'}
      <p class="building">
        <strong>building tunnels…</strong> the network is not reachable yet. This is normal -
        give it a few more minutes; nothing is wrong.
      </p>
    {/if}
    <p>identity: <code>{status.identity ?? '-'}</code></p>
    {#if peers.connected.length}
      <p>connected peers ({peers.connected.length}):</p>
      <ul class="peers">
        {#each peers.connected as [hash]}
          <li><code>{hash}</code></li>
        {/each}
      </ul>
    {:else}
      <p class="hint">no peers connected yet</p>
    {/if}
    {#if (status.tunnels?.outbound ?? 0) + (status.tunnels?.inbound ?? 0) + (status.tunnels?.transit ?? 0) === 0}
      <p class="reason">tunnels: no demand configured (set tunnel_pool or open a SAM session)</p>
    {/if}
    {#if status.config?.live_network !== true}
      <p class="reason">live: live_network=false, reseed disabled</p>
    {/if}
    {#if status.config?.ssu2 === 'no_udp' || status.config?.ssu2 == null}
      <p class="reason">ssu2: disabled by ssu2=no_udp</p>
    {/if}
    {#if peers.others.length}
      <p class="hint">
        not connected:
        {#each peers.others as [hash, peer], i}{i ? ', ' : ''}<code>{hash}</code>
          ({peer.status ?? 'unknown'}){/each}
      </p>
    {/if}
{#if status.transports}
    <h2>protocols</h2>
    <table>
      <thead><tr><th>transport</th><th>protocol</th><th>state</th><th>address</th><th>active</th><th>limit</th></tr></thead>
      <tbody>
        {#each Object.entries(status.transports) as [name, t]}
          <tr>
            <td>{name.toUpperCase()}</td>
            <td>{t.protocol}</td>
            <td>
              {t.serving ? 'serving' : (t.configured ? 'configured, not serving' : 'disabled')}
              {name === 'ssu2' && t.preferred ? ' (dials first)' : ''}
              {name === 'ssu2' && t.reachability ? ` — reachability: ${t.reachability}` : ''}
            </td>
            <td>{t.host ?? '-'}:{t.port ?? '-'}</td>
            <td>{t.active ?? 'n/a'}</td>
            <td>{t.limit ?? 'n/a'}</td>
          </tr>
        {/each}
      </tbody>
    </table>
  {/if}
    <table>
      <thead><tr><th>metric</th><th>value</th></tr></thead>
      <tbody>
        <tr><td>peers connected</td><td>{peers.connected.length}</td></tr>
        <tr><td>tunnels outbound</td><td>{status.tunnels?.outbound ?? 'n/a'}</td></tr>
        <tr><td>tunnels inbound</td><td>{status.tunnels?.inbound ?? 'n/a'}</td></tr>
        <tr><td>transit tunnels</td><td>{status.tunnels?.transit ?? 'n/a'}</td></tr>
        <tr><td>tunnels created</td><td>{status.counters ? ((status.counters.tunnels_built_inbound ?? 0) + (status.counters.tunnels_built_outbound ?? 0)) : 'n/a'}</td></tr>
        <tr><td>netdb router infos</td><td>{status.netdb?.ri ?? 'n/a'}</td></tr>
        <tr><td>netdb leasesets</td><td>{status.netdb?.ls ?? 'n/a'}</td></tr>
        <tr><td>SAM sessions</td><td>{status.sessions ?? 'n/a'}</td></tr>
        <tr><td>SSU2 dials UDP first</td><td>{status.ssu2_preferred ? 'yes' : 'no'}</td></tr>
        <tr><td>SSU2 sessions</td><td>{status.ssu2?.sessions ?? 'n/a'}</td></tr>
        <tr><td>SSU2 RTT (ms)</td><td>{status.ssu2?.rtt_ms ?? 'n/a'}</td></tr>
        <tr><td>SSU2 cwnd (bytes)</td><td>{status.ssu2?.cwnd ?? 'n/a'}</td></tr>
        <tr><td>reachability</td><td>{status.last_reachability ?? 'n/a'}</td></tr>
        <tr><td>network phase</td><td>{status.network_phase ?? 'n/a'}</td></tr>
      </tbody>
    </table>
  {/if}
</main>

<style>
  main {
    max-width: 720px;
    margin: 0 auto;
    padding: 2rem;
  }
  h1 {
    margin-bottom: 1rem;
  }
  .conn {
    font-size: 0.85rem;
    color: var(--muted);
    margin-bottom: 1rem;
  }
  table {
    border-collapse: collapse;
    width: 100%;
  }
  th,
  td {
    border: 1px solid var(--border);
    padding: 0.5rem;
    text-align: left;
  }
  th {
    background: var(--head-bg);
  }
  .error,
  .offline {
    color: var(--error);
  }
  .building {
    border: 1px solid var(--border);
    padding: 0.5rem;
    margin-bottom: 1rem;
  }
  .hint {
    color: var(--muted);
    font-style: italic;
  }
  .peers {
    list-style: none;
    padding: 0;
    margin: 0 0 1rem;
  }
  .peers li {
    margin: 0.25rem 0;
  }
</style>