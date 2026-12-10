/**
 * Sort the router's peer directory into the peers that are connected right now
 * and everything else.
 *
 * `status.peers.detail` is `i2p_peer:status/0`: every peer the router knows
 * about, whatever state it is in (`connecting`, `connected`, `backoff`).
 * `status.peers.connected` counts only the connected ones, so a page that
 * renders every entry under a "connected peers" heading shows more hashes than
 * the count beside it. Both lists here come from the same field the count does,
 * so they cannot disagree.
 *
 * @param {Record<string, {status?: string}> | undefined | null} detail
 * @returns {{connected: Array<[string, {status?: string}]>, others: Array<[string, {status?: string}]>}}
 */
export function splitPeers(detail) {
  /** @type {Array<[string, {status?: string}]>} */
  const connected = [];
  /** @type {Array<[string, {status?: string}]>} */
  const others = [];

  for (const entry of Object.entries(detail ?? {})) {
    if (entry[1]?.status === "connected") connected.push(entry);
    else others.push(entry);
  }

  return { connected, others };
}
