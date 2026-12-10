import { describe, expect, it } from "vite-plus/test";
import { splitPeers } from "./peers.js";

/** @param {number} n */
const hash = (n) => String(n).padStart(44, "A");

describe("splitPeers", () => {
  it("counts only connected peers, so the list matches the connected count", () => {
    const detail = {
      [hash(1)]: { status: "connected" },
      [hash(2)]: { status: "connected" },
      [hash(3)]: { status: "connecting" },
    };

    const { connected, others } = splitPeers(detail);

    expect(connected.map(([h]) => h)).toEqual([hash(1), hash(2)]);
    expect(others.map(([h]) => h)).toEqual([hash(3)]);
  });

  it("keeps every non-connected state out of the connected list", () => {
    const detail = {
      [hash(1)]: { status: "connecting" },
      [hash(2)]: { status: "backoff" },
    };

    const { connected, others } = splitPeers(detail);

    expect(connected).toEqual([]);
    expect(others).toHaveLength(2);
  });

  it("tolerates a missing directory, which is what an offline snapshot has", () => {
    expect(splitPeers(undefined)).toEqual({ connected: [], others: [] });
  });
});
