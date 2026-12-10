#!/usr/bin/env bash
# Run the privileged TUN datapath suite in a throwaway user+network namespace.
#
#   scripts/tun-privileged.sh
#
# The suite opens a real `/dev/net/tun` and claims an interface, which needs
# CAP_NET_ADMIN. A user namespace grants that capability over a network
# namespace created with it, so the tests run as the invoking user, in a
# private network namespace: no root, no sudo, no host interfaces touched and
# nothing to clean up afterwards.
#
# Ubuntu 24.04 restricts unprivileged user namespaces through AppArmor
# (`kernel.apparmor_restrict_unprivileged_userns`). When that is what refuses
# the namespace and passwordless sudo is available -- CI runners have both --
# the restriction is lifted for this run rather than falling back to running
# the tests as root, which would leave root-owned build artifacts behind.
#
# Part of `just test`; run it alone while working on the TUN device layer.
set -euo pipefail

cd "$(dirname "$0")/.."

SUITE=apps/i2per_tun/test/i2per_tun_datapath_SUITE
NODE=i2per_tunct

# The probe is the whole check: if this fails, the real run would too.
if ! unshare -Urn true 2>/dev/null; then
    if sudo -n true 2>/dev/null; then
        sudo -n sysctl -w kernel.apparmor_restrict_unprivileged_userns=0 >/dev/null 2>&1 || true
    fi
fi

if ! unshare -Urn true 2>/dev/null; then
    echo "tun-privileged: cannot create a user+net namespace (unshare -Urn)." >&2
    echo "  Needs unprivileged user namespaces, or passwordless sudo to lift" >&2
    echo "  kernel.apparmor_restrict_unprivileged_userns." >&2
    exit 1
fi

exec unshare -Urn -- env I2PER_TUN_PRIVILEGED=1 rebar3 ct --suite="$SUITE" --sname "$NODE"
