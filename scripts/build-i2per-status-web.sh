#!/usr/bin/env bash
# Build the i2per_status Svelte app into apps/i2per_status/web/dist.
#
#   scripts/build-i2per-status-web.sh
#
# Called as a rebar3 compile pre_hook of apps/i2per_status (see that
# rebar.config), so a compiled tree always has the page the listener serves at
# `/`. Without it the Erlang side compiles and the status page answers 404 from
# a checkout that was never built by hand -- a failure that reads as a missing
# route rather than a missing build.
#
# **A missing pnpm or node skips; a failing pnpm fails.** The OTP-compat job in
# `.github/workflows/gate.yml` compiles the tree with setup-beam and no devenv,
# so it has no pnpm; the Erlang tree must stay compilable without a Node
# toolchain. The same rule as scripts/build-i2per-tun-nif.sh, for the same
# reason: a toolchain that is absent is not a broken build, but a build that
# runs and fails is.
set -euo pipefail

cd "$(dirname "$0")/.."

WEB=apps/i2per_status/web

if ! command -v pnpm >/dev/null 2>&1 || ! command -v node >/dev/null 2>&1; then
    echo "build-i2per-status-web.sh: pnpm/node not on PATH — skipping the status page (Erlang-only compiles stay green; serving / needs a Node build)"
    exit 0
fi

cd "$WEB"

# `--frozen-lockfile` so a compile cannot silently rewrite the dependency set.
# `--prefer-offline` because a compile should not wait on the registry when the
# store already holds the pinned versions. Node modules are left alone unless
# they are missing or older than the lockfile, which is pnpm's own marker for
# "this install matches this lockfile".
if [ ! -d node_modules ] || [ pnpm-lock.yaml -nt node_modules/.modules.yaml ]; then
    pnpm install --frozen-lockfile --prefer-offline
fi

# Skip the rebuild when the output is newer than every input. rebar3 runs this
# hook on every compile, and a Vite build on every compile would put a second,
# changing cost in front of the fast Erlang loop; the check keeps that cost
# where the sources actually changed or the app was never built.
if [ -f dist/index.html ] &&
    [ -z "$(
        find \
            src public index.html package.json pnpm-lock.yaml pnpm-workspace.yaml \
            svelte.config.js vite.config.js jsconfig.json \
            -newer dist/index.html -print -quit 2>/dev/null
    )" ]; then
    echo "build-i2per-status-web.sh: dist is up to date"
    exit 0
fi

pnpm build

if [ ! -f dist/index.html ]; then
    echo "build-i2per-status-web.sh: pnpm build produced no dist/index.html" >&2
    exit 1
fi
