#!/bin/sh
# Run the ramp's end-to-end test on a bitcoind: Bitcoin's own script
# interpreter, mempool and wallet in place of the chain in memory.
#
# With PAVE_BITCOIND_URL set, it uses that node (and PAVE_BITCOIND_AUTH or
# PAVE_BITCOIND_COOKIE). Otherwise it starts a throwaway regtest node in a
# temporary directory and stops it after. It needs bitcoind and bitcoin-cli
# on the PATH, or BITCOIND and BITCOIN_CLI set to them.
#
#   ramp/regtest.sh                 # a throwaway node
#   ramp/regtest.sh --nocapture     # extra arguments go to the test binary
set -eu
cd "$(dirname "$0")/.."

if [ -z "${PAVE_BITCOIND_URL:-}" ]; then
    bitcoind=${BITCOIND:-bitcoind}
    cli=${BITCOIN_CLI:-bitcoin-cli}
    port=${PAVE_REGTEST_PORT:-18443}
    dir=$(mktemp -d "${TMPDIR:-/tmp}/pave-regtest.XXXXXX")
    args="-regtest -datadir=$dir -rpcport=$port -rpcuser=pave -rpcpassword=pave"
    # shellcheck disable=SC2086
    "$bitcoind" $args -daemon -server -listen=0 -fallbackfee=0.0002
    # shellcheck disable=SC2086
    trap '"$cli" $args stop >/dev/null 2>&1 || true; sleep 1; rm -rf "$dir"' EXIT
    # shellcheck disable=SC2086
    "$cli" $args -rpcwait -rpcwaittimeout=60 getblockcount >/dev/null
    "$cli" $args -version | head -1
    export PAVE_BITCOIND_URL="http://127.0.0.1:$port" PAVE_BITCOIND_AUTH="pave:pave"
fi

# One test at a time: they share the node, its faucet and its blocks.
CARGO_INCREMENTAL=0 cargo test -p pave-ramp --test bitcoind -- --ignored --test-threads=1 "$@"
