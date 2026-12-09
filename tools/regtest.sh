#!/usr/bin/env bash
# Regtest end-to-end check against Bitcoin Core (SPEC.md 6.5, 10).
#
# Funds a fresh vault, spends it with the given tool, then lets Bitcoin Core judge:
#   - testmempoolaccept: standardness and policy (relay rules);
#   - mining the spend: consensus;
#   - a spend with the payment lowered by 1 sat must be rejected.
#
#   - a spend pointed at an output that is not the vault must be refused by the core.
#
# PQSB_TOOL is the spend command: the C tool, or the whole worker stack.
#   BITCOIN_BIN=/path/to/bitcoin/bin PQSB_TOOL=build/release/pqsb_tool tools/regtest.sh [level]
#   BITCOIN_BIN=... PQSB_WASM=build/wasm/pqsb.mjs PQSB_WEBGPU_NODE=<dir with webgpu> \
#     PQSB_TOOL="node --experimental-strip-types --no-warnings tools/worker_tool.ts" tools/regtest.sh [level]
set -euo pipefail

BIN="${BITCOIN_BIN:?set BITCOIN_BIN to the Bitcoin Core bin directory}"
read -r -a TOOL <<<"${PQSB_TOOL:?set PQSB_TOOL to the spend tool command}"
LEVEL="${1:-64}"
FUND_SATS=100000
PAY_SATS=98000

DIR="$(mktemp -d)"
CLI=("$BIN/bitcoin-cli" -regtest -datadir="$DIR" -rpcwait)

cleanup() {
  "${CLI[@]}" stop >/dev/null 2>&1 || true
  sleep 1
  rm -rf "$DIR"
}
trap cleanup EXIT

json() {
  python3 -c "import json,sys; d=json.load(sys.stdin); print($1)"
}

"$BIN/bitcoind" -regtest -datadir="$DIR" -daemon -txindex=1 -fallbackfee=0.0001 -listen=0 >/dev/null
for _ in $(seq 1 100); do
  [[ -f "$DIR/regtest/.cookie" ]] && break
  sleep 0.2
done
"${CLI[@]}" createwallet w >/dev/null
MINER="$("${CLI[@]}" getnewaddress)"
"${CLI[@]}" generatetoaddress 101 "$MINER" >/dev/null

# Test-only vault key, random per run.
IKM="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
LOCK="$("${TOOL[@]}" lock "$IKM" "$LEVEL")"
SPK="$(awk '/^spk /{print $2}' <<<"$LOCK")"
DESC="$("${CLI[@]}" getdescriptorinfo "raw($SPK)" | json 'd["descriptor"]')"
ADDR="$("${CLI[@]}" deriveaddresses "$DESC" | json 'd[0]')"

FUND="$("${CLI[@]}" sendtoaddress "$ADDR" "$(python3 -c "print(f'{$FUND_SATS/1e8:.8f}')")")"
"${CLI[@]}" generatetoaddress 1 "$MINER" >/dev/null
VOUT="$("${CLI[@]}" getrawtransaction "$FUND" 1 | json "[o['n'] for o in d['vout'] if o['scriptPubKey']['hex']=='$SPK'][0]")"
DEST_SPK="$("${CLI[@]}" getaddressinfo "$MINER" | json 'd["scriptPubKey"]')"

START=$(date +%s)
FUND_HEX="$("${CLI[@]}" getrawtransaction "$FUND")"
MAX_FEE=$(( FUND_SATS - PAY_SATS ))

# The core reads the outpoint from the funding transaction itself. Pointing it
# at the wallet's change output, with a sane fee, must fail as "not this vault" (-11).
OTHER=$(( VOUT ^ 1 ))
OTHER_SATS="$("${CLI[@]}" getrawtransaction "$FUND" 1 | json "round(d['vout'][$OTHER]['value'] * 1e8)")"
REFUSED="$("${TOOL[@]}" spend "$IKM" "$LEVEL" "$FUND_HEX" "$OTHER" "$DEST_SPK" "$(( OTHER_SATS - MAX_FEE ))" "$MAX_FEE" 2>&1 || true)"
[[ "$REFUSED" == *"(-11)"* || "$REFUSED" == *"(FUNDING)"* ]] || { echo "FAIL: wrong funding output not refused as expected: $REFUSED"; exit 1; }
echo "wrong funding output: refused"

SPEND="$("${TOOL[@]}" spend "$IKM" "$LEVEL" "$FUND_HEX" "$VOUT" "$DEST_SPK" "$PAY_SATS" "$MAX_FEE")"
BACKEND="$(awk '/^backend /{print $2}' <<<"$SPEND")"
TX="$(awk '/^tx /{print $2}' <<<"$SPEND")"
TXID="$(awk '/^txid /{print $2}' <<<"$SPEND")"
TRIES="$(awk '/^tries /{print $2}' <<<"$SPEND")"
WEIGHT="$(awk '/^weight /{print $2}' <<<"$SPEND")"
echo "level $LEVEL: vault $ADDR, $TRIES tries, $(( $(date +%s) - START )) s, backend ${BACKEND:-c}"

# Our weight must be the weight Bitcoin Core computes for the same bytes.
CORE_WEIGHT="$("${CLI[@]}" decoderawtransaction "$TX" | json 'd["weight"]')"
[[ "$CORE_WEIGHT" == "$WEIGHT" ]] || { echo "FAIL: weight $WEIGHT, Bitcoin Core says $CORE_WEIGHT"; exit 1; }
echo "weight $WEIGHT: matches Bitcoin Core"

# Negative: payment lowered by 1 sat (little-endian amount patched in the raw tx).
GOOD_AMOUNT="$(python3 -c "print(($PAY_SATS).to_bytes(8,'little').hex())")"
BAD_AMOUNT="$(python3 -c "print(($PAY_SATS-1).to_bytes(8,'little').hex())")"
BAD_TX="${TX/$GOOD_AMOUNT/$BAD_AMOUNT}"
[[ "$BAD_TX" != "$TX" ]] || { echo "FAIL: could not patch the amount"; exit 1; }
BAD="$("${CLI[@]}" testmempoolaccept "[\"$BAD_TX\"]")"
[[ "$(json 'd[0]["allowed"]' <<<"$BAD")" == "False" ]] || { echo "FAIL: tampered spend accepted"; exit 1; }
echo "tampered (-1 sat): rejected, $(json 'd[0]["reject-reason"]' <<<"$BAD")"

ACCEPT="$("${CLI[@]}" testmempoolaccept "[\"$TX\"]")"
if [[ "$(json 'd[0]["allowed"]' <<<"$ACCEPT")" != "True" ]]; then
  echo "FAIL: testmempoolaccept: $ACCEPT"
  exit 1
fi
echo "testmempoolaccept: allowed, vsize $(json 'd[0]["vsize"]' <<<"$ACCEPT"), txid matches: $([[ "$(json 'd[0]["txid"]' <<<"$ACCEPT")" == "$TXID" ]] && echo yes || echo NO)"
[[ "$(json 'd[0]["txid"]' <<<"$ACCEPT")" == "$TXID" ]] || exit 1

"${CLI[@]}" sendrawtransaction "$TX" >/dev/null
"${CLI[@]}" generatetoaddress 1 "$MINER" >/dev/null
CONF="$("${CLI[@]}" getrawtransaction "$TXID" 1 | json 'd.get("confirmations", 0)')"
[[ "$CONF" -ge 1 ]] || { echo "FAIL: spend not mined"; exit 1; }
echo "mined: $CONF confirmation(s). PASS"
