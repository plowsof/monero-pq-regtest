#!/usr/bin/env bash
# End to end test of the PQ migration proof of concept on a local regtest chain.
# usage: tests/pq_migration/e2e.sh <dir with monerod and pq-wallet-seed>
set -euo pipefail

BIN=$(cd "$1" && pwd)
DATA=$(mktemp -d)
PORT=28881
DELAY=3600
PID=
WPID=
trap '[ -n "$WPID" ] && kill "$WPID" 2>/dev/null; [ -n "$PID" ] && kill "$PID" 2>/dev/null; wait 2>/dev/null; rm -rf "$DATA"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { echo "ok: $*"; }

rpc() {
  local out
  out=$(curl -sf "http://127.0.0.1:$PORT/json_rpc" -H 'Content-Type: application/json' \
    -d "{\"jsonrpc\":\"2.0\",\"id\":0,\"method\":\"$1\",\"params\":$2}") || fail "rpc $1 did not answer"
  if [ "$(jq 'has("error")' <<<"$out")" = true ]; then
    echo "$out" >&2
    fail "rpc $1 returned an error"
  fi
  jq '.result' <<<"$out"
}

start() {
  "$BIN/monerod" --regtest --keep-fakechain --offline --fixed-difficulty 1 --data-dir "$DATA/chain" --non-interactive \
    --rpc-bind-port $PORT --p2p-bind-port $((PORT + 1)) --zmq-rpc-bind-port $((PORT + 2)) --no-igd \
    --pq-migration-delay $DELAY --log-file "$DATA/monerod.log" >"$DATA/stdout.log" 2>&1 &
  PID=$!
  for _ in $(seq 120); do
    curl -sf "http://127.0.0.1:$PORT/get_info" >/dev/null 2>&1 && return 0
    kill -0 "$PID" 2>/dev/null || { tail -20 "$DATA/stdout.log"; fail "monerod exited"; }
    sleep 1
  done
  fail "monerod did not start"
}

stop() {
  kill "$PID"
  wait "$PID" || true
  PID=
}

# 1. without --regtest the daemon refuses to run
if timeout 120 "$BIN/monerod" --offline --non-interactive --data-dir "$DATA/main" --no-igd \
    --rpc-bind-port $((PORT + 10)) --p2p-bind-port $((PORT + 11)) --zmq-rpc-bind-port $((PORT + 12)) \
    >"$DATA/main.log" 2>&1; then
  fail "monerod ran without --regtest"
fi
grep -q "only runs with --regtest" "$DATA/main.log" || { tail -20 "$DATA/main.log"; fail "no regtest-only message"; }
ok "monerod refuses to run without --regtest"

start

# 2. two throwaway wallets: A from a wallet2_electrum_hashed seed (seed path), B a normal wallet2 seed (key paths)
A=$("$BIN/pq-wallet-seed" wallet2_electrum_hashed)
A_SEED=$(sed -n 's/^seed: //p' <<<"$A")
A_ADDR=$(sed -n 's/^address: //p' <<<"$A")
B=$("$BIN/pq-wallet-seed" wallet2_electrum)
B_SPEND=$(sed -n 's/^sk_spend: //p' <<<"$B")
B_VIEW=$(sed -n 's/^sk_view: //p' <<<"$B")
B_ADDR=$(sed -n 's/^address: //p' <<<"$B")
B_SEED=$(sed -n 's/^seed: //p' <<<"$B")
[ -n "$A_SEED" ] && [ -n "$A_ADDR" ] && [ -n "$B_SPEND" ] && [ -n "$B_VIEW" ] || fail "pq-wallet-seed output"

rpc generateblocks "{\"amount_of_blocks\":5,\"wallet_address\":\"$A_ADDR\"}" >/dev/null
rpc generateblocks "{\"amount_of_blocks\":5,\"wallet_address\":\"$B_ADDR\"}" >/dev/null
ok "mined 5 blocks to each wallet"

# 3. seed path: migrated at once
R=$(rpc pq_migrate "{\"path\":\"seed\",\"seed\":\"$A_SEED\"}")
A_N=$(jq '.migrations | length' <<<"$R")
A_OK=$(jq '[.migrations[] | select(.accepted)] | length' <<<"$R")
[ "$A_N" -ge 5 ] || fail "seed path found $A_N outputs, expected at least 5"
[ "$A_OK" = "$A_N" ] || { echo "$R"; fail "seed path accepted $A_OK of $A_N"; }
A_KIS=$(jq -c '[.migrations[].key_image]' <<<"$R")
ok "seed path: $A_OK outputs migrated"

S=$(rpc pq_migration_status "{\"key_images\":$A_KIS}")
[ "$(jq '[.statuses[] | select(.status != "migrated")] | length' <<<"$S")" = 0 ] || { echo "$S"; fail "seed path status"; }
ok "seed path status: migrated"

R=$(rpc pq_migrate "{\"path\":\"seed\",\"seed\":\"$A_SEED\"}")
[ "$(jq '[.migrations[] | select(.accepted)] | length' <<<"$R")" = 0 ] || fail "a second seed migration was accepted"
ok "second migration of the same outputs refused"

# 4. spend key and view key path: waits for the delay
R=$(rpc pq_migrate "{\"path\":\"spend_key_and_view_key\",\"spend_secret_key\":\"$B_SPEND\",\"view_secret_key\":\"$B_VIEW\"}")
B_N=$(jq '.migrations | length' <<<"$R")
B_OK=$(jq '[.migrations[] | select(.accepted)] | length' <<<"$R")
[ "$B_N" -ge 5 ] && [ "$B_OK" = "$B_N" ] || { echo "$R"; fail "key path accepted $B_OK of $B_N"; }
B_KIS=$(jq -c '[.migrations[].key_image]' <<<"$R")
S=$(rpc pq_migration_status "{\"key_images\":$B_KIS}")
[ "$(jq '[.statuses[] | select(.status != "waiting" or .waiting_time_left == 0)] | length' <<<"$S")" = 0 ] \
  || { echo "$S"; fail "key path status"; }
ok "key path: $B_OK outputs waiting"

R=$(rpc pq_migrate "{\"path\":\"spend_key\",\"spend_secret_key\":\"$B_SPEND\",\"view_secret_key\":\"$B_VIEW\"}")
[ "$(jq '[.migrations[] | select(.accepted)] | length' <<<"$R")" = 0 ] || fail "a second waiting migration was accepted"
ok "second migration without the seed refused while one waits"

# 5. after the delay the waiting outputs get their new output
NOW=$(rpc pq_migration_info '{}' | jq '.time')
rpc pq_time_update "{\"time\":$((NOW + DELAY + 1))}" >/dev/null
S=$(rpc pq_migration_status "{\"key_images\":$B_KIS}")
[ "$(jq '[.statuses[] | select(.status != "migrated")] | length' <<<"$S")" = 0 ] || { echo "$S"; fail "after the delay"; }
ok "key path migrated after the delay"

if (rpc pq_time_update "{\"time\":$NOW}") >/dev/null 2>&1; then fail "time went backwards"; fi
ok "time cannot go backwards"

I=$(rpc pq_migration_info '{}')
TOTAL=$((A_N + B_N))
[ "$(jq '.migrated' <<<"$I")" = "$TOTAL" ] && [ "$(jq '.frozen' <<<"$I")" = "$TOTAL" ] \
  && [ "$(jq '.pq_outputs' <<<"$I")" = "$TOTAL" ] || { echo "$I"; fail "info counts"; }
ok "info: $TOTAL migrated, frozen and post-quantum outputs"

# 6. the state survives a restart
stop
start
I2=$(rpc pq_migration_info '{}')
[ "$(jq '.migrated' <<<"$I2")" = "$TOTAL" ] && [ "$(jq '.frozen' <<<"$I2")" = "$TOTAL" ] || { echo "$I2"; fail "after restart"; }
ok "state replayed after a restart"

# 7. a legacy spend of a migrated output is refused; a normal spend still works
if [ -x "$BIN/monero-wallet-rpc" ]; then
  F=$("$BIN/pq-wallet-seed" wallet2_electrum)
  F_SPEND=$(sed -n 's/^sk_spend: //p' <<<"$F")
  F_VIEW=$(sed -n 's/^sk_view: //p' <<<"$F")
  F_ADDR=$(sed -n 's/^address: //p' <<<"$F")
  rpc generateblocks "{\"amount_of_blocks\":2,\"wallet_address\":\"$F_ADDR\"}" >/dev/null
  # unlock the coinbase outputs and give the rings enough decoys
  rpc generateblocks "{\"amount_of_blocks\":100,\"wallet_address\":\"$A_ADDR\"}" >/dev/null
  mkdir "$DATA/wallets"
  "$BIN/monero-wallet-rpc" --daemon-address 127.0.0.1:$PORT --trusted-daemon --allow-mismatched-daemon-version \
    --rpc-bind-port $((PORT + 5)) --disable-rpc-login --wallet-dir "$DATA/wallets" --log-file "$DATA/wallet.log" \
    >"$DATA/wallet.out" 2>&1 &
  WPID=$!
  wrpc() {
    curl -sf "http://127.0.0.1:$((PORT + 5))/json_rpc" -H 'Content-Type: application/json' \
      -d "{\"jsonrpc\":\"2.0\",\"id\":0,\"method\":\"$1\",\"params\":$2}" || fail "wallet rpc $1 did not answer"
  }
  for _ in $(seq 60); do
    curl -sf "http://127.0.0.1:$((PORT + 5))/json_rpc" -H 'Content-Type: application/json' \
      -d '{"jsonrpc":"2.0","id":0,"method":"get_version"}' >/dev/null 2>&1 && break
    sleep 1
  done
  # legacy (wallet2_electrum) wallets, restored from their keys: name, address, spend key, view key
  send_from() {
    wrpc generate_from_keys "{\"filename\":\"$1\",\"address\":\"$2\",\"spendkey\":\"$3\",\"viewkey\":\"$4\",\"password\":\"\",\"restore_height\":0}" >/dev/null
    wrpc refresh '{}' >/dev/null
    wrpc transfer "{\"destinations\":[{\"amount\":1000000000000,\"address\":\"$A_ADDR\"}],\"priority\":0}"
    wrpc close_wallet '{}' >/dev/null
  }
  R=$(send_from b "$B_ADDR" "$B_SPEND" "$B_VIEW")
  jq -e '.error.message | test("rejected by daemon")' <<<"$R" >/dev/null || { echo "$R"; fail "a migrated output was spent"; }
  ok "legacy spend of migrated outputs rejected by the daemon"
  R=$(send_from f "$F_ADDR" "$F_SPEND" "$F_VIEW")
  jq -e '.result.tx_hash' <<<"$R" >/dev/null || { echo "$R"; fail "a normal spend failed"; }
  ok "normal legacy spend accepted"

  # the patched default wallet: a new wallet's seed is wallet2_electrum_hashed, kept across a reopen, restores to the
  # same address, and migrates on the seed path
  wrpc create_wallet '{"filename":"h","password":"","language":"English"}' >/dev/null
  H_ADDR=$(wrpc get_address '{"account_index":0}' | jq -r '.result.address')
  wrpc close_wallet '{}' >/dev/null
  wrpc open_wallet '{"filename":"h","password":""}' >/dev/null
  H_SEED=$(wrpc query_key '{"key_type":"mnemonic"}' | jq -r '.result.key')
  wrpc close_wallet '{}' >/dev/null
  wrpc restore_deterministic_wallet "{\"filename\":\"h2\",\"password\":\"\",\"seed\":\"$H_SEED\",\"restore_height\":0}" >/dev/null
  [ "$(wrpc get_address '{"account_index":0}' | jq -r '.result.address')" = "$H_ADDR" ] || fail "the default wallet's seed does not restore its address"
  wrpc close_wallet '{}' >/dev/null
  [ "$(wc -w <<<"$H_SEED")" = 25 ] || fail "the default wallet's seed is not 25 words"
  rpc generateblocks "{\"amount_of_blocks\":1,\"wallet_address\":\"$H_ADDR\"}" >/dev/null
  R=$(rpc pq_migrate "{\"path\":\"seed\",\"seed\":\"$H_SEED\"}")
  [ "$(jq '[.migrations[] | select(.accepted)] | length' <<<"$R")" = 1 ] || { echo "$R"; fail "the default wallet's seed did not migrate"; }
  ok "default wallet: new seeds are hashed (wallet2_electrum_hashed) and migrate on the seed path"
  kill "$WPID"; wait "$WPID" || true; WPID=
else
  echo "skip: no monero-wallet-rpc, spend test not run"
fi

# 8. without --keep-fakechain regtest starts a new chain, and the PQ state goes with it
stop
"$BIN/monerod" --regtest --offline --fixed-difficulty 1 --data-dir "$DATA/chain" --non-interactive \
  --rpc-bind-port $PORT --p2p-bind-port $((PORT + 1)) --zmq-rpc-bind-port $((PORT + 2)) --no-igd \
  --log-file "$DATA/monerod.log" >"$DATA/stdout.log" 2>&1 &
PID=$!
for _ in $(seq 120); do curl -sf "http://127.0.0.1:$PORT/get_info" >/dev/null 2>&1 && break; sleep 1; done
I3=$(rpc pq_migration_info '{}')
[ "$(jq '.migrated' <<<"$I3")" = 0 ] && [ "$(jq '.frozen' <<<"$I3")" = 0 ] || { echo "$I3"; fail "new chain kept PQ state"; }
ok "a new regtest chain starts with an empty PQ state"

echo "all PQ migration tests passed"
