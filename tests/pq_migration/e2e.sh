#!/usr/bin/env bash
# End to end test of the PQ migration proof of concept on a local regtest chain.
# usage: tests/pq_migration/e2e.sh <dir with monerod and pq-wallet-seed>
set -euo pipefail

BIN=$(cd "$1" && pwd)
DATA=$(mktemp -d)
PORT=28881
DELAY=1800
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
    --pq-migration-delay $DELAY "$@" --log-file "$DATA/monerod.log" >"$DATA/stdout.log" 2>&1 &
  PID=$!
  for _ in $(seq 120); do
    curl -sf "http://127.0.0.1:$PORT/get_info" >/dev/null 2>&1 && return 0
    kill -0 "$PID" 2>/dev/null || { tail -20 "$DATA/stdout.log"; fail "monerod exited"; }
    sleep 1
  done
  fail "monerod did not start"
}

# <address> [blocks]
mine() { rpc generateblocks "{\"amount_of_blocks\":${2:-1},\"wallet_address\":\"$1\"}" >/dev/null; }
# <address> <time>: one block with this timestamp, at most 2 hours from now. The times after a migration's delay
later() {
  local t
  t=$(rpc get_block_template "{\"wallet_address\":\"$1\",\"reserve_size\":0}" | jq -r '.blocktemplate_blob')
  t=$(python3 -I - "$t" "$2" <<'PY'
import sys
b = bytes.fromhex(sys.argv[1])
varint = lambda n: bytes([n & 127 | 128]) + varint(n >> 7) if n > 127 else bytes([n])
at = 2  # after the two version bytes, which are below 128
end = at
while b[end] & 128: end += 1
print((b[:at] + varint(int(sys.argv[2])) + b[end + 1:]).hex())
PY
  )
  rpc submit_block "[\"$t\"]" >/dev/null
}
status() { rpc pq_migration_status "{\"key_images\":$1}" | jq -r '[.statuses[].status] | unique | join(",")'; }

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

mine "$A_ADDR" 5
mine "$B_ADDR" 5
ok "mined 5 blocks to each wallet"

# 3. seed path: migrated with the next block
R=$(rpc pq_migrate "{\"path\":\"seed\",\"seed\":\"$A_SEED\"}")
A_N=$(jq '.migrations | length' <<<"$R")
A_OK=$(jq '[.migrations[] | select(.accepted)] | length' <<<"$R")
[ "$A_N" -ge 5 ] || fail "seed path found $A_N outputs, expected at least 5"
[ "$A_OK" = "$A_N" ] || { echo "$R"; fail "seed path accepted $A_OK of $A_N"; }
A_KIS=$(jq -c '[.migrations[].key_image]' <<<"$R")
ok "seed path: $A_OK outputs migrated"

[ "$(status "$A_KIS")" = in_pool ] || fail "seed path status before a block: $(status "$A_KIS")"
P=$(rpc pq_get_pool '{}')
[ "$(jq '.items | length' <<<"$P")" = "$A_N" ] && [ "$(jq -c '[.items[].key_images[]] | sort' <<<"$P")" = "$(jq -c 'sort' <<<"$A_KIS")" ] \
  || { echo "$P"; fail "the pool"; }
I=$(rpc pq_migration_info '{}')
[ "$(jq '.migrated' <<<"$I")" = 0 ] && [ "$(jq '.pool_items' <<<"$I")" = "$A_N" ] || { echo "$I"; fail "migrated before a block"; }
ok "migrations wait in the pool; the state does not change yet"

mine "$B_ADDR"
[ "$(status "$A_KIS")" = migrated ] || fail "seed path status after a block: $(status "$A_KIS")"
I=$(rpc pq_migration_info '{}')
[ "$(jq '.pool_items' <<<"$I")" = 0 ] && [ "$(jq '.block_items' <<<"$I")" = "$A_N" ] || { echo "$I"; fail "the pool after the block"; }
[ "$(rpc pq_get_block_items "{\"height\":$(( $(jq '.height' <<<"$I") - 1 ))}" | jq -c '.ids | sort')" = "$(jq -c '[.items[].id] | sort' <<<"$P")" ] \
  || fail "the block does not list the items of the pool"
ok "seed path: migrated by the next block, which lists them"

# undoing that block puts them back into the pool, and the next block takes them again
pop() { curl -sf "http://127.0.0.1:$PORT/pop_blocks" -H 'Content-Type: application/json' -d "{\"nblocks\":$1}" >/dev/null || fail "pop_blocks"; }
pop 1
[ "$(status "$A_KIS")" = in_pool ] || fail "status after undoing the block: $(status "$A_KIS")"
I=$(rpc pq_migration_info '{}')
[ "$(jq '.migrated' <<<"$I")" = 0 ] && [ "$(jq '.pq_outputs' <<<"$I")" = 0 ] && [ "$(jq '.frozen' <<<"$I")" = 0 ] || { echo "$I"; fail "state after undoing the block"; }
mine "$B_ADDR"
[ "$(status "$A_KIS")" = migrated ] || fail "status after the block came again: $(status "$A_KIS")"
ok "an undone block takes its migrations with it; the next one has them again"

# the turnstile: monerod counts the coins that came through, and knows how many there are
A_SUM=$(jq '[.migrations[].amount] | add' <<<"$R")
I=$(rpc pq_migration_info '{}')
SUPPLY=$(jq '.supply | tonumber' <<<"$I")
CHAIN=$(rpc get_coinbase_tx_sum "{\"height\":0,\"count\":$(jq '.height' <<<"$I")}" | jq '.emission_amount')
[ "$SUPPLY" = "$CHAIN" ] || fail "supply $SUPPLY, the chain made $CHAIN"
[ "$(jq '.migrated_amount | tonumber' <<<"$I")" = "$A_SUM" ] && [ "$A_SUM" -gt 0 ] && [ "$A_SUM" -le "$SUPPLY" ] \
  || { echo "$I"; fail "migrated amount, expected $A_SUM"; }
ok "turnstile: $A_SUM of $SUPPLY atomic units migrated"

R=$(rpc pq_migrate "{\"path\":\"seed\",\"seed\":\"$A_SEED\"}")
[ "$(jq '[.migrations[] | select(.accepted)] | length' <<<"$R")" = 0 ] || fail "a second seed migration was accepted"
ok "second migration of the same outputs refused"

# 4. spend key and view key path: waits for the delay
R=$(rpc pq_migrate "{\"path\":\"spend_key_and_view_key\",\"spend_secret_key\":\"$B_SPEND\",\"view_secret_key\":\"$B_VIEW\"}")
B_N=$(jq '.migrations | length' <<<"$R")
B_OK=$(jq '[.migrations[] | select(.accepted)] | length' <<<"$R")
[ "$B_N" -ge 5 ] && [ "$B_OK" = "$B_N" ] || { echo "$R"; fail "key path accepted $B_OK of $B_N"; }
B_KIS=$(jq -c '[.migrations[].key_image]' <<<"$R")
mine "$A_ADDR"
S=$(rpc pq_migration_status "{\"key_images\":$B_KIS}")
[ "$(jq '[.statuses[] | select(.status != "waiting" or .waiting_time_left == 0)] | length' <<<"$S")" = 0 ] \
  || { echo "$S"; fail "key path status"; }
ok "key path: $B_OK outputs waiting"
B_SUM=$(jq '[.migrations[].amount] | add' <<<"$R")
I=$(rpc pq_migration_info '{}')
[ "$(jq '.waiting_amount | tonumber' <<<"$I")" = "$B_SUM" ] && [ "$(jq '.migrated_amount | tonumber' <<<"$I")" = "$A_SUM" ] \
  || { echo "$I"; fail "waiting amount, expected $B_SUM"; }
ok "turnstile: the waiting coins are counted apart"

R=$(rpc pq_migrate "{\"path\":\"spend_key\",\"spend_secret_key\":\"$B_SPEND\",\"view_secret_key\":\"$B_VIEW\"}")
[ "$(jq '[.migrations[] | select(.accepted)] | length' <<<"$R")" = 0 ] || fail "a second waiting migration was accepted"
ok "second migration without the seed refused while one waits"

# 5. after the delay the waiting outputs get their new output
NOW=$(rpc pq_migration_info '{}' | jq '.time')
later "$A_ADDR" $((NOW + DELAY - 60))
[ "$(status "$B_KIS")" = waiting ] || fail "the wait ended too early"
later "$A_ADDR" $((NOW + DELAY + 1))
S=$(rpc pq_migration_status "{\"key_images\":$B_KIS}")
[ "$(jq '[.statuses[] | select(.status != "migrated")] | length' <<<"$S")" = 0 ] || { echo "$S"; fail "after the delay"; }
ok "key path migrated after the delay"

# a block with an earlier timestamp (the median rule lets it) does not turn the time back
T=$(rpc pq_migration_info '{}' | jq '.time')
later "$A_ADDR" $((NOW + 1))
[ "$(rpc pq_migration_info '{}' | jq '.time')" = "$T" ] && [ "$(status "$B_KIS")" = migrated ] || fail "time went backwards"
ok "time cannot go backwards"

I=$(rpc pq_migration_info '{}')
TOTAL=$((A_N + B_N))
[ "$(jq '.migrated' <<<"$I")" = "$TOTAL" ] && [ "$(jq '.frozen' <<<"$I")" = "$TOTAL" ] \
  && [ "$(jq '.pq_outputs' <<<"$I")" = "$TOTAL" ] || { echo "$I"; fail "info counts"; }
[ "$(jq '.migrated_amount | tonumber' <<<"$I")" = $((A_SUM + B_SUM)) ] && [ "$(jq -r '.waiting_amount' <<<"$I")" = 0 ] \
  || { echo "$I"; fail "turnstile after the delay"; }
ok "info: $TOTAL migrated, frozen and post-quantum outputs"

# 6. the state survives a restart
stop
start
I2=$(rpc pq_migration_info '{}')
[ "$(jq '.migrated' <<<"$I2")" = "$TOTAL" ] && [ "$(jq '.frozen' <<<"$I2")" = "$TOTAL" ] || { echo "$I2"; fail "after restart"; }
[ "$(jq '.migrated_amount' <<<"$I2")" = "$(jq '.migrated_amount' <<<"$I")" ] || { echo "$I2"; fail "turnstile after restart"; }
ok "the same state after a restart"

# 7. a legacy spend of a migrated output is refused; a normal spend still works
if [ -x "$BIN/monero-wallet-rpc" ]; then
  F=$("$BIN/pq-wallet-seed" wallet2_electrum)
  F_SPEND=$(sed -n 's/^sk_spend: //p' <<<"$F")
  F_VIEW=$(sed -n 's/^sk_view: //p' <<<"$F")
  F_ADDR=$(sed -n 's/^address: //p' <<<"$F")
  mine "$F_ADDR" 2
  K=$("$BIN/pq-wallet-seed" wallet2_electrum)
  K_ADDR=$(sed -n 's/^address: //p' <<<"$K")
  mine "$K_ADDR" 2
  E=$("$BIN/pq-wallet-seed" wallet2_electrum)
  E_SPEND=$(sed -n 's/^sk_spend: //p' <<<"$E")
  E_VIEW=$(sed -n 's/^sk_view: //p' <<<"$E")
  E_ADDR=$(sed -n 's/^address: //p' <<<"$E")
  mine "$E_ADDR"
  # unlock the coinbase outputs and give the rings enough decoys
  mine "$A_ADDR" 100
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
  send_again() {
    wrpc open_wallet "{\"filename\":\"$1\",\"password\":\"\"}" >/dev/null
    wrpc refresh '{}' >/dev/null
    wrpc transfer "{\"destinations\":[{\"amount\":1000000000000,\"address\":\"$A_ADDR\"}],\"priority\":0}"
    wrpc close_wallet '{}' >/dev/null
  }
  R=$(send_from b "$B_ADDR" "$B_SPEND" "$B_VIEW")
  jq -e '.error.message | test("rejected by daemon")' <<<"$R" >/dev/null || { echo "$R"; fail "a migrated output was spent"; }
  ok "legacy spend of migrated outputs rejected by the daemon"
  R=$(rpc pq_migrate "{\"path\":\"spend_key_and_view_key\",\"spend_secret_key\":\"$E_SPEND\",\"view_secret_key\":\"$E_VIEW\"}")
  [ "$(jq '[.migrations[] | select(.accepted)] | length' <<<"$R")" = 1 ] || { echo "$R"; fail "E's migration"; }
  R=$(send_from e "$E_ADDR" "$E_SPEND" "$E_VIEW")
  jq -e '.error.message | test("rejected by daemon")' <<<"$R" >/dev/null || { echo "$R"; fail "an output was spent while its migration was in the pool"; }
  ok "legacy spend of an output whose migration is in the pool rejected"
  R=$(send_from f "$F_ADDR" "$F_SPEND" "$F_VIEW")
  jq -e '.result.tx_hash' <<<"$R" >/dev/null || { echo "$R"; fail "a normal spend failed"; }
  ok "normal legacy spend accepted"
  # that output cannot migrate while its spend is in the pool
  F_POOL=$(curl -sf "http://127.0.0.1:$PORT/get_transaction_pool" | jq -r '.transactions[0].tx_json | fromjson | .vin[0].key.k_image')
  R=$(rpc pq_migrate "{\"path\":\"spend_key_and_view_key\",\"spend_secret_key\":\"$F_SPEND\",\"view_secret_key\":\"$F_VIEW\",\"key_images\":[\"$F_POOL\"]}")
  jq -e '.migrations[0] | (.accepted | not) and (.reason | test("spend of this output is in the pool"))' <<<"$R" >/dev/null || { echo "$R"; fail "an output migrated while its spend was in the pool"; }
  ok "an output whose legacy spend is in the pool does not migrate"
  # a block with that spend in it: its fee is paid to the miner again, and is not counted as new coins
  mine "$A_ADDR"
  [ "$(curl -sf "http://127.0.0.1:$PORT/get_transaction_pool" | jq '.transactions // [] | length')" = 0 ] || fail "the spend was not mined"
  I=$(rpc pq_migration_info '{}')
  CHAIN=$(rpc get_coinbase_tx_sum "{\"height\":0,\"count\":$(jq '.height' <<<"$I")}" | jq '.emission_amount')
  [ "$(jq '.supply | tonumber' <<<"$I")" = "$CHAIN" ] || { echo "$I"; fail "supply after a fee, the chain made $CHAIN"; }
  ok "turnstile: fees are not counted as new coins"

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
  mine "$H_ADDR"
  R=$(rpc pq_migrate "{\"path\":\"seed\",\"seed\":\"$H_SEED\"}")
  [ "$(jq '[.migrations[] | select(.accepted)] | length' <<<"$R")" = 1 ] || { echo "$R"; fail "the default wallet's seed did not migrate"; }
  mine "$A_ADDR"
  [ "$(status "$(jq -c '[.migrations[0].key_image]' <<<"$R")")" = migrated ] || fail "the default wallet's seed migration was not mined"
  ok "default wallet: new seeds are hashed (wallet2_electrum_hashed) and migrate on the seed path"

  # 8. the closing height: from there on no old-style spends and no migrations by keys; seeds still migrate
  pool() { curl -sf "http://127.0.0.1:$PORT/get_transaction_pool" | jq '.transactions // [] | length'; }
  G=$("$BIN/pq-wallet-seed" wallet2_electrum)
  G_KEYS="\"spend_secret_key\":\"$(sed -n 's/^sk_spend: //p' <<<"$G")\",\"view_secret_key\":\"$(sed -n 's/^sk_view: //p' <<<"$G")\""
  J=$("$BIN/pq-wallet-seed" wallet2_electrum_hashed)
  J_SEED=$(sed -n 's/^seed: //p' <<<"$J")
  mine "$(sed -n 's/^address: //p' <<<"$G")" 2
  mine "$(sed -n 's/^address: //p' <<<"$J")"
  # 10 blocks, so F can spend the change of its last spend
  mine "$A_ADDR" 10
  H=$(rpc pq_migration_info '{}' | jq '.height')

  # the next block is the last one before the closing height: everything still goes
  stop
  start --pq-keys-close-height $((H + 1))
  I=$(rpc pq_migration_info '{}')
  [ "$(jq '.keys_closed' <<<"$I")" = false ] && [ "$(jq '.keys_close_height' <<<"$I")" = $((H + 1)) ] || { echo "$I"; fail "closed too early"; }
  G_KI=$(rpc pq_build_witness "{\"path\":\"spend_key_and_view_key\",$G_KEYS}" | jq -r '.migrations[0].key_image')
  R=$(rpc pq_migrate "{\"path\":\"spend_key_and_view_key\",$G_KEYS,\"key_images\":[\"$G_KI\"]}")
  [ "$(jq '[.migrations[] | select(.accepted)] | length' <<<"$R")" = 1 ] || { echo "$R"; fail "key path just before the closing height"; }
  # a block with G's migration and without F's spend, to pass the closing height with that spend still in the pool
  LAST=$(rpc get_block_template "{\"wallet_address\":\"$A_ADDR\",\"reserve_size\":0}" | jq -r '.blocktemplate_blob')
  R=$(send_again f)
  jq -e '.result.tx_hash' <<<"$R" >/dev/null || { echo "$R"; fail "a spend just before the closing height"; }
  ok "closing height: a key migration and a spend go through right before it"

  rpc submit_block "[\"$LAST\"]" >/dev/null
  [ "$(status "[\"$G_KI\"]")" = waiting ] || fail "the key migration of the last block before the closing height: $(status "[\"$G_KI\"]")"
  I=$(rpc pq_migration_info '{}')
  [ "$(jq '.keys_closed' <<<"$I")" = true ] && [ "$(jq '.height' <<<"$I")" = $((H + 1)) ] || { echo "$I"; fail "not closed at the closing height"; }
  [ "$(pool)" = 1 ] || fail "F's spend is not in the pool"
  mine "$A_ADDR" 2
  [ "$(rpc pq_migration_info '{}' | jq '.height')" = $((H + 3)) ] && [ "$(pool)" = 1 ] || fail "blocks at the closing height"
  ok "closing height: blocks go on, and leave out an old-style spend that was too late"
  R=$(send_from k "$K_ADDR" "$(sed -n 's/^sk_spend: //p' <<<"$K")" "$(sed -n 's/^sk_view: //p' <<<"$K")")
  jq -e '.error.message | test("rejected by daemon")' <<<"$R" >/dev/null || { echo "$R"; fail "an old-style spend after the closing height"; }
  R=$(rpc pq_migrate "{\"path\":\"spend_key_and_view_key\",$G_KEYS}")
  [ "$(jq '[.migrations[] | select(.accepted)] | length' <<<"$R")" = 0 ] \
    && jq -e '[.migrations[] | select(.reason | test("closed at height"))] | length >= 1' <<<"$R" >/dev/null \
    || { echo "$R"; fail "a key migration after the closing height"; }
  R=$(rpc pq_migrate "{\"path\":\"seed\",\"seed\":\"$J_SEED\"}")
  [ "$(jq '[.migrations[] | select(.accepted)] | length' <<<"$R")" = 1 ] || { echo "$R"; fail "seed path after the closing height"; }
  ok "closing height: after it, old-style spends and key migrations are refused; a seed still migrates"
  NOW=$(rpc pq_migration_info '{}' | jq '.time')
  later "$A_ADDR" $((NOW + DELAY + 1))
  [ "$(status "$(jq -c '[.migrations[0].key_image]' <<<"$R")")" = migrated ] || fail "the seed migration after the closing height was not mined"
  [ "$(rpc pq_migration_status "{\"key_images\":[\"$G_KI\"]}" | jq -r '.statuses[0].status')" = migrated ] || fail "a waiting migration was lost at the closing height"
  ok "closing height: a key migration made in time still gets its output"

  # a restart checks the pool again and throws the late spend out
  stop
  start --pq-keys-close-height $((H + 1))
  [ "$(pool)" = 0 ] || fail "the late spend is still in the pool after a restart"
  # without a closing height the spend it refused goes through
  stop
  start
  R=$(send_again k)
  jq -e '.result.tx_hash' <<<"$R" >/dev/null || { echo "$R"; fail "the refused spend, without a closing height"; }
  ok "without a closing height the same wallet's spend is accepted"
  kill "$WPID"; wait "$WPID" || true; WPID=
else
  echo "skip: no monero-wallet-rpc, spend test not run"
fi

# 9. without --keep-fakechain regtest starts a new chain, and the PQ state goes with it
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
