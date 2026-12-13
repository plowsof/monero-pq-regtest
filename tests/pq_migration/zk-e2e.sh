#!/usr/bin/env bash
# PQ migrations with real STARK proofs (SP1, compressed) on a local regtest chain, and their cost.
# usage: tests/pq_migration/zk-e2e.sh <dir with monerod, monero-wallet-rpc, pq-wallet-seed>
#                                     <dir with pq-exec, pq-prove, pq-verify> <results file>
set -euo pipefail

BIN=$(cd "$1" && pwd)
ZK=$(cd "$2" && pwd)
RESULTS=$3
DATA=$(mktemp -d)
P=28921
WP=28925
PID=
WPID=
trap '[ -n "$WPID" ] && kill "$WPID" 2>/dev/null; [ -n "$PID" ] && kill "$PID" 2>/dev/null; wait 2>/dev/null; rm -rf "$DATA"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { echo "ok: $*"; }
d() {
  curl -sf "http://127.0.0.1:$P/json_rpc" -H 'Content-Type: application/json' \
    -d "{\"jsonrpc\":\"2.0\",\"id\":0,\"method\":\"$1\",\"params\":$2}" || fail "rpc $1 did not answer"
}
w() {
  curl -sf "http://127.0.0.1:$WP/json_rpc" -H 'Content-Type: application/json' \
    -d "{\"jsonrpc\":\"2.0\",\"id\":0,\"method\":\"$1\",\"params\":$2}" || fail "wallet rpc $1 did not answer"
}
g() { sed -n "s/^$1: //p" <<<"$2"; }
field() { sed -n "s/^$1: //p" "$2"; }

start() {
  "$BIN/monerod" --regtest --keep-fakechain --offline --fixed-difficulty 1 --data-dir "$DATA/chain" --non-interactive \
    --rpc-bind-port $P --p2p-bind-port $((P + 1)) --zmq-rpc-bind-port $((P + 2)) --no-igd --pq-require-zk \
    --pq-verifier "$ZK/pq-verify" --pq-migration-delay 3600 --log-file "$DATA/monerod.log" >"$DATA/stdout.log" 2>&1 &
  PID=$!
  for _ in $(seq 120); do
    curl -sf "http://127.0.0.1:$P/get_info" >/dev/null 2>&1 && return 0
    kill -0 "$PID" 2>/dev/null || { tail -20 "$DATA/stdout.log"; fail "monerod exited"; }
    sleep 1
  done
  fail "monerod did not start"
}

start
"$BIN/monero-wallet-rpc" --daemon-address 127.0.0.1:$P --trusted-daemon --allow-mismatched-daemon-version \
  --rpc-bind-port $WP --disable-rpc-login --wallet-dir "$DATA" --log-file "$DATA/wallet.log" >"$DATA/wallet.out" 2>&1 &
WPID=$!
for _ in $(seq 60); do
  curl -sf "http://127.0.0.1:$WP/json_rpc" -d '{"jsonrpc":"2.0","id":0,"method":"get_version"}' >/dev/null 2>&1 && break
  sleep 1
done

# outputs of every kind: coinbase, RingCT to a main address, RingCT to a subaddress, RingCT change
A=$("$BIN/pq-wallet-seed" wallet2_electrum_hashed)
F=$("$BIN/pq-wallet-seed" wallet2_electrum)
X=$("$BIN/pq-wallet-seed" wallet2_electrum)
d generateblocks "{\"amount_of_blocks\":2,\"wallet_address\":\"$(g address "$A")\"}" >/dev/null
d generateblocks "{\"amount_of_blocks\":2,\"wallet_address\":\"$(g address "$F")\"}" >/dev/null
d generateblocks "{\"amount_of_blocks\":100,\"wallet_address\":\"$(g address "$X")\"}" >/dev/null
w generate_from_keys "{\"filename\":\"a\",\"address\":\"$(g address "$A")\",\"spendkey\":\"$(g sk_spend "$A")\",\"viewkey\":\"$(g sk_view "$A")\",\"password\":\"\",\"restore_height\":0}" >/dev/null
A_SUB=$(w create_address '{"account_index":0}' | jq -r '.result.address')
w close_wallet '{}' >/dev/null
w restore_deterministic_wallet "{\"filename\":\"f\",\"password\":\"\",\"seed\":\"$(g seed "$F")\",\"restore_height\":0}" >/dev/null
w refresh '{}' >/dev/null
R=$(w transfer "{\"destinations\":[{\"amount\":3000000000000,\"address\":\"$(g address "$A")\"},{\"amount\":2000000000000,\"address\":\"$A_SUB\"}],\"priority\":0}")
jq -e '.result.tx_hash' <<<"$R" >/dev/null || { echo "$R"; fail "transfer"; }
d generateblocks "{\"amount_of_blocks\":1,\"wallet_address\":\"$(g address "$X")\"}" >/dev/null
kill "$WPID"; wait "$WPID" || true; WPID=
ok "regtest chain with coinbase, RingCT, subaddress and change outputs"

# the node takes only proofs
if (d pq_migrate "{\"path\":\"seed\",\"seed\":\"$(g seed "$A")\"}" | jq -e 'has("error")' >/dev/null); then
  ok "transparent pq_migrate refused (--pq-require-zk)"
else
  fail "transparent pq_migrate accepted with --pq-require-zk"
fi

# witnesses; pick one RingCT output per path (the subaddress one for the seed path: equations 5b and 9b)
mkdir "$DATA/w"
SEEDW=$(d pq_build_witness "{\"path\":\"seed\",\"seed\":\"$(g seed "$A")\"}")
KEYSW=$(d pq_build_witness "{\"path\":\"spend_key_and_view_key\",\"spend_secret_key\":\"$(g sk_spend "$F")\",\"view_secret_key\":\"$(g sk_view "$F")\"}")
jq -r '.result.migrations[] | select(.subaddress_minor == 1) | .witness_json' <<<"$SEEDW" > "$DATA/w/seed.json"
jq -r '.result.migrations[] | select(.subaddress_minor == 0 and .amount < 35000000000000) | .witness_json' <<<"$SEEDW" | head -1 > "$DATA/w/seed-main.json"
jq -r '.result.migrations[] | select(.amount > 35000000000000) | .witness_json' <<<"$SEEDW" | head -1 > "$DATA/w/seed-coinbase.json"
jq -r '[.result.migrations[] | select(.amount < 35000000000000)][0].witness_json' <<<"$KEYSW" > "$DATA/w/keys.json"
SPENDW=$(d pq_build_witness "{\"path\":\"spend_key\",\"spend_secret_key\":\"$(g sk_spend "$F")\",\"view_secret_key\":\"$(g sk_view "$F")\",\"key_images\":[$(jq '[.result.migrations[] | select(.amount > 35000000000000)][0].key_image' <<<"$KEYSW")]}")
jq -r '.result.migrations[0].witness_json' <<<"$SPENDW" > "$DATA/w/spendkey.json"
for f in "$DATA"/w/*.json; do [ -s "$f" ] && [ "$(head -c1 "$f")" = "{" ] || fail "witness $(basename "$f") missing"; done
ok "witnesses built for every path"

{
  echo "PQ migration with SP1 STARK proofs (compressed), $(date -u +%F), $(nproc) CPUs, $(free -g | awk '/Mem/{print $2}') GB RAM"
  echo
  printf '%-34s %12s %10s %12s %12s %12s\n' "migration" "cycles" "exec ms" "prove s" "verify ms" "proof bytes"
} > "$RESULTS"

for name in seed-coinbase seed-main seed keys spendkey; do
  "$ZK/pq-exec" "$DATA/w/$name.json" > "$DATA/$name.exec" || fail "pq-exec $name"
  cycles=$(field cycles "$DATA/$name.exec")
  exec_ms=$(field execute_ms "$DATA/$name.exec")
  case $name in
    seed|keys|spendkey)
      echo "proving $name ($cycles cycles)..."
      /usr/bin/time -v "$ZK/pq-prove" "$DATA/w/$name.json" "$DATA/$name.proof" compressed > "$DATA/$name.prove" 2> "$DATA/$name.time" \
        || { tail -30 "$DATA/$name.time"; fail "pq-prove $name"; }
      prove_s=$(awk '/^prove_ms/{printf "%.1f", $2/1000}' "$DATA/$name.prove")
      verify_ms=$(field verify_ms "$DATA/$name.prove")
      bytes=$(field proof_bytes "$DATA/$name.prove")
      rss=$(awk -F': ' '/Maximum resident/{printf "%.1f GB", $2/1048576}' "$DATA/$name.time")
      ok "$name: $cycles cycles, proved in ${prove_s}s ($rss peak), ${bytes} bytes"
      ;;
    *) prove_s=-; verify_ms=-; bytes=- ;;
  esac
  label=$(case $name in
    seed-coinbase) echo "path 3 seed, coinbase output";;
    seed-main) echo "path 3 seed, RingCT output";;
    seed) echo "path 3 seed, RingCT to subaddress";;
    keys) echo "path 2 spend+view key, RingCT";;
    spendkey) echo "path 1 spend key";;
  esac)
  printf '%-34s %12s %10s %12s %12s %12s\n' "$label" "$cycles" "$exec_ms" "$prove_s" "$verify_ms" "$bytes" >> "$RESULTS"
done

# submit the proofs: the daemon runs pq-verify and merges
for name in seed keys spendkey; do
  printf '{"jsonrpc":"2.0","id":0,"method":"pq_submit_migration","params":{"proof":"%s"}}' "$(od -An -v -tx1 "$DATA/$name.proof" | tr -d ' \n')" > "$DATA/$name.req"
  R=$(curl -sf "http://127.0.0.1:$P/json_rpc" -H 'Content-Type: application/json' --data-binary @"$DATA/$name.req") || fail "submit $name"
  jq -e '.result.migration.accepted' <<<"$R" >/dev/null || { echo "$R" | head -c 2000; fail "proof $name not accepted"; }
  ok "$name proof accepted by monerod (pq-verify $(jq '.result.migration.verify_ms' <<<"$R") ms, incl. start)"
done
R=$(curl -sf "http://127.0.0.1:$P/json_rpc" -H 'Content-Type: application/json' --data-binary @"$DATA/seed.req")
jq -e '.result.migration.accepted == false' <<<"$R" >/dev/null || fail "the same proof was accepted twice"
ok "the same proof again: refused ($(jq -r '.result.migration.reason' <<<"$R"))"

KI=$(jq -c '[.statement.legacy_key_image]' "$DATA/w/seed.json")
S=$(d pq_migration_status "{\"key_images\":$KI}")
[ "$(jq -r '.result.statuses[0].status' <<<"$S")" = migrated ] || { echo "$S"; fail "seed proof status"; }
ok "seed path proof: migrated at once"
I=$(d pq_migration_info '{}')
[ "$(jq '.result.zk_migrations' <<<"$I")" = 3 ] && [ "$(jq '.result.frozen' <<<"$I")" = 3 ] || { echo "$I"; fail "info"; }
ok "3 STARK migrations merged, 3 legacy key images frozen"

# restart: the log is replayed, and every proof is checked again by pq-verify
kill "$PID"; wait "$PID" || true; PID=
start
t=$(date +%s%N)
I=$(d pq_migration_info '{}')
replay_ms=$(( ($(date +%s%N) - t) / 1000000 ))
[ "$(jq '.result.zk_migrations' <<<"$I")" = 3 ] || { echo "$I"; fail "replay"; }
ok "restart: 3 proofs verified again from the log in ${replay_ms} ms"

{
  echo
  echo "verify ms: the STARK check alone, in pq-prove. monerod runs pq-verify per proof (program start + setup + check)."
  echo "restart with 3 STARK migrations in the log (verify all again): ${replay_ms} ms"
  echo "For comparison, a standard 1 in -> 2 out tx is 1507 bytes; its RingCT signature takes about 60 ms to make and"
  echo "13 ms to check on a laptop (pq-bench)."
} >> "$RESULTS"
cat "$RESULTS"
echo "all PQ STARK migration tests passed"
