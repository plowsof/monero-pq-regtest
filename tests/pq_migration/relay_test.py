#!/usr/bin/env python3
"""Several regtest nodes that send each other PQ migrations and payments, and put them into blocks.

usage: tests/pq_migration/relay_test.py <dir with monerod>

The proofs here are made up, so that this runs anywhere in about a minute: a "proof" is a text file with the lines
pq-verify would print, and a small script stands in for pq-verify and prints them. Everything else is the real thing:
the pool, the messages between nodes, the blocks, undone blocks, and catching up. zk-e2e.sh runs nodes with real proofs.

The nodes stand in a line, A - B - C, so what A tells C goes through B. PORT=<n> is the first of the 40 ports it uses,
KEEP=1 leaves the nodes' files in place.
"""

import glob
import hashlib
import json
import os
import re
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import time
import urllib.request

PORT = int(os.environ.get("PORT", 28961))
DELAY = 1800
SEED, KEYS = 2, 1
NOT_ROUND = "only round amounts may migrate: 1, 2 or 5 times a power of ten, from 0.01 to 10,000 XMR (pq-wallet split)"

VERIFIER = r"""#!/bin/bash
# stands in for pq-verify: the lines of the "proof" up to "--" are what it states
lines=$(sed '/^--$/,$d' "$1" | tr -d '\0')
case "$lines" in
  BAD*) if [ -e "$0.lenient" ]; then echo "${lines#BAD }"; else echo "FAIL made up to be wrong"; exit 1; fi ;;
  OK*)
    if [ -e "$0.broken" ]; then echo "CANNOT check anything today"; exit 1; fi
    if [ -e "$0.no-block-proofs" ] && [[ $lines == *OKA* ]]; then echo "CANNOT check block proofs today"; exit 1; fi
    echo "$lines" ;;
  *) echo "FAIL not a proof"; exit 1 ;;
esac
"""


def keccak256(data):
    rounds = [
        0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000, 0x000000000000808B,
        0x0000000080000001, 0x8000000080008081, 0x8000000000008009, 0x000000000000008A, 0x0000000000000088,
        0x0000000080008009, 0x000000008000000A, 0x000000008000808B, 0x800000000000008B, 0x8000000000008089,
        0x8000000000008003, 0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
        0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
    ]
    mask = (1 << 64) - 1
    rol = lambda v, n: ((v << n) | (v >> (64 - n))) & mask if n else v
    a = [[0] * 5 for _ in range(5)]
    data = bytearray(data) + b"\x01"
    data += bytes(-len(data) % 136)
    data[-1] |= 0x80
    for block in range(0, len(data), 136):
        for i in range(17):
            a[i % 5][i // 5] ^= int.from_bytes(data[block + 8 * i : block + 8 * i + 8], "little")
        for rc in rounds:
            c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
            d = [c[(x - 1) % 5] ^ rol(c[(x + 1) % 5], 1) for x in range(5)]
            a = [[a[x][y] ^ d[x] for y in range(5)] for x in range(5)]
            x, y, t = 1, 0, a[1][0]
            for i in range(24):
                x, y = y, (2 * x + 3 * y) % 5
                a[x][y], t = rol(t, ((i + 1) * (i + 2) // 2) % 64), a[x][y]
            a = [[a[x][y] ^ (~a[(x + 1) % 5][y] & a[(x + 2) % 5][y]) for y in range(5)] for x in range(5)]
            a[0][0] ^= rc
    return b"".join(a[i][0].to_bytes(8, "little") for i in range(4))


assert keccak256(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"


def fail(why):
    print(f"FAIL: {why}", file=sys.stderr)
    for n in NODES:
        print(f"--- {n.name}: {n.summary()}", file=sys.stderr)
        for line in n.log_lines()[-60:]:
            print(line[:300], file=sys.stderr)
    sys.exit(1)


def ok(what):
    print(f"ok: {what} ({time.time() - START:.0f} s)", flush=True)


def until(check, why, seconds=60):
    end = time.time() + seconds
    while time.time() < end:
        if check():
            return
        time.sleep(0.1)
    fail(why)


class Node:
    def __init__(self, name, at, peers, extra=()):
        self.name, self.rpc_port, self.p2p_port = name, PORT + 10 * at, PORT + 10 * at + 1
        self.peers, self.extra, self.process = peers, extra, None
        self.dir = os.path.join(DATA, name)
        os.mkdir(self.dir)
        self.verifier = os.path.join(self.dir, "verify.sh")
        with open(self.verifier, "w") as f:
            f.write(VERIFIER)
        os.chmod(self.verifier, 0o755)
        self.log = os.path.join(self.dir, "monerod.log")

    def start(self, alone=False):
        # the lookup of new versions waits for name servers, and holds up the node's timers meanwhile
        args = [
            os.path.join(BIN, "monerod"), "--check-updates", "disabled",
            "--regtest", "--keep-fakechain", "--fixed-difficulty", "1", "--data-dir",
            os.path.join(self.dir, "chain"), "--non-interactive", "--no-igd", "--no-zmq", "--rpc-bind-port", str(self.rpc_port),
            "--p2p-bind-port", str(self.p2p_port), "--p2p-bind-ip", "127.0.0.1", "--allow-local-ip", "--hide-my-port",
            "--max-connections-per-ip", "20", "--pq-require-zk", "--pq-verifier", self.verifier, "--pq-migration-delay",
            str(DELAY), "--pq-block-max-mb", "50", "--max-concurrency", "4", "--log-file", self.log, "--log-level", "0,net.cn:DEBUG",
        ]
        args += self.extra
        args += ["--offline"] if alone else [f"--add-exclusive-node=127.0.0.1:{p.p2p_port}" for p in self.peers]
        with open(os.path.join(self.dir, "stdout.log"), "a") as out:
            self.process = subprocess.Popen(args, stdout=out, stderr=out)
        until(self.answers, f"{self.name} did not start")
        return self

    def stop(self):
        self.process.send_signal(signal.SIGTERM)
        self.process.wait()
        self.process = None

    def answers(self):
        if self.process.poll() is not None:
            fail(f"{self.name} exited")
        try:
            return self.get_info()["status"] == "OK"
        except OSError:
            return False

    def http(self, path, body):
        request = urllib.request.Request(
            f"http://127.0.0.1:{self.rpc_port}{path}", json.dumps(body).encode(), {"Content-Type": "application/json"}
        )
        with urllib.request.urlopen(request, timeout=60) as r:
            return json.load(r)

    def get_info(self):
        return self.http("/get_info", {})

    def rpc(self, method, params=None):
        r = self.http("/json_rpc", {"jsonrpc": "2.0", "id": 0, "method": method, "params": params or {}})
        if "error" in r:
            fail(f"{self.name}: {method}: {r['error']['message']}")
        return r["result"]

    def info(self):
        return self.rpc("pq_migration_info")

    # what has to be the same on every node of one chain
    def state(self):
        i = self.info()
        top = self.rpc("get_last_block_header")["block_header"]["hash"]
        same = "height legacy_root pq_root pq_outputs migrated migrated_amount waiting_amount pq_transfers block_items time supply"
        return {"top": top, **{k: i[k] for k in same.split()}}

    def pool(self):
        return sorted(i["id"] for i in self.rpc("pq_get_pool").get("items", []))

    def block_proofs(self):
        return len(glob.glob(os.path.join(self.dir, "chain", "fake", "pq_items", "*.cover")))

    # as if this item had come long ago; the node must not be running
    def make_old(self, item):
        with open(os.path.join(self.dir, "chain", "fake", "pq_items", item + ".item"), "r+b") as f:
            f.seek(8)  # what it is, then when it came
            f.write(struct.pack("<Q", 1))

    def status(self, *key_images):
        return [s["status"] for s in self.rpc("pq_migration_status", {"key_images": list(key_images)})["statuses"]]

    def mine(self, blocks=1):
        self.rpc("generateblocks", {"amount_of_blocks": blocks, "wallet_address": ADDRESS})

    def summary(self):
        try:
            return f"{self.state()}, pool {self.pool()}"
        except (Exception, SystemExit) as e:
            return f"no answer ({e})"

    def log_lines(self):
        try:
            with open(self.log, errors="replace") as f:
                return [l.rstrip() for l in f if "Synced" not in l and "\tstacktrace\t" not in l]
        except OSError:
            return []

    def logged(self, pattern):
        return any(re.search(pattern, l) for l in self.log_lines())


def commit(amount, r):
    return hashlib.blake2s(
        r + bytes(32), salt=(3).to_bytes(4, "little") + (amount & 0xFFFFFFFF).to_bytes(4, "little"),
        person=(amount >> 32).to_bytes(4, "little") + bytes(4),
    ).digest()


def notes_hash(notes):
    return keccak256(b"pq_notes" + b"".join(len(n).to_bytes(8, "little") + n for n in notes)).hex()


def proof(line, size=0, good=True):
    b = (("" if good else "BAD ") + line + "\n--\n").encode() + os.urandom(16)
    return (b + os.urandom(max(0, size - len(b)))).hex()


def migration(node, amount, key_image=None, path=SEED, size=0, good=True):
    """a request for one migration, and its key image"""
    key_image = key_image or os.urandom(32).hex()
    r, note = os.urandom(32), os.urandom(40)
    line = f"OKB {node.info()['legacy_root']} {notes_hash([note])} 1 {key_image} {os.urandom(32).hex()} {commit(amount, r).hex()} {path} 1"
    return {"proof": proof(line, size, good), "notes": [note.hex()], "amounts": [{"amount": amount, "randomness": r.hex()}]}, key_image


def migrate(node, amount, expect=None, **kw):
    request, key_image = migration(node, amount, **kw)
    m = node.rpc("pq_submit_migration", request)["migrations"][0]
    if (m.get("reason") or None) != expect:
        fail(f"{node.name}: a migration gave '{m.get('reason')}', not '{expect}'")
    return m["id"], key_image


def pay(node, key_images=None, expect=None, lines=None):
    """a payment; what its proof states goes to lines"""
    key_images = key_images or [os.urandom(32).hex()]
    notes = [os.urandom(1131), os.urandom(11)]
    outputs = " ".join(os.urandom(32).hex() for _ in range(4))
    line = f"OKT {node.info()['pq_root']} 1000 {notes_hash(notes)} {len(key_images)} {' '.join(key_images)} 2 {outputs} 1"
    if lines is not None:
        lines.append(line)
    r = node.rpc("pq_submit_transfer", {"proof": proof(line, 400_000), "notes": [n.hex() for n in notes]})
    if (r.get("reason") or None) != expect:
        fail(f"{node.name}: a payment gave '{r.get('reason')}', not '{expect}'")
    return r["id"], key_images


def cover(node, lines, good=True):
    """a block proof in place of the payments' own"""
    return node.rpc("pq_submit_cover", {"proof": proof("\n".join([*lines, f"OKA {len(lines)}"]), 500_000, good)})


def covered(count, *nodes):
    until(lambda: all(n.info()["pq_covered"] == count for n in nodes), f"not {count} covered payments on every node")


def agree(*nodes, seconds=60):
    until(lambda: all(n.state() == nodes[0].state() for n in nodes[1:]), "the nodes do not agree", seconds)


def in_pools(ids, *nodes, seconds=60):
    until(lambda: all(n.pool() == sorted(ids) for n in nodes), f"not in every pool: {sorted(ids)}", seconds)


def main():
    a, b, c = NODES[:3]
    b.start(alone=True)
    b.mine(5)
    b.stop()
    for n in (b, a, c):
        n.start()
    agree(a, b, c)
    # the node that had the longest chain takes itself for synchronized when it meets one with as long a chain
    b.stop()
    b.start()
    until(lambda: all(n.get_info()["synchronized"] for n in (a, b, c)), "the nodes did not find each other")
    agree(a, b, c)
    ok("three nodes in a line, one chain")

    m1, k1 = migrate(a, 10**12)
    in_pools([m1], a, b, c)
    if a.status(k1) + b.status(k1) + c.status(k1) != ["in_pool"] * 3 or c.info()["migrated"] != 0:
        fail("a migration in the pool")
    ok("a migration sent to one node is in every node's pool")
    # another migration of the same output, on the far node
    migrate(c, 10**12, key_image=k1, expect="already migrated")
    c.mine()
    agree(a, b, c)
    in_pools([], a, b, c)
    if a.status(k1) + b.status(k1) + c.status(k1) != ["migrated"] * 3 or a.info()["migrated_amount"] != str(10**12):
        fail("the block did not migrate it everywhere")
    if a.rpc("pq_get_block_items", {"height": a.info()["height"] - 1})["ids"] != [m1]:
        fail("the block does not list it")
    ok("another node's block has it, and all nodes have the same state")

    p1, spent = pay(c)
    in_pools([p1], a, b, c)
    pay(a, spent, expect=f"a key image is used already: {spent[0]}")
    if a.rpc("pq_key_images_spent", {"key_images": spent})["spent"] != [True]:
        fail("a payment in the pool does not count as spent")
    m2, k2 = migrate(a, 5 * 10**11, path=KEYS)
    in_pools([p1, m2], a, b, c)
    a.mine()
    agree(a, b, c)
    if c.info()["pq_transfers"] != 1 or c.status(k2) != ["waiting"] or c.info()["waiting_amount"] != str(5 * 10**11):
        fail("a payment and a migration that waits")
    ok("a payment and a migration by keys go the same way; the same coin twice is refused")

    big, k3 = migrate(a, 7, size=40_000_000)
    in_pools([big], a, b, c)
    b.mine()
    agree(a, b, c)
    if c.status(k3) != ["migrated"]:
        fail("the 40 MB migration")
    ok("a migration of 40 MB, as big as a Polyseed's and more")
    # 50 MB may be in a block here: of two times 30 MB, the second has to wait for the next block
    two = [migrate(a, 7, size=30_000_000)[0] for _ in range(2)]
    in_pools(two, a, b, c)
    c.mine()
    agree(a, b, c)
    in_pools(two[1:], a, b, c)
    c.mine()
    agree(a, b, c)
    in_pools([], a, b, c)
    ok("a block takes only as many MB as allowed; the rest waits for the next")

    # C goes away. What A gets meanwhile, C hears when it is back
    c.stop()
    m4, _ = migrate(a, 8)
    in_pools([m4], a, b)
    c.start()
    in_pools([m4], a, b, c)
    c.stop()
    b.mine()
    p2, _ = pay(b)
    in_pools([p2], a, b)
    b.mine(3)
    m5, _ = migrate(a, 9)
    in_pools([m5], a, b)
    c.start()
    agree(a, b, c)
    in_pools([m5], a, b, c)
    a.mine()
    agree(a, b, c)
    ok("a node that was away gets the pool, and the blocks with what they list")

    # three payments in two blocks, then one block proof for all of them
    lines = []
    ids = [pay(n, lines=lines)[0] for n in (a, c)]
    in_pools(ids, a, b, c)
    b.mine()
    agree(a, b, c)
    third, _ = pay(b, lines=lines)
    in_pools([third], a, b, c)
    c.mine()
    agree(a, b, c)
    before = {n: n.info()["store_bytes"] for n in (a, b, c)}
    if cover(a, lines)["covered"] != 3:
        fail("the block proof does not cover the payments")
    covered(3, a, b, c)
    for n in (a, b, c):
        if not 690_000 < before[n] - n.info()["store_bytes"] < 700_000:
            fail(f"{n.name} went from {before[n]} to {n.info()['store_bytes']} bytes")
    agree(a, b, c)
    ok("a block proof goes to every node, and takes the place of the own proofs of 3 payments")

    # D is new and only knows B, so B has to send it everything. At first D cannot check the block proof
    d = Node("D", 3, [b])
    NODES.append(d)
    open(d.verifier + ".no-block-proofs", "w").close()
    d.start()
    until(lambda: d.logged("PQ item .* refused: .*check block proofs"), "D did not get the block proof")
    if d.get_info()["height"] >= b.get_info()["height"]:
        fail("D took payments it did not check")
    os.remove(d.verifier + ".no-block-proofs")
    agree(a, b, c, d)
    if d.logged("does not send the PQ items it lists"):
        fail("D dropped B, which did nothing wrong")
    covered(3, d)
    if sum("a block proof covers 3 transfers: 0 own proofs dropped, 3 transfers are new" in l for l in d.log_lines()) != 1:
        fail("D did not get the three payments with one block proof")
    if d.info()["store_bytes"] != b.info()["store_bytes"]:
        fail(f"D has {d.info()['store_bytes']} bytes, B {b.info()['store_bytes']}")
    d.stop()
    ok("a new node gets the whole chain and every migration and payment in it, three of them with their block proof")

    # a split: C alone makes one block, A and B two. The same output migrates on both sides, in different ways
    c.stop()
    c.start(alone=True)
    _, both = migrate(c, 11)
    here, k_here = migrate(c, 12)
    # and a payment whose own proof is gone when its block is undone
    lines = []
    p3, _ = pay(c, lines=lines)
    c.mine()
    cover(c, lines)
    migrate(a, 13, key_image=both)
    m6, _ = migrate(a, 14)
    in_pools(a.pool(), a, b)
    if len(a.pool()) != 2:
        fail("the pool on the other side of the split")
    a.mine(2)
    agree(a, b)
    if c.status(both, k_here) != ["migrated", "migrated"]:
        fail("C's side of the split")
    c.stop()
    c.start()
    agree(a, b, c)
    amount = lambda n: n.rpc("pq_migration_status", {"key_images": [both]})["statuses"][0]["amount"]
    if amount(c) != 13:
        fail("after the split C still has its own migration")
    in_pools([here, p3], a, b, c)
    # that payment waited too long on A, so its block proof goes with it, and comes back from the others
    if a.block_proofs() != 2:
        fail(f"A has {a.block_proofs()} block proofs")
    a.stop()
    a.make_old(p3)
    a.start(alone=True)
    if a.pool() != [here] or a.block_proofs() != 1:
        fail(f"an old payment is still there: {a.pool()}, {a.block_proofs()} block proofs")
    a.stop()
    a.start()
    in_pools([here, p3], a, b, c)
    a.mine()
    agree(a, b, c)
    if a.status(k_here) != ["migrated"]:
        fail("the migration of the undone block")
    covered(4, a, b, c)
    ok("a chain split: the longer side counts, and what only the other side had is mined again")

    # a node whose verifier does not work takes nothing, but it stays connected
    open(b.verifier + ".broken", "w").close()
    m7, _ = migrate(a, 15)
    until(lambda: b.logged(f"PQ item .*{m7}.* refused"), "B did not refuse what it cannot check")
    if b.pool() != [] or b.logged("sent wrong PQ item"):
        fail("a node without a working verifier")
    os.remove(b.verifier + ".broken")
    agree(a, b, c)
    # B asks for it once a block lists it
    a.mine()
    agree(a, b, c)
    ok("a node that cannot check a proof keeps its peers, and tries again once a block needs it")
    # and after any block: until then C cannot hear of it, as B is between them
    open(b.verifier + ".broken", "w").close()
    m8, _ = migrate(a, 16)
    until(lambda: b.logged(f"PQ item .*{m8}.* refused"), "B did not refuse what it cannot check")
    os.remove(b.verifier + ".broken")
    c.mine()
    in_pools([m8], a, b, c)
    c.mine()
    agree(a, b, c)
    in_pools([], a, b, c)
    ok("a node that could not check a proof asks for it again after the next block")

    # a wrong block proof: B keeps the payment's own
    lines = []
    p4, _ = pay(b, lines=lines)
    in_pools([p4], a, b, c)
    a.mine()
    agree(a, b, c)
    open(a.verifier + ".lenient", "w").close()
    cover(a, lines, good=False)
    until(lambda: b.logged("sent wrong PQ item"), "B did not notice the wrong block proof")
    if [n.info()["pq_covered"] for n in (a, b, c)] != [5, 4, 4]:
        fail("a wrong block proof")
    ok("a wrong block proof: refused, and its sender dropped")

    # A takes a wrong proof and makes a block with it. The others drop both, and A comes back when their chain is longer
    before = b.state()
    wrong, _ = migrate(a, 10**12, good=False)
    until(lambda: b.logged(f"sent wrong PQ item .*{wrong}"), "B did not notice the wrong proof")
    if b.pool() != [] or a.pool() != [wrong]:
        fail("the wrong proof")
    ok("a wrong proof: refused, and its sender dropped")
    seen = sum("sent wrong PQ item" in l for l in b.log_lines())
    a.mine()
    until(lambda: sum("sent wrong PQ item" in l for l in b.log_lines()) > seen, "B did not look at the wrong block")
    a.stop()
    if b.state() != before or c.state() != before:
        fail("a block with a wrong proof was taken")
    c.mine(2)
    agree(b, c)
    os.remove(a.verifier + ".lenient")
    a.start()
    agree(a, b, c)
    ok("a block with a wrong proof: refused; the node that made it follows the others again")

    # a node on its own that only takes round amounts, until the closing height
    e = Node("E", 3, [], ["--pq-round-amounts", "--pq-keys-close-height", "8"])
    NODES.append(e)
    e.start(alone=True)
    e.mine(5)
    xmr = 10**12
    for amount in (3 * xmr, xmr + 1, xmr // 200, 11):
        migrate(e, amount, expect=NOT_ROUND)
    _, first = migrate(e, 5 * xmr)
    _, second = migrate(e, xmr // 100)
    e.mine()
    e.mine()
    if e.status(first, second) != ["migrated"] * 2 or not e.info()["round_amounts"] or not e.info()["keys_closed"]:
        fail("round amounts")
    # nobody can split coins any more, so every amount goes
    _, third = migrate(e, 3 * xmr)
    e.mine()
    state = e.state()
    e.stop()
    e.start(alone=True)
    if e.status(third) != ["migrated"] or e.state() != state or state["migrated_amount"] != str(8 * xmr + xmr // 100):
        fail(f"round amounts after a restart: {e.state()}")
    e.stop()
    ok("only round amounts migrate, until the closing height")

    # all of it again from the disk
    state = c.state()
    c.stop()
    c.start(alone=True)
    if c.state() != state:
        fail("the state after a restart")
    ok("the same state after a restart")
    print("all PQ relay tests passed")


if len(sys.argv) != 2:
    sys.exit(__doc__)
START = time.time()
BIN = os.path.abspath(sys.argv[1])
DATA = tempfile.mkdtemp()
# any address will do: the one of the functional tests
ADDRESS = "42ey1afDFnn4886T7196doS9GPMzexD9gXpsZJDwVjeRVdFCSoHnv7KPbBeGpzJBzHRCAs9UxqeoyFQMYbqSWYTfJJQAWDm"
NODES = []
try:
    for name in "ABC":
        NODES.append(Node(name, len(NODES), []))
    NODES[0].peers, NODES[1].peers, NODES[2].peers = [NODES[1]], [NODES[0], NODES[2]], [NODES[1]]
    main()
finally:
    for node in NODES:
        if node.process:
            node.process.kill()
            node.process.wait()
    if os.environ.get("KEEP"):
        print(f"kept: {DATA}")
    else:
        shutil.rmtree(DATA, ignore_errors=True)
