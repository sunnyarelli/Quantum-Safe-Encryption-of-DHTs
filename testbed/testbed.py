"""Multi-process network testbed for fork detection with real records over real sockets.

    python -m testbed.testbed run [--replicas 10] [--members 30] [--split even|one] [--quorum 1]
                                  [--delay-ms 20 150] [--loss 0.05] [--churn 0.1] [--seed 0]
                                  [--lenient]

Every storage node and every member is a separate OS process with its own TCP endpoint on
127.0.0.1. Records travel as their `to_bytes` encodings and are decoded and validated by the
receiver (`acdht.wire`); nothing is shared in memory. Network conditions are injected at the
sender: each message waits a one-way delay drawn uniformly from [lo, hi] ms and is lost with
probability `loss` (the exchange then times out). Churn takes each node offline for random
periods so that on average a fraction `churn` of nodes is unreachable; an offline node refuses
connections and does not gossip, and it keeps its store when it returns.

Nodes run push-pull anti-entropy with one random peer every GOSSIP seconds. Members fetch the
(G, 1) slot from `quorum` home replicas every POLL seconds with random phase, exactly as in
`acdht.fork_sim`, so wall-clock times divided by GOSSIP are comparable with its rounds.
Members use strict quorum reads; `lenient` restores the first implementation, which accepted
a key when every reply that arrived agreed, even if loss or downtime left fewer than q.
"""
import argparse
import asyncio
import json
import os
import random
import socket
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from acdht.group import Agent, GroupAdmin, GroupError, GroupView, SIG_HYBRID, StorageNode
from acdht.wire import decode_epoch, decode_fork, decode_policy

GOSSIP, POLL, TIMEOUT_S, START_SLACK = 1.0, 3.0, 2.0, 15.0
SLOT_EPOCH = 1
PUT, SYNC, GET = 1, 2, 3


# ---------------------------------------------------------------- framing

def _part(b: bytes) -> bytes:
    return struct.pack(">I", len(b)) + b


def encode_state(rec, proof) -> bytes:
    """[u16 wraps][record or empty][fork proof or empty]."""
    rec_b = rec.to_bytes() if rec is not None else b""
    nw = len(rec.wraps) if rec is not None else 0
    return struct.pack(">H", nw) + _part(rec_b) + _part(proof.to_bytes() if proof is not None else b"")


def decode_state(buf: bytes):
    (nw,) = struct.unpack(">H", buf[:2])
    i = 2
    (n,) = struct.unpack(">I", buf[i:i + 4]); rec_b = buf[i + 4:i + 4 + n]; i += 4 + n
    (n,) = struct.unpack(">I", buf[i:i + 4]); pf_b = buf[i + 4:i + 4 + n]
    return (decode_epoch(rec_b, nw) if rec_b else None), (decode_fork(pf_b) if pf_b else None)


class Net:
    """Sender-side network emulation for one process."""

    def __init__(self, delay_ms, loss, rng):
        self.lo, self.hi = delay_ms[0] / 1000, delay_ms[1] / 1000
        self.loss, self.rng = loss, rng
        self.sent = self.lost = self.bytes = 0

    async def send(self, writer, kind: int, body: bytes):
        self.sent += 1
        await asyncio.sleep(self.rng.uniform(self.lo, self.hi))
        if self.rng.random() < self.loss:
            self.lost += 1
            return
        frame = bytes([kind]) + body
        self.bytes += len(frame)
        writer.write(struct.pack(">I", len(frame)) + frame)
        await writer.drain()


async def recv(reader):
    (n,) = struct.unpack(">I", await reader.readexactly(4))
    frame = await reader.readexactly(n)
    return frame[0], frame[1:]


async def request(net, port, kind, body):
    """One request/response exchange; None on refusal, loss or timeout."""
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection("127.0.0.1", port), TIMEOUT_S)
    except (OSError, asyncio.TimeoutError):
        return None
    try:
        await net.send(writer, kind, body)
        _, reply = await asyncio.wait_for(recv(reader), TIMEOUT_S)
        return reply
    except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError):
        return None
    finally:
        writer.close()


# ---------------------------------------------------------------- roles

def load_scenario(path):
    sc = json.loads(Path(path).read_text())
    sc["policy"] = decode_policy(bytes.fromhex(sc["policy"]))
    return sc


async def node_main(sc, idx):
    rng = random.Random(sc["seed"] * 1000 + idx)
    net = Net(sc["delay_ms"], sc["loss"], rng)
    store = StorageNode()
    store.put_policy(sc["policy"])
    slot = (sc["policy"].group_id, SLOT_EPOCH)
    t0, ports = sc["t0"], sc["node_ports"]
    state = {"down": False, "first_proof": None, "invalid": 0}

    def absorb(rec, proof):
        try:
            if proof is not None:
                store.put_fork(proof)
            if rec is not None:
                store.put_epoch(rec)
        except GroupError:
            state["invalid"] += 1
        if state["first_proof"] is None and slot in store.forks and time.time() >= t0:
            state["first_proof"] = time.time() - t0

    def mine():
        return encode_state(store.epochs.get(slot), store.forks.get(slot))

    async def handle(reader, writer):
        try:
            if state["down"]:
                return
            kind, body = await asyncio.wait_for(recv(reader), TIMEOUT_S)
            if kind == PUT:
                for chunk in json.loads(body):
                    rec = decode_epoch(bytes.fromhex(chunk["rec"]), chunk["nw"])
                    store.put_epoch(rec)
                await net.send(writer, PUT, b"ok")
            elif kind == SYNC:
                absorb(*decode_state(body))
                await net.send(writer, SYNC, mine())
            elif kind == GET:
                await net.send(writer, GET, mine())
        except (GroupError, ValueError, struct.error):     # malformed body from a peer
            state["invalid"] += 1
        except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError):
            pass
        finally:
            writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", ports[idx])
    print(json.dumps({"ready": idx}), flush=True)

    async def churn():
        if sc["churn"] <= 0:
            return
        mean_down = 4.0
        mean_up = mean_down * (1 - sc["churn"]) / sc["churn"]
        state["down"] = rng.random() < sc["churn"]
        while True:
            await asyncio.sleep(rng.expovariate(1 / (mean_down if state["down"] else mean_up)))
            state["down"] = not state["down"]

    await asyncio.sleep(max(0.0, t0 - time.time()))
    asyncio.ensure_future(churn())
    await asyncio.sleep(rng.uniform(0, GOSSIP))
    deadline = t0 + sc["duration"]
    while time.time() < deadline:
        if not state["down"]:
            peer = rng.choice([p for k, p in enumerate(ports) if k != idx])
            reply = await request(net, peer, SYNC, mine())
            if reply is not None:
                try:
                    absorb(*decode_state(reply))
                except (GroupError, ValueError, struct.error):
                    state["invalid"] += 1
        await asyncio.sleep(GOSSIP)
    server.close()
    print(json.dumps({"node": idx, "first_proof": state["first_proof"], "invalid": state["invalid"],
                      "sent": net.sent, "lost": net.lost, "bytes": net.bytes}), flush=True)


async def member_main(sc, idx):
    rng = random.Random(sc["seed"] * 1000 + 500 + idx)
    net = Net(sc["delay_ms"], sc["loss"], rng)
    me = Agent(bytes.fromhex(sc["member_seeds"][idx]))
    view = GroupView(me, sc["policy"])
    e0 = bytes.fromhex(sc["e0"])
    view.ingest_epoch(decode_epoch(e0, sc["e0_wraps"]))
    home = [sc["node_ports"][i] for i in sc["homes"][idx]]
    need = 1 if sc.get("lenient") else len(home)
    t0 = sc["t0"]
    accepted = revoked = None
    await asyncio.sleep(max(0.0, t0 - time.time()) + rng.uniform(0, POLL))
    while time.time() < t0 + sc["duration"] and revoked is None:
        replies = await asyncio.gather(*(request(net, p, GET, b"") for p in home))
        states = []
        for rep in replies:
            if rep is not None:
                try:
                    states.append(decode_state(rep))
                except (GroupError, ValueError, struct.error):
                    pass
        now = time.time() - t0
        proof = next((pf for _, pf in states if pf is not None), None)
        recs = {r.digest(): r for r, _ in states if r is not None}
        try:
            if proof is not None:
                view.ingest_fork(proof)
                revoked = now
            elif len(recs) > 1:
                a, b = list(recs.values())[:2]
                view.ingest_epoch(a)
                view.ingest_epoch(b)                 # derives and applies the fork proof
                revoked = now
            elif SLOT_EPOCH not in view.epochs and sum(r is not None for r, _ in states) >= need:
                # strict quorum read: accept only once all q home replicas answered and agree
                # (lenient: once at least one answered and all answers agree)
                view.ingest_epoch(next(iter(recs.values())))
                if SLOT_EPOCH in view.keys:
                    accepted = now
        except GroupError:
            pass
        await asyncio.sleep(POLL)
    print(json.dumps({"member": idx, "accepted": accepted, "revoked": revoked,
                      "sent": net.sent, "lost": net.lost}), flush=True)


# ---------------------------------------------------------------- coordinator

def free_ports(n):
    socks = [socket.socket() for _ in range(n)]
    for s in socks:
        s.bind(("127.0.0.1", 0))
    ports = [s.getsockname()[1] for s in socks]
    for s in socks:
        s.close()
    return ports


async def put_initial(sc, records_for):
    net = Net((0, 0), 0.0, random.Random(0))
    for i, port in enumerate(sc["node_ports"]):
        body = json.dumps([{"rec": r.to_bytes().hex(), "nw": len(r.wraps)} for r in records_for(i)]).encode()
        for _ in range(50):
            if await request(net, port, PUT, body) == b"ok":
                break
            await asyncio.sleep(0.2)
        else:
            raise RuntimeError(f"node {i} did not accept its initial records")


def run(replicas=10, members=30, split="even", quorum=1, delay_ms=(20, 150), loss=0.05, churn=0.1,
        seed=0, duration=40.0, lenient=False):
    rng = random.Random(seed)
    admin = Agent()
    agents = [Agent() for _ in range(members)]
    ga = GroupAdmin(admin, sig_suite=SIG_HYBRID)
    e0 = ga.create([a.card for a in agents])
    rec_a, rec_b = ga.build_epoch(), ga.build_epoch()
    n_b = max(1, round(0.5 * replicas)) if split == "even" else 1
    sc = {"policy": ga.policy.to_bytes().hex(), "e0": e0.to_bytes().hex(), "e0_wraps": len(e0.wraps),
          "member_seeds": [a.seed.hex() for a in agents], "node_ports": free_ports(replicas),
          "homes": [rng.sample(range(replicas), quorum) for _ in agents],
          "delay_ms": list(delay_ms), "loss": loss, "churn": churn, "seed": seed,
          "duration": duration, "lenient": lenient, "t0": time.time() + START_SLACK}
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "scenario.json"
        path.write_text(json.dumps(sc))
        env = {**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[1])}
        cmd = [sys.executable, "-m", "testbed.testbed"]
        procs = []
        try:
            procs += [subprocess.Popen(cmd + ["node", str(path), str(i)], stdout=subprocess.PIPE, env=env, text=True)
                      for i in range(replicas)]
            for p in procs:
                p.stdout.readline()                          # ready
            asyncio.run(put_initial(sc, lambda i: [e0, rec_b if i < n_b else rec_a]))
            if time.time() > sc["t0"]:
                raise RuntimeError("start-up took longer than START_SLACK")
            procs += [subprocess.Popen(cmd + ["member", str(path), str(i)], stdout=subprocess.PIPE, env=env, text=True)
                      for i in range(members)]
            out = [json.loads(p.communicate(timeout=duration + START_SLACK + 30)[0].strip().splitlines()[-1])
                   for p in procs]
        finally:
            for p in procs:                                  # no-op for processes that already exited
                if p.poll() is None:
                    p.kill()
                p.wait()
                if p.stdout:
                    p.stdout.close()
    nodes = [o for o in out if "node" in o]
    mems = [o for o in out if "member" in o]
    proof_t = [o["first_proof"] for o in nodes]
    revoke_t = [o["revoked"] for o in mems]
    sent = sum(o["sent"] for o in out)
    return {
        "replicas": replicas, "members": members, "split": split, "quorum": quorum, "lenient": lenient,
        "delay_ms": list(delay_ms), "loss": loss, "churn": churn, "seed": seed,
        "all_replicas_proof_s": max(proof_t) if None not in proof_t else None,
        "accepted_fraction": sum(o["accepted"] is not None for o in mems) / members,
        "all_members_revoked_s": max(revoke_t) if None not in revoke_t else None,
        "messages": sent, "lost_fraction": sum(o["lost"] for o in out) / max(1, sent),
        "node_bytes": sum(o["bytes"] for o in nodes), "invalid": sum(o["invalid"] for o in nodes),
    }


def main(argv=None):
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    for role in ("node", "member"):
        p = sub.add_parser(role)
        p.add_argument("scenario")
        p.add_argument("index", type=int)
    p = sub.add_parser("run")
    p.add_argument("--replicas", type=int, default=10)
    p.add_argument("--members", type=int, default=30)
    p.add_argument("--split", choices=("even", "one"), default="even")
    p.add_argument("--quorum", type=int, default=1)
    p.add_argument("--delay-ms", type=float, nargs=2, default=(20, 150))
    p.add_argument("--loss", type=float, default=0.05)
    p.add_argument("--churn", type=float, default=0.1)
    p.add_argument("--seed", type=int, default=0)
    p.add_argument("--duration", type=float, default=40.0)
    p.add_argument("--lenient", action="store_true")
    a = ap.parse_args(argv)
    if a.cmd == "node":
        asyncio.run(node_main(load_scenario(a.scenario), a.index))
    elif a.cmd == "member":
        asyncio.run(member_main(load_scenario(a.scenario), a.index))
    else:
        print(json.dumps(run(a.replicas, a.members, a.split, a.quorum, tuple(a.delay_ms), a.loss,
                             a.churn, a.seed, a.duration, a.lenient)))


if __name__ == "__main__":
    main()
