#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Compare one two-round native requester with two cold starts on overlapping signed ranges."""
import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import subprocess
import tempfile

from branch_gossip import fork_digest
from libp2p_replay import service
from range_checkpoint_bench import digest
from range_light import serve
from orbit import require


def manifest(folder):
    header, _, *rows = (folder / "manifest.tsv").read_text().splitlines()
    _, slot, _, state, *_ = header.split("\t")
    blocks = {int(s): (block, post) for s, block, _, post, _ in
              (row.split("\t") for row in rows)}
    return int(slot), state, blocks


def request(cmd, tmp):
    stats = tmp / "time"
    result = subprocess.run(["/usr/bin/time", "-f", "%e %U %S %M", "-o", stats, *cmd],
                            capture_output=True, text=True, timeout=300)
    require(result.returncode == 0, result)
    wall, user, system, rss = map(float, stats.read_text().split())
    return result.stdout, (wall, user + system, int(rss))


def compare(args, tmp, sockets, ranges):
    binary = args.build / "range-sync"
    with args.start.open("rb") as f:
        raw = f.read(56)
    version = raw[52:56]
    fork = fork_digest(version, raw[8:40], args.blob_epoch, args.max_blobs) + version.hex() + "ff" * 8
    records, cache = tmp / "peers", tmp / "cache"
    with ExitStack() as hosts:
        # The directory orders current-fork peers by node ID. Assign the
        # archive sockets after importing the signed, ephemeral ENRs.
        links = {}
        for i in range(10):
            link = tmp / f"peer-{i}"
            host, _ = hosts.enter_context(service([args.bridge, link, fork, "--both"]))
            links[host.split()[2]] = link
        records.write_text("".join(enr + "\n" for enr in links))
        subprocess.run([args.build / "beacon-peers", "--cache", cache, records],
                       check=True, stdout=subprocess.PIPE, timeout=30)
        order = [line for line in (cache / "peers.enr").read_text().splitlines() if line in links]
        require(len(order) == len(links), "missing peers")
        for i, enr in enumerate(order):
            links[enr].symlink_to(sockets[i // 8])
        prior = None
        for pair in range(args.pairs):
            for joined in ([False, True] if pair % 2 == 0 else [True, False]):
                with tempfile.TemporaryDirectory(dir=tmp) as work:
                    path = Path(work)
                    log = path / "attempts"
                    common = [binary, "--config", args.config, "--threads", str(args.threads),
                              "--peer-cache", cache, "--peer-attempt-log", log, "--allow-loopback",
                              "--current-slot", str(max(ranges[1][2])), "--split-finality", "--attested-head"]
                    state, logs, samples = args.start, [], []
                    for i in range(1 if joined else 2):
                        suffix = ".2" if i else ""
                        out, final = path / ("head" + suffix), path / ("final" + suffix)
                        flags = ["--finality-rounds", "2"] if joined else []
                        text, sample = request([*common, *flags, "--out", out, "--finalized-out", final,
                                                "--state-root", ranges[i][1], state], path)
                        logs.append(text)
                        samples.append(sample)
                        state = final
                    ids = log.read_text().splitlines()
                    require(len(ids) == len(set(ids)) == 10, "peer reuse or missing reservations")
                    lines = "".join(logs).splitlines()
                    fields = ("verified_finality", "finalized_state_root", "attested_head", "slot",
                              "block_root", "state_root", "blocks", "libp2p_peer", "libp2p_finality_peer")
                    data = {k: [s.split()[1:] for s in lines if s.startswith(k + " ")] for k in fields}
                    require(all(len(values) == 2 for values in data.values()), data)
                    require(len(set(v[0] for k in fields[-2:] for v in data[k])) == 4, data)
                    for i, (anchor, _, blocks) in enumerate(ranges):
                        final, head = int(data["verified_finality"][i][0]), int(data["slot"][i][0])
                        require(anchor < final < head < max(blocks) and
                                blocks[final] == (data["verified_finality"][i][1], data["finalized_state_root"][i][0])
                                and blocks[head] == (data["block_root"][i][0], data["state_root"][i][0]) and
                                data["attested_head"][i] == [str(head), blocks[head][0], "unfinalized"] and
                                data["blocks"][i] == [str(sum(s <= head for s in blocks)), "envelopes",
                                                      "0", "engine", "unchecked"], data)
                    outputs = [digest(path / name) for name in ("final", "head", "final.2", "head.2")]
                    require(outputs[0] == digest(args.restart) and outputs[2] == digest(args.expected),
                            "wrong finalized files")
                    require(prior is None or prior == (data, outputs), "different peers, roots or files")
                    prior = data, outputs
                    keys = [int(s.split()[3]) for s in lines if s.startswith("finality_round ")]
                    require((len(keys) == 2 and keys[1] >= keys[0] > 0) if joined else not keys, keys)
                    wall, cpu, rss = zip(*samples)
                    print(json.dumps(dict(pair=pair + 1, joined=joined, wall_s=round(sum(wall), 2),
                                          cpu_s=round(sum(cpu), 2), peak_kib=max(rss), keys=keys,
                                          slots=data["slot"], outputs=outputs)), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("build", "bridge", "config", "start", "first", "restart", "second", "expected"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--blob-epoch", type=int, required=True)
    parser.add_argument("--max-blobs", type=int, required=True)
    parser.add_argument("--threads", type=int, default=8)
    parser.add_argument("--pairs", type=int, default=4)
    args = parser.parse_args()
    ranges = [manifest(folder) for folder in (args.first, args.second)]
    require(ranges[0][2][ranges[1][0]][1] == ranges[1][1], "unlinked anchors")
    require(args.pairs > 0 and args.pairs % 2 == 0, "use an even pair count")
    binary = args.build / "range-sync"
    print(json.dumps(dict(binary=digest(binary), start=digest(args.start), threads=args.threads,
                          anchors=[r[0] for r in ranges], ends=[max(r[2]) for r in ranges])), flush=True)
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        sockets = []
        for i, (state, folder) in enumerate(((args.start, args.first), (args.restart, args.second))):
            _, trusted, blocks = ranges[i]
            cmd = [binary, "--config", args.config, "--threads", str(args.threads),
                   "--current-slot", str(max(ranges[1][2])), "--state-root", trusted,
                   "--target-root", blocks[max(blocks)][0]]
            sockets.append(stack.enter_context(serve(cmd, state, folder)))
        compare(args, Path(tmp), sockets, ranges)


if __name__ == "__main__":
    main()
