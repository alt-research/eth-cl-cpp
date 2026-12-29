#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Check signed Heze fork choice against Hegota devnet 0 state history and votes."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import tempfile

from orbit import require

START, MISSED, REGULAR, END = 60064, 60096, 60128, 61088
SKIPPED = {60369, 60401, 61027}
HEAD = "0x580a31733331457abd8569c7faad1aa25bd2ae8996fe7033efa238fe85d85891"
POST = "0x0c14c090ed0cc48f69e3d1adf484332386e6c35d68c68ce3fe55942213796677"
FILES = {
    "config.yaml": "843701348657d0f518e8915fe27fc8097457ae7f4094029feca25593b1601e15",
    "start.ssz": "2795d4739882130a702519e606edc68288476362c561726766bf638335e4bdbe",
    "expected.ssz": "a785fcaa8697448eafb9814f066bc232065e4527c56e42b3f0b40d4bfba5c774",
}
# Regression fingerprints for the complete JSONL, including exact confirmations.
# The independent SSZ checks below run first.
OBSERVATIONS = {
    REGULAR: "24fe74388df8f18ceb787e5c58a2fef4a624f752b8881ceb2a03a9b06e3c55a3",
    60371: "7abe6d2d5bb15bec077fc1322ef926af35e8e29ca0fe07f9e748354e2dca89ba",
    END: "82e1ff5540e3dd4e20fe318a129a0db3b7e29fe73745dabd94012b17bc97f4ad",
}


def number(raw, pos, width=8):
    return int.from_bytes(raw[pos:pos + width], "little")


def field(raw, pos=0):
    return raw[number(raw, pos, 4):]


def root(raw, pos):
    return "0x" + raw[pos:pos + 32].hex()


def run(args, tmp):
    data = args.capture.resolve()
    for name, digest in FILES.items():
        require(sha256((data / name).read_bytes()).hexdigest() == digest, f"wrong {name}")
    raw = (data / "expected.ssz").read_bytes()
    # The terminal state holds block and state roots for earlier slots only.
    heads = {s: root(raw, 176 + s % 8192 * 32) for s in range(START - 32, END)}
    states = {s: root(raw, 176 + (8192 + s % 8192) * 32) for s in range(START, END)}
    heads[END], states[END] = HEAD, POST
    blocks = {s: data / f"blocks/{s:012}.ssz" for s in range(START + 1, END + 1)
              if heads[s] != heads[s - 1]}
    envelopes = {s: data / f"envelopes/{s}.ssz" for s in blocks if s not in SKIPPED}
    require(len(blocks) == 972 and len(envelopes) == 969, "unexpected Hegota history")
    positions = {heads[s]: s for s in blocks}
    ordinal = {s: i for i, s in enumerate(blocks)}
    parents, execution, votes = {}, {}, {}
    previous = None
    for s, file in blocks.items():
        block = field(file.read_bytes())
        body = field(block, 80)
        # Heze's bid follows randao, graffiti, five list offsets and the sync aggregate.
        bid = field(field(body, 96 + 32 + 5 * 4 + 160))
        parents[s] = root(bid, 0)
        require(number(block, 0) == number(bid, 164) == s and root(block, 48) == states[s]
                and root(block, 16) == root(bid, 32) == heads[s - 1]
                and (previous is None or parents[s] == previous), f"block or bid mismatch at {s}")
        if s in envelopes:
            with envelopes[s].open("rb") as f:
                envelope = field(f.read(100 + 80 + 540))
            payload = field(envelope)
            previous = root(payload, 472)
            require(root(envelope, 16) == heads[s] and root(envelope, 48) == heads[s - 1]
                    and number(payload, 532) == s and root(payload, 0) == parents[s]
                    and previous == root(bid, 64), f"envelope mismatch at {s}")
        execution[s] = previous
        # The next signed blocks include votes even for missed slots.
        attestations = body[number(body, 136, 4):number(body, 140, 4)]
        for i in range(0, number(attestations, 0, 4), 4):
            vote = field(attestations, i)
            t = number(vote, 4)
            if root(vote, 20) != heads[t]:
                require(t == 60531, "unexpected competing vote")
                continue
            source, target = number(vote, 52), number(vote, 92)
            require(t not in votes and source + 1 == target == t // 32 and root(vote, 60) == heads[source * 32]
                    and root(vote, 100) == heads[target * 32], f"wrong canonical vote at {t}")
            votes[t] = number(vote, 12), source, target, root(vote, 100)
    require(set(votes) == set(range(START, END)), "incomplete canonical votes")
    # No child vote at the terminal slot. Decode current justification and finality.
    current = 176 + 8192 * 64 + 4 + 8 + 65536 * 32 + 8192 * 8 + 8 + 1 + 40
    require(number(raw, 40) == END and number(raw, current) == 1908 and number(raw, current + 40) == 1907
            and root(raw, current + 8) == heads[1908 * 32] and root(raw, current + 48) == heads[1907 * 32],
            "wrong terminal checkpoints")
    votes[END] = 0, number(raw, current), END // 32, HEAD

    config = data / "config.yaml"
    profile = ["--config", config, "--hegota-devnet-0"]
    snapshots = {START: data / "start.ssz"}
    for first, end in [(START, MISSED - 1), (MISSED - 1, MISSED), (MISSED, REGULAR)]:
        snapshots[end] = tmp / f"{end}.ssz"
        options = [*profile, "--quiet", "--threads", "2", "--out", snapshots[end], "--state-root", states[first]]
        if end == MISSED:
            cmd = [args.beacon, "slots", *options, snapshots[first], str(end)]
        else:
            cmd = [args.beacon, "blocks", *options, "--payload-dir", data / "envelopes",
                   "--target-root", heads[end], snapshots[first], *(blocks[s] for s in blocks if first < s <= end)]
        fields = subprocess.check_output(cmd, text=True, timeout=90).split()
        require(fields[fields.index("state_root") + 1] == states[end], f"replay mismatch at {end}")

    def replay(first, last):
        anchor = positions[heads[first]]
        lines = [f"{first} 0 envelope {envelopes[anchor]}", f"{first} 2 observe"]
        for s in range(first + 1, last + 1):
            if s in blocks:
                lines.append(f"{s} 0 block {blocks[s]}")
            if s in envelopes:
                lines.append(f"{s} 1 envelope {envelopes[s]}")
            lines.append(f"{s} 2 observe")
        events = tmp / "events"
        prior = ["--post-block-state", snapshots[anchor]] if anchor < first else []
        cmd = [args.forks, *profile, "--anchor-state-root", states[first], "--anchor-block", blocks[anchor],
               *prior, "--events", events, "--target-block-root", heads[last], "--target-state-root", states[last],
               "--assume-valid", "--assume-available", snapshots[first]]

        def invoke(command, log, error=None):
            events.write_text("\n".join(log) + "\n")
            result = subprocess.run(command, capture_output=True, timeout=300)
            msg = result.stderr.decode()
            require("Sanitizer" not in msg and "runtime error:" not in msg, msg)
            if error:
                require(result.returncode == 1 and not result.stdout and msg.startswith("beacon-forks: ")
                        and error in msg, f"expected {error!r}, got {msg!r}")
            else:
                require(result.returncode == 0, msg)
                return result.stdout

        if first == MISSED:
            wrong = tmp / "wrong.yaml"
            wrong.write_text(config.read_text().replace("0x90389525", "0x90389524"))
            invoke([wrong if x == config else x for x in cmd], lines, "expected the Hegota devnet 0 config")
            invoke([*cmd, "--hegota-devnet-0"], lines, "duplicate option")
            invoke([x for x in cmd if x not in prior], lines, "expected anchor block post-state")
            invoke(cmd, lines[1:], "unknown execution payload timestamp")
            # Corrupt only signature bytes. The authenticated message stays unchanged.
            for file in (blocks[anchor], envelopes[anchor], blocks[first + 1]):
                bad = tmp / "bad.ssz"
                contents = bytearray(file.read_bytes())
                contents[4] ^= 1
                bad.write_bytes(contents)
                invoke([bad if x == file else x for x in cmd],
                       [line.replace(str(file), str(bad)) for line in lines], "invalid BLS signature")
        output = invoke(cmd, lines)
        rows = [json.loads(line) for line in output.splitlines()]
        require(len(rows) == last - first + 1, "missing slot observation")
        floor = anchor
        for s, row in enumerate(rows, first):
            head = positions[heads[s]]
            index, source, epoch, target = votes[s]
            final = max(first // 32, epoch - 2)
            base = positions[heads[final * 32]]
            confirmed = positions[row["confirmed"]]
            # Confirmation can lag by several slots. Each safe label commits
            # to the confirmed bid's parent, including across a skipped bid.
            require(base <= confirmed <= max(anchor, s - 1), f"confirmation outside retained ancestry at {s}")
            expected = dict(slot=s, head_slot=head, head=heads[s], state=states[head],
                            branch="empty" if head in SKIPPED else "full", index=index, source_epoch=source,
                            target_epoch=epoch, target_root=target, finalized_epoch=final, execution=execution[head],
                            safe=parents[confirmed], finalized=parents[base], confirmed=heads[confirmed],
                            retained=ordinal[head] - ordinal[base] + 1, removed=ordinal[base] - ordinal[floor],
                            availability="assumed", execution_mode="assumed", verified=s == last)
            require(row == expected and all(type(row[k]) is type(v) for k, v in expected.items()),
                    f"unexpected observation {s}: {row} vs {expected}")
            floor = base
        digest = sha256(output).hexdigest()
        require(digest == OBSERVATIONS[last], f"changed fork-choice trace through {last}: {digest}")
        print(f"Heze {first}–{last}: {len(rows)} observations, {sum(r['removed'] for r in rows)} pruned, "
              f"{max(r['retained'] for r in rows)} peak retained, {rows[-1]['retained']} remaining, {digest}")

    replay(MISSED, REGULAR)
    replay(REGULAR, END if args.full else 60371)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("forks", "beacon", "capture"):
        parser.add_argument(arg, type=Path)
    parser.add_argument("--full", action="store_true",
                        help="extend the regular checkpoint replay through slot 61088 and all three skipped bids")
    with tempfile.TemporaryDirectory() as directory:
        run(parser.parse_args(), Path(directory))
