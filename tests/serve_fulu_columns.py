#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Check signed Fulu archive custody and native PeerDAS replies on local Unix streams."""
import argparse
from pathlib import Path
import selectors
import socket
from struct import pack
import subprocess
import tempfile

from branch_gossip import fork_digest
from branch_slashing_gossip import uncompressed
from orbit import require
from range_columns import BY_RANGE, BY_ROOT
from range_light import frame, invalid_request, method, query, serve
from rest_blobs import encoded
from rest_fulu_columns import ANCHOR, FIRST, HEAD, archive


def by_root(*requests):
    offsets, identifiers = bytearray(), bytearray()
    for root, indices in requests:
        offsets += pack("<I", len(requests) * 4 + len(identifiers))
        identifiers += pack(f"<32sI{len(indices)}Q", bytes.fromhex(root[2:]), 36, *indices)
    return bytes(offsets + identifiers)


def by_range(slot, count, indices):
    return pack(f"<QQI{len(indices)}Q", slot, count, 20, *indices)


def reject(server, initial, source, reason):
    # Require the listener to remain unpublished, including a late failure
    # after valid columns have been admitted for an earlier block.
    with tempfile.TemporaryDirectory(dir="/tmp") as work, socket.socket(socket.AF_UNIX) as listener:
        listener.bind(str(Path(work) / "archive"))
        listener.listen(1)
        fd = listener.fileno()
        cmd = [*server, "--serve-fd", str(fd), initial, source]
        with subprocess.Popen(cmd, pass_fds=(fd,), text=True, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE) as proc:
            try:
                with selectors.DefaultSelector() as events:
                    events.register(proc.stdout, selectors.EVENT_READ)
                    require(events.select(90) and not proc.stdout.readline(), f"published after {reason}")
                out, err = proc.communicate(timeout=10)
                require(proc.returncode == 1 and not out and err.startswith("range-sync ") and
                        reason in err and "Sanitizer" not in err and "runtime error:" not in err,
                        f"expected {reason}, got {err}")
            finally:
                if proc.poll() is None:
                    proc.terminate()


def run(args, tmp):
    # The pinned two-block fixture and replay are identical to the REST
    # regression. Only beacon and range-sync are executed here.
    config, directory, last_file, rows = archive(args, tmp)
    initial = config[config.index("--archive-state") + 1]
    cfg = config[config.index("--config") + 1]
    source = last_file.parent.parent
    base = [args.build / "range-sync", "--config", cfg, "--state-root", ANCHOR, "--target-root", HEAD,
            "--threads", "2", "--archive-columns", directory, "--require-columns", args.setup]
    state = uncompressed(initial.read_bytes())
    context = fork_digest(state[52:56], state[8:40], blob_epoch=0, max_blobs=9)
    require(context == "fdb20282", "unexpected minimal Fulu digest")
    prefix = b"\0" + bytes.fromhex(context)
    held = {1: [0, 9, 62, 127], 2: list(range(128))}
    chunks = {(slot, i): prefix + frame(rows[slot][i]) for slot in held for i in held[slot]}
    for slot in held:
        (directory / f"{slot}.ssz").write_bytes(encoded([rows[slot][i] for i in reversed(held[slot])]))

    with serve(base, initial, source, light=False) as peer:
        invalid_request(peer, BY_ROOT, by_root((FIRST, [128])))
        invalid_request(peer, BY_RANGE, by_range(1, 2, [0, 128]))
        require(query(peer, BY_ROOT, by_root((ANCHOR, [0]), (FIRST, [8]))) == b"",
                "served an unknown root or an unheld index")
        require(query(peer, BY_RANGE, by_range(1, 1, [8])) == b"", "invented local custody")
        require(query(peer, BY_RANGE, by_range(1, 2, list(reversed(range(128))))) ==
                b"".join(chunks.values()), "wrong Fulu range slot, index order, digest or SSZ")
        require(query(peer, BY_RANGE, by_range(2, 1, [127, 9])) == chunks[2, 9] + chunks[2, 127],
                "missing terminal Fulu columns")
        body = by_root((HEAD, [127, 8]), (ANCHOR, [9]), (FIRST, [62, 3]), (HEAD, [8, 4]))
        expected = chunks[2, 127] + chunks[2, 8] + chunks[1, 62] + chunks[2, 4]
        require(query(peer, BY_ROOT, body) == expected, "wrong mixed or repeated Fulu root lookup")
        terminal = directory / "2.ssz"
        terminal.unlink()
        require(query(peer, BY_ROOT, body) == expected, "reopened an admitted column file")
        require(query(peer, method("beacon_blocks_by_root", 2), bytes.fromhex(HEAD[2:])) ==
                prefix + frame(last_file.read_bytes()), "column requests affected signed block serving")

    with serve(base, initial, source, light=True) as peer:
        require(query(peer, BY_RANGE, by_range(1, 2, [9])) == chunks[1, 9],
                "missing custody changed the light archive's historical replies")
        require(query(peer, BY_ROOT, by_root((HEAD, [9]))) == b"", "served absent terminal data")

    for offset, failure in ((20, "wrong signed Fulu column header"),    # slot
                            (132, "wrong signed Fulu column header"),   # signature
                            (228, "invalid Fulu commitments branch"),
                            (4452, "wrong Fulu column commitments"),
                            (356, "invalid responder column proof"),   # cell
                            (4548, "invalid responder column proof")):
        bad = bytearray(rows[2][7])
        bad[offset] ^= 1
        terminal.write_bytes(encoded([rows[2][1], bad]))
        reject(base, initial, source, failure)
    terminal.write_bytes(encoded([rows[1][1]]))
    reject(base, initial, source, "wrong signed Fulu column header")
    terminal.unlink()
    (directory / "0.ssz").write_bytes(encoded([rows[1][1]]))
    reject(base, initial, source, "archive columns require a verified column block")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("--vectors", type=Path, required=True)
    parser.add_argument("--setup", type=Path, default=Path(".deps/c-kzg/src/trusted_setup.txt"))
    with tempfile.TemporaryDirectory() as folder:
        run(parser.parse_args(), Path(folder))
    print("Fulu PeerDAS archive served 132 checked columns on two signed blocks by range and root.")
