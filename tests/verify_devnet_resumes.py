#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Check continuity of recorded paired restarts offline, including changes of transport."""
import json
from pathlib import Path
import re

RESULTS = Path(__file__).resolve().parents[1] / "docs/results"


def verify(prefix, network, chain, anchor, label, stops, native_slots=()):
    initial = json.loads((RESULTS / f"{prefix}-{anchor}.json").read_bytes())
    previous = initial[label]
    slot = initial["slot"] if "slot" in initial else initial["end"]
    source = f"https://beacon.{network}.ethpandaops.io"
    canonical = {}
    for end in stops:
        native = end in native_slots
        route = "native" if native else "resume"
        path = RESULTS / f"{prefix}-{end}-{route}.json"
        row = json.loads(path.read_bytes())

        def check(ok, reason):
            if not ok:
                raise ValueError(f"{path.name} {reason}")

        check(row["network"] == initial["network"] == network and row["chain_id"] == chain
              and row["engine_checked"] is True, "wrong chain or missing execution")
        check(all(re.fullmatch("0x[0-9a-f]{64}", row[k]) for k in ("block_root", "state_root"))
              and all(re.fullmatch("[0-9a-f]{64}", row[k]) for k in ("sha256", "closed_db_sha256")),
              "missing checkpoint identity")
        check(0 < row["blocks"] <= end - slot and row["sampled_head"] >= end
              and 0 < row["executed"] == row["envelopes"] <= row["blocks"] + 1
              and 0 <= row["columns"] <= 64 * row["executed"] and row["columns"] % 64 == 0,
              "inconsistent replay counts")
        base = previous["latest"][0]
        if native:
            before, after = row["prior"], row["after_restart"]
            check(row["source"] == "native libp2p" and row["target_from"] == source
                  and row["anchor"] == slot and row["end"] == end and row["peer_id"]
                  and row["exchanges"] >= row["status_requests"] > 0
                  and row["public_cl_match"] is True and row["public_el_match"] is True
                  and re.fullmatch("[0-9a-f]{64}", row["range_sync_sha256"]), "missing peer evidence")
            # These runs request 64 columns per nonempty bid by root.
            check(0 < row["custody_providers"] <= row["status_requests"] <= row["public_peer_records"]
                  and 0 <= row["column_fallbacks"] <= row["column_requests"]
                  and 0 < row["columns"] <= 64 * row["column_requests"]
                  and row["column_requests"] + row["status_requests"] < row["exchanges"],
                  "inconsistent native custody counters")
        else:
            before, after = row["labels_before"], row["labels_after_restart"]
            check(row["resume_slot"] == row["start"] == slot and row["slot"] == end
                  and row["mode"] == "signed_replay" and row["finality_source"] == source
                  and row["archive_checked"], "missing signed archive replay")
            check(row["first_execution"] == base + 1 and row["last_execution"] == base + row["executed"]
                  and row["last_canonical_execution"] == after["latest"][0], "wrong payload heights")
            check(row["cell_proofs"] >= row["columns"] and row["cell_proofs"] % 64 == 0,
                  "invalid cell coverage")
            if "source_blobs" in row:
                check("blob_recoveries" not in row and row["columns"] == 64 * row["blob_payloads"]
                      and row["blob_payloads"] <= row["blob_batches"] <= row["source_blobs"]
                      <= 6 * row["blob_batches"] and 64 * row["source_blobs"] <= row["cell_proofs"],
                      "inconsistent derived columns")
        check(before == previous and after["latest"][0] - base in (row["executed"], row["executed"] - 1)
              and all(after[tag][0] >= before[tag][0] for tag in ("safe", "finalized")),
              "disconnected execution labels")
        heights = {0}
        for labels in (before, after):
            check(0 < labels["finalized"][0] <= labels["safe"][0] <= labels["latest"][0],
                  "out-of-order execution labels")
            for height, digest in labels.values():
                check(re.fullmatch("0x[0-9a-f]{64}", digest) and canonical.setdefault(height, digest) == digest,
                      "execution hash changed at a previously checked height")
                heights.add(height)
        check(row["public_el_hashes_checked"] == sorted(heights), "missing public height comparison")
        previous, slot = after, end
    print(f"{network} checked {len(stops)} linked restarts through slot {slot}")


if __name__ == "__main__":
    verify("orb-2", "orb-devnet-2", 708091751, "2048-native", "after_restart",
           [2080, 2144, 2240, 2272, 2304, 2400, 2464, 2560, 2656, 2688, 2720, 2752, 2784, 2848, 2912,
            3008, 3136, 3264, 3296, 3360, 3456, 3520, 3616, 3680],
           native_slots={2144, 2272, 2720, 2752, 2912, 3008, 3136, 3360, 3616})
    verify("hegota-1", "hegota-devnet-1", 702633016, "22624-paired", "after",
           [22816, 22944, 23104, 23264, 23392, 23552, 23584, 23680, 23840, 24000, 24160, 24384, 24448,
            24608, 24736, 24896, 25056, 25216, 25280])
