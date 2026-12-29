#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Independently regenerate tests/ream_api.inc commitments from pinned Ream.

This small reference encoder is specific to the two mainnet-preset Beacon API
examples in Ream's testing/beacon-api/tests/serialization.rs. It does not call
the C++ codec or use Ream implementation code.
"""
import argparse
import hashlib
import json
from pathlib import Path


def h(data):
    return hashlib.sha256(data).digest()


def le(n, width=32):
    return int(n).to_bytes(width, "little")


def tree(nodes, limit):
    """SSZ Merkle root with zero subtrees for the unused capacity."""
    nodes = list(nodes)
    assert len(nodes) <= limit
    zero = bytes(32)
    if not nodes:
        nodes = [zero]
    for _ in range((limit - 1).bit_length()):
        if len(nodes) % 2:
            nodes.append(zero)
        nodes = [h(x + y) for x, y in zip(nodes[::2], nodes[1::2])]
        zero = h(zero + zero)
    root, = nodes
    return root


def packed(data, size):
    return tree((data[i:i + 32].ljust(32, b"\x00") for i in range(0, len(data), 32)), (size + 31) // 32)


def encode(fields):
    offset = sum(4 if variable else len(raw) for raw, _, variable in fields)
    head, tail = [], []
    for raw, _, variable in fields:
        if variable:
            head.append(le(offset, 4))
            tail.append(raw)
            offset += len(raw)
        else:
            head.append(raw)
    return b"".join(head + tail)


def build(schema, x):
    """Return serialization, root, and whether this field needs an SSZ offset."""
    if isinstance(schema, dict):
        assert schema.keys() == x.keys(), (schema.keys() - x.keys(), x.keys() - schema.keys())
        fields = [build(kind, x[name]) for name, kind in schema.items()]
        return encode(fields), tree((r for _, r, _ in fields), len(fields)), any(v for _, _, v in fields)
    if isinstance(schema, tuple):
        kind, limit, vector = schema
        assert (len(x) == limit if vector else len(x) <= limit)
        fields = [build(kind, y) for y in x]
        raw = encode(fields)
        root = packed(raw, kind * limit) if isinstance(kind, int) else tree((r for _, r, _ in fields), limit)
        return raw, root if vector else h(root + le(len(x))), not vector
    if isinstance(schema, int):
        raw = le(x, schema)
        return raw, packed(raw, schema), False
    assert x.startswith("0x")
    raw = bytes.fromhex(x[2:])
    if schema == "bitlist":
        assert raw == b"\x01"  # This fixture's bitlist is empty.
        return raw, h(packed(b"", 2**17 // 8) + le(0)), True
    if schema in ("extra", "transaction"):
        return raw, h(packed(raw, 32 if schema == "extra" else 2**30) + le(len(raw))), True
    assert schema == "hex"
    return raw, packed(raw, len(raw)), False


def vec(kind, size):
    return kind, size, True


def seq(kind, cap):
    return kind, cap, False


def signed(message):
    return dict(message=message, signature=X)


# Fixed byte fields, little-endian uint64, and mainnet preset bounds.
X, U = "hex", 8
checkpoint = dict(epoch=U, root=X)
eth1 = dict(deposit_root=X, deposit_count=U, block_hash=X)
header = dict(slot=U, proposer_index=U, parent_root=X, state_root=X, body_root=X)
att = dict(slot=U, index=U, beacon_block_root=X, source=checkpoint, target=checkpoint)
indexed = dict(attesting_indices=seq(U, 2**17), data=att, signature=X)
deposit = dict(pubkey=X, withdrawal_credentials=X, amount=U, signature=X)
sync = dict(pubkeys=vec(X, 512), aggregate_pubkey=X)
payload = dict(parent_hash=X, fee_recipient=X, state_root=X, receipts_root=X, logs_bloom=X, prev_randao=X,
               block_number=U, gas_limit=U, gas_used=U, timestamp=U, extra_data="extra", base_fee_per_gas=32, block_hash=X)
gas = dict(blob_gas_used=U, excess_blob_gas=U)
withdrawal = dict(index=U, validator_index=U, address=X, amount=U)
requests = dict(deposits=seq(dict(**deposit, index=U), 8192),
                withdrawals=seq(dict(source_address=X, validator_pubkey=X, amount=U), 16),
                consolidations=seq(dict(source_address=X, source_pubkey=X, target_pubkey=X), 2))
body = dict(randao_reveal=X, eth1_data=eth1, graffiti=X,
            proposer_slashings=seq(dict(signed_header_1=signed(header), signed_header_2=signed(header)), 16),
            attester_slashings=seq(dict(attestation_1=indexed, attestation_2=indexed), 1),
            attestations=seq(dict(aggregation_bits="bitlist", data=att, signature=X, committee_bits=X), 8),
            deposits=seq(dict(proof=vec(X, 33), data=deposit), 16),
            voluntary_exits=seq(signed(dict(epoch=U, validator_index=U)), 16),
            sync_aggregate=dict(sync_committee_bits=X, sync_committee_signature=X),
            execution_payload=dict(**payload, transactions=seq("transaction", 2**20),
                                   withdrawals=seq(withdrawal, 16), **gas),
            bls_to_execution_changes=seq(signed(dict(validator_index=U, from_bls_pubkey=X, to_execution_address=X)), 16),
            blob_kzg_commitments=seq(X, 4096), execution_requests=requests)
block = signed(dict(slot=U, proposer_index=U, parent_root=X, state_root=X, body=body))
validator = dict(pubkey=X, withdrawal_credentials=X, effective_balance=U, slashed=1,
                 activation_eligibility_epoch=U, activation_epoch=U, exit_epoch=U, withdrawable_epoch=U)
state = dict(genesis_time=U, genesis_validators_root=X, slot=U,
             fork=dict(previous_version=X, current_version=X, epoch=U), latest_block_header=header,
             block_roots=vec(X, 8192), state_roots=vec(X, 8192), historical_roots=seq(X, 2**24),
             eth1_data=eth1, eth1_data_votes=seq(eth1, 2048), eth1_deposit_index=U,
             validators=seq(validator, 2**40), balances=seq(U, 2**40),
             randao_mixes=vec(X, 65536), slashings=vec(U, 8192),
             previous_epoch_participation=seq(1, 2**40), current_epoch_participation=seq(1, 2**40),
             justification_bits=X, previous_justified_checkpoint=checkpoint,
             current_justified_checkpoint=checkpoint, finalized_checkpoint=checkpoint,
             inactivity_scores=seq(U, 2**40), current_sync_committee=sync, next_sync_committee=sync,
             latest_execution_payload_header=dict(**payload, transactions_root=X, withdrawals_root=X, **gas),
             next_withdrawal_index=U, next_withdrawal_validator_index=U,
             historical_summaries=seq(dict(block_summary_root=X, state_summary_root=X), 2**24),
             deposit_requests_start_index=U, deposit_balance_to_consume=U, exit_balance_to_consume=U,
             earliest_exit_epoch=U, consolidation_balance_to_consume=U, earliest_consolidation_epoch=U,
             pending_deposits=seq(dict(**deposit, slot=U), 2**27),
             pending_partial_withdrawals=seq(dict(validator_index=U, amount=U, withdrawable_epoch=U), 2**27),
             pending_consolidations=seq(dict(source_index=U, target_index=U), 2**18),
             proposer_lookahead=vec(U, 64))


def main(refs):
    assets = refs / "ream/testing/beacon-api/tests/assets"
    expected = Path(__file__).with_name("ream_api.inc").read_text()
    for name, schema in (("block", block), ("state", state)):
        raw = (assets / (name + ".json")).read_bytes()
        obj = json.loads(raw)["data"]
        data, root, _ = build(schema, obj)
        checks = {"json_sha256": h(raw), "ssz_sha256": h(data), "root": root}
        if name == "block":
            checks["body"] = build(body, obj["message"]["body"])[1]
        print(name, len(data), "SSZ bytes")
        for label, digest in checks.items():
            print(" ", label, digest.hex())
            if digest.hex() not in expected:
                raise SystemExit(f"mismatched {name} {label} in ream_api.inc")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("refs", type=Path)
    main(parser.parse_args().refs)
