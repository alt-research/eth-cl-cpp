#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Check which SSZ files the C++ tests read against the pinned Git trees."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import zipfile

REPOS = ('lighthouse prysm nimbus-eth2 teku lodestar grandine erigon ream '
         'lambda_ethereum_consensus nethermind ethlambda builder-specs').split()
SUFFIXES = ('.ssz', '.ssz_snappy', '.ssz.snappy', '.ssz.zip', '.ssz.gz', '.ssz.zst')
NIMBUS = 'nimbus-eth2/beacon_chain/libnimbus_lc/test_files/genesis.ssz'
MAINNET = 'mainnet/metadata/genesis.ssz'
# erigon/cl/clparams/initial_state/initial_state_test.go
ROOTS = {
    'mainnet': ('00000000', '7e76880eb67bbdc86250aa578958e9d0675e64e714337855204fb5abaaf82c2b'),
    'gnosis': ('00000064', '1511578d6de70428bf3529ab92102f21070694cb205443437fae359a7f220537'),
    'chiado': ('0000006f', 'a48419160f8f146ecaa53d12a5d6e1e6af414a328afdc56b60d5002bb472a077'),
    'sepolia': ('90000069', 'fb9afe32150fa39f4b346be2519a67e2a4f5efcd50a1dc192c3f6b3d013d2798'),
    'bloatnet': ('60364469', 'aef610bf806246b2f1df61e5a02679fb88fda6514e06eaa9188f98bd6bbcb3a9'),
}


def require(ok, why):
    if not ok:
        raise ValueError(why)


def inventory(refs):
    pins = {name: rev for name, _, rev in (line.split() for line in
            Path(__file__).with_name('references.tsv').read_text().splitlines())}
    expected = {}
    for repo in REPOS:
        def git(*args):
            return subprocess.check_output(['git', '-C', refs / repo, *args])
        require(git('rev-parse', 'HEAD').decode().strip() == pins[repo], 'wrong revision ' + repo)
        for row in git('ls-tree', '-rz', 'HEAD').split(b'\0'):
            if not row:
                continue
            attr, path = row.decode().split('\t', 1)
            if not path.lower().endswith(SUFFIXES) or (repo == 'erigon' and not path.startswith('cl/')):
                continue
            if repo == 'ream' and path.startswith('bin/ream/assets/lean/hash-sig-keys/'):
                continue
            if repo == 'ethlambda' and path == 'crates/net/p2p/test_data/signed_block.ssz':
                continue  # Lean devnet 3. Upstream marks this test ignored.
            name = repo + '/' + path
            mode, kind, blob = attr.split()
            if name == NIMBUS:
                require(mode == '120000' and git('show', 'HEAD:' + path) ==
                        b'../../../vendor/mainnet/metadata/genesis.ssz', 'Nimbus link changed')
                require(git('rev-parse', 'HEAD:vendor/mainnet').decode().strip() == pins['mainnet'],
                        'Nimbus mainnet submodule changed')
                blob = subprocess.check_output(['git', '-C', refs / 'mainnet', 'rev-parse',
                                                pins['mainnet'] + ':metadata/genesis.ssz']).decode().strip()
            else:
                require(kind == 'blob' and mode.startswith('100'), 'unexpected file ' + name)
            expected[name] = blob
    return expected


def genesis(build, path, name):
    if name.endswith('.zip'):
        network = path.parent.name
        with zipfile.ZipFile(path) as archive:
            raw = archive.read('genesis.ssz')
    else:
        network = path.name.split('.')[0]
        raw = subprocess.check_output(['zstd', '-dc', path])
    version, root = ROOTS[network]
    config = 'PRESET_BASE: mainnet\n'
    if network in ('gnosis', 'chiado'):
        config += 'SLOTS_PER_EPOCH: 16\nBASE_REWARD_FACTOR: 25\n'
    if network == 'bloatnet':
        for fork in ('ALTAIR', 'BELLATRIX', 'CAPELLA', 'DENEB', 'ELECTRA'):
            config += fork + '_FORK_EPOCH: 0\n'
        config += 'ELECTRA_FORK_VERSION: 0x' + version
    else:
        config += 'GENESIS_FORK_VERSION: 0x' + version
    with tempfile.TemporaryDirectory() as temp:
        d = Path(temp)
        (d / 'config').write_text(config + '\n')
        (d / 'start').write_bytes(raw)
        out = subprocess.check_output([build / 'beacon', 'state', '--config', d / 'config',
                                       '--state-root', '0x' + root, '--out', d / 'end', d / 'start'])
        require(out.startswith(b'slot 0 ') and (d / 'end').read_bytes() == raw, 'genesis ' + name)
    return network, raw


def run(args):
    refs, build = args.refs.resolve(), args.build.resolve()
    expected = json.loads(args.read_inventory.read_text()) if args.read_inventory else inventory(refs)
    raw = json.dumps(expected, sort_keys=True, indent=2) + '\n'
    print('Pinned inventory SHA256', hashlib.sha256(raw.encode()).hexdigest(), flush=True)
    if args.save_inventory:
        args.save_inventory.write_text(raw)
    loaded, copies = set(), {}
    for name, blob in expected.items():
        path = refs / (MAINNET if name == NIMBUS else name)
        require(path.resolve().is_relative_to(refs), 'outside reference tree')
        data = path.read_bytes()
        digest = hashlib.sha1(b'blob %d\0' % len(data) + data).hexdigest()
        require(digest == blob, 'changed fixture ' + name)
        if name.endswith(('.zip', '.zst')):
            net, state = genesis(build, path, name)
            require(copies.setdefault(net, state) == state, 'genesis mismatch ' + net)
            loaded.add(name)
    print(len(loaded), 'compressed genesis states checked across', len(copies), 'networks')
    lines = subprocess.check_output([build / 'clients', refs, '--trace'], text=True).splitlines()
    for line in lines:
        if line.startswith('READ '):
            loaded.add(line[5:])
        else:
            print(line)
    require(lines[-1] == '76 passed, 0 failed', 'client selection changed')
    # The two Ream serialization fixtures are SHA-256 pinned in the C++ tests
    # and tracked separately from the exported SSZ inventory.
    for name in ('block', 'state'):
        require(f'ream/testing/beacon-api/tests/assets/{name}.json' in loaded, 'unread Ream ' + name)
    if MAINNET in loaded:
        loaded.add(NIMBUS)
    missing = set(expected) - loaded
    require(not missing, 'unread SSZ files ' + str(sorted(missing)))
    by_repo = Counter(name.split('/')[0] for name in expected)
    for repo in REPOS:
        print(repo, by_repo[repo], 'SSZ files')
    print(len(expected) - by_repo['builder-specs'], 'verified client SSZ files')
    print(by_repo['builder-specs'], 'verified builder SSZ examples')
    output = subprocess.check_output([build / 'branches', '--teku',
               refs / 'teku/fork-choice-tests/src/integration-test/resources'], text=True)
    print(output.strip())
    require(output.splitlines()[-1] == '32 passed, 0 failed', 'Teku selection changed')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('build', type=Path)
    parser.add_argument('refs', type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--save-inventory', type=Path, help='export pinned file list for a second host')
    mode.add_argument('--read-inventory', type=Path, help='use a trusted export on a fixture-only host')
    run(parser.parse_args())
