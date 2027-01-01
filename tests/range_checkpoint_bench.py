#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Compare two range requesters against one verified pre-Gloas archive on Linux."""
import argparse
import hashlib
import json
from pathlib import Path
import socket
import subprocess
import tempfile

from range_peer import process, require


def digest(path):
    h = hashlib.sha256()
    with path.open('rb') as src:
        for chunk in iter(lambda: src.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('baseline', 'candidate', 'config', 'start', 'range', 'expected'):
        parser.add_argument(name, type=Path)
    parser.add_argument('--pairs', type=int, default=4)
    parser.add_argument('--threads', type=int, default=8)
    args = parser.parse_args()
    require(args.pairs >= 2 and args.pairs % 2 == 0, 'use an even pair count')
    header, _, *rows = (args.range / 'manifest.tsv').read_text().splitlines()
    _, first, _, trusted, *_ = header.split('\t')
    last, tip, _, root, _ = rows[-1].split('\t')
    expected = digest(args.expected)
    binaries = dict(baseline=args.baseline, candidate=args.candidate)
    print(json.dumps(dict(start=int(first), end=int(last), anchor=trusted, blocks=len(rows),
                          block_root=tip, state_root=root, threads=args.threads,
                          expected_sha256=expected, start_sha256=digest(args.start),
                          binaries={k: digest(v) for k, v in binaries.items()})), flush=True)
    common = ['--config', args.config, '--threads', str(args.threads), '--target-root', tip]
    with tempfile.TemporaryDirectory() as directory, socket.socket(socket.AF_UNIX) as listener:
        tmp = Path(directory)
        peer, output, stats = tmp / 'socket', tmp / 'post.ssz', tmp / 'time'
        listener.bind(str(peer))
        listener.listen(8)
        fd = listener.fileno()
        server = [args.candidate, *common, '--state-root', trusted, '--serve-fd', str(fd),
                  args.start, args.range]
        with process(server, tmp / 'server.log', fd) as (ready, _):
            require(ready == 'archive ready', ready)
            listener.close()
            request = [*common, '--target-slot', last, '--target-state-root', root,
                       '--stream-socket', peer, '--out', output, '--state-root']
            for binary in binaries.values():
                bad = subprocess.run([binary, *request, '0x' + 'ab' * 32, args.start],
                                     capture_output=True, text=True, timeout=120)
                require(bad.returncode == 1 and not output.exists() and 'root' in bad.stderr, bad)
            for pair in range(args.pairs):
                for label in list(binaries)[::1 if pair % 2 == 0 else -1]:
                    cmd = ['/usr/bin/time', '-f', '%e %U %S %M', '-o', stats,
                           binaries[label], *request, trusted, args.start]
                    run = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
                    require(run.returncode == 0, run)
                    report = {line.split()[0]: line.split()[1:] for line in run.stdout.splitlines()}
                    require(report['slot'] == [last] and report['block_root'] == [tip]
                            and report['state_root'] == [root] and report['blocks'] ==
                            [str(len(rows)), 'envelopes', '0', 'engine', 'unchecked'], run)
                    require(digest(output) == expected, 'post-state differs')
                    output.unlink()
                    wall, user, system, rss = stats.read_text().split()
                    print(json.dumps(dict(pair=pair + 1, requester=label, wall_s=float(wall),
                                          user_s=float(user), system_s=float(system),
                                          max_rss_kib=int(rss), exact=True)), flush=True)


if __name__ == '__main__':
    main()
