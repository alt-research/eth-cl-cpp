# Offline batch replay

`beacon-forks --batch` accepts up to 1,024 independent [branch replays](BRANCH-REPLAY.md)
over standard input. Use it with trusted local commands and files. It starts
no listener. Each command must select `--consensus-only` or `--assume-valid`.
Engine access is disabled before opening any replay or Engine files.

Standalone and batch commands accept a nonempty regular setup file of at
most 2 MiB. Both check the file size on the open stream and reject short
reads and extra bytes. The first successful KZG setup load authenticates the ceremony transcript
and initializes c-kzg. Every subsequent command specifying a setup rereads
its file and compares every byte with that transcript. A missing or altered
file fails even at the same path. A command omitting a setup still has no
KZG verification context. Each command gets its own options, network
configuration, signatures and proofs to verify, fork-choice store, gossip
tracking, availability counters and output buffer.

## Pipe format

Send one command and read the full response before sending the next.

* A request starts with the argument body's decimal byte length and LF.
  Follow it with that exact number of bytes, joining arguments with one
  NUL and omitting the executable name. There is no shell parsing or extra
  terminator. A body must contain 1 to 65,536 bytes and at most 64 arguments.
* A response starts with `STATUS LENGTH` and LF. Read exactly `LENGTH` bytes,
  at most 16 MiB. Status `0` carries the standalone command's stdout,
  including the original JSON lines. Status `1` carries only its stderr
  diagnostic. No observations from a failed replay are published.
* A rejected command leaves the stream ready for another request. A
  malformed length, truncated body or excess command count terminates the
  process with a nonzero exit and a diagnostic on stderr. EOF between
  frames ends a healthy batch with exit status zero. Check every response.

For example, this Python snippet sends one command from `sys.argv[1:]`.
The [test driver](../tests/branch_batch.py) shows repeated requests with
timeouts and exact comparisons against standalone invocations.

```python
import os
import subprocess
import sys

body = b"\0".join(map(os.fsencode, sys.argv[1:]))
request = f"{len(body)}\n".encode() + body
reply = subprocess.check_output(["build/beacon-forks", "--batch"], input=request)
header, output = reply.split(b"\n", 1)
status, size = map(int, header.split())
if len(output) != size:
    raise ValueError("incomplete replay response")
(sys.stderr if status else sys.stdout).buffer.write(output)
sys.exit(status)
```

## Fixture checks

The blob and column gossip tests use one batch per suite. `--jobs` controls
concurrent fixture preparation. Add `--single` to run a fresh CLI process per
replay for comparison.

```sh
python3 -B tests/branch_blob_gossip.py build/beacon-forks --vectors ../eth-cl-refs/vectors/tests --jobs 2
python3 -B tests/branch_column_gossip.py build/beacon-forks --vectors ../eth-cl-refs/vectors/tests --jobs 2
```

The blob suite checks framing limits, rejected commands followed by valid
replays, file replacement at an authenticated path, and exact standalone
output for both a rejected setup and a successful signed fixture. The column
suite can also include the public missed-boundary history using
`--orb-fixture` and `--orb-config`.
