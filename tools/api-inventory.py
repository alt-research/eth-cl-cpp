#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Compare pinned OpenAPI operations with recognizable beacon-rest dispatch branches."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
REVISION = "21bc2c853978ec286b85a98e0eaf07546048d4d5"
DEFINITIONS = "9724832e9030ab17804900e3213fc077477a90b1b3c3e47e409ff164cc747b18"
INDEX = "beacon-node-oapi.yaml"
BASELINE = ROOT / "docs/BEACON-API-COVERAGE.md"


def require(ok, why):
    if not ok:
        raise ValueError(why)


def template(path):
    """Only a whole path segment may be a parameter. Keep versions and literal suffixes."""
    require(re.fullmatch(r"/eth/v[0-9]+(?:/(?:[a-zA-Z0-9._-]+|\{[a-zA-Z0-9_]+\}))+", path),
            f"unsupported path {path}")
    return re.sub(r"\{[^}]+\}", "{}", path)


def definitions(read):
    # This pin uses one local YAML path-item reference per path. Restrict
    # parsing to that format. Never follow schema references or remote URLs.
    hashes = {}

    def lines(name):
        data = read(name)
        hashes[name] = sha256(data).digest()
        return [s.rstrip() for s in data.decode().splitlines()
                if s.strip() and not s.lstrip().startswith("#")]

    index = lines(INDEX)
    require(index.count("paths:") == 1, "expected one paths mapping")
    items = []
    for line in index[index.index("paths:") + 1:]:
        if not line.startswith(" "):
            break
        items.append(line)
    require(items and len(items) % 2 == 0, "expected path and reference pairs")
    operations = {}
    for path, ref in zip(items[::2], items[1::2]):
        match = re.fullmatch(r"  (/eth/[^:]+):", path)
        require(match, f"unsupported path declaration {path}")
        path = match[1]
        key = template(path)
        require(key not in operations, f"duplicate path pattern {path}")
        match = re.fullmatch(r"""    \$ref: (['"])\./(apis/[A-Za-z0-9_./-]+\.yaml)\1""", ref)
        require(match and all(p not in ("", ".", "..") for p in match[2].split("/")),
                f"unsupported reference for {path}")
        fields = lines(match[2])
        require(fields, f"empty path item {path}")
        indent = min(len(s) - len(s.lstrip()) for s in fields)
        verbs = set()
        for field in fields:
            if len(field) - len(field.lstrip()) != indent:
                continue
            verb = re.fullmatch(r"(get|post|put|patch|delete|head|options|trace):", field.strip())
            require(verb and verb[1] not in verbs, f"unknown or duplicate operation in {path}")
            verbs.add(verb[1])
        operations[key] = (path, verbs)
    digest = sha256()
    for name in sorted(hashes):
        digest.update(name.encode() + b"\0" + hashes[name])
    pairs = sorted((verb.upper(), path) for path, verbs in operations.values() for verb in verbs)
    return pairs, digest.hexdigest()


def pinned(directory, files):
    pins = [line.split()[-1] for line in (ROOT / "tools/references.tsv").read_text().splitlines()
            if line.startswith("beacon-APIs\t")]
    require(pins == [REVISION], "review the changed beacon-APIs revision")
    directory = directory.resolve()

    def read(name):
        path = directory / name
        require(path.resolve() == path, f"unexpected link {name}")
        files.add(name)
        return path.read_bytes()

    operations, digest = definitions(read)
    require(digest == DEFINITIONS, "unexpected beacon-APIs definitions")
    return operations


def cleaned(text):
    # Keep ordinary quoted route literals. Discard comments and raw string
    # bodies so examples, diagnostics and disabled branches cannot add routes.
    pattern = r'''R"([^()\s]{0,16})\(.*?\)\1"|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|//[^\n]*|/\*.*?\*/'''

    def keep(match):
        value = match[0]
        return value if re.fullmatch(r'"[a-zA-Z0-9_./-]*"', value) else " "

    text = re.sub(pattern, keep, text, flags=re.S)
    require(not re.search(r"(?m)^\s*#\s*(?:if|else|elif)", text), "review conditional C++ dispatch")
    return text


def compact(text):
    return " ".join(text.split())


def conditions(source, spaces):
    # Only direct, formatted dispatch conditions at the requested nesting
    # level. Ignore generic prefixes, mentions in other functions and errors.
    margin = " " * spaces
    pattern = (rf"^{margin}if \(path(?: == (\"[\w/.-]+\")|\.starts_with\(([^()]+)\))\)"
               rf"(?: \{{(.*?)^{margin}\}}|\s*\n{margin}    (return [^;]+;))")
    for match in re.finditer(pattern, source, re.M | re.S):
        exact, prefix, block, single = match.groups()
        body = block or single or ""
        if re.search(r"\breturn (?!Response::error\b)\w+", body):
            yield bool(exact), (exact or prefix).strip('"'), body


def dispatch(text):
    source = cleaned(text)
    get = re.findall(r"^    Response get\(const Request &req,.*?^    \}$", source, re.M | re.S)
    reader = re.findall(r"^Response read_request\(.*?^\}$", source, re.M | re.S)
    require(len(get) == len(reader) == 1, "cannot locate unique REST dispatch functions")
    read = compact(reader[0])
    # The verb gate precedes the handlers. Stop on unrecognized policies
    # instead of crediting both methods for a shared path.
    for guard in (
        'const bool ids_only = route == "validator_balances" || route == "validator_identities";',
        'const bool pool_update = slashings || changes || exits || evidence;',
        'const bool collection = route == "validators" || ids_only || route == "builders" || pool_update;',
        'const bool post_only = attesters || liveness || ptc || sync || rewards || prepare || registrations || '
        'selections || subscriptions || sync_pool || route == "validator_identities" || route == "builders";',
        'const bool post = method == "POST";',
        'if (post_only ? !post : method != "GET" && !head && !(collection && post))',
        'const bool rewards = req.path.starts_with(sync_rewards_route) || '
        'req.path.starts_with(attestation_rewards_route);',
        'return snapshot.get(req, {}, el_offline);', 'snapshot.get(req, body);',
    ):
        require(guard in read, "review changed REST method gate " + guard)

    names = re.findall(r'^constexpr string_view (\w+_route) = "(/eth/[^"]+)";$', source, re.M)
    constants = dict(names)
    require(len(constants) == len(names), "duplicate REST route constant")
    routes = set()

    def add(path, methods="GET"):
        for method in methods.split():
            key = method, template(path)
            require(key not in routes, f"duplicate dispatch {method} {path}")
            routes.add(key)

    if 'if (req.path == events_route) return event_request(req);' in read:
        add(constants["events_route"])
    if ("const bool prepare = req.path == prepare_route;" in read and
            "if (prepare) return preparations.submit(snapshot, req, body);" in read):
        add(constants["prepare_route"], "POST")
    if ("const bool registrations = req.path == register_route;" in read and
            "if (registrations) return register_validators(snapshot, req, body, type, builder_port);" in read):
        add(constants["register_route"], "POST")
    if ("const bool selections = req.path == beacon_selections_route || req.path == sync_selections_route;" in read
            and "if (selections) return committee_selections(snapshot, req, body, selection_port);" in read):
        for route in ("beacon_selections_route", "sync_selections_route"):
            add(constants[route], "POST")
    if ("const bool subscriptions = req.path == beacon_subscriptions_route || "
            "req.path == sync_subscriptions_route;" in read and
            "if (subscriptions) return committee_subscriptions(snapshot, req, body, subscription_port);" in read):
        for route in ("beacon_subscriptions_route", "sync_subscriptions_route"):
            add(constants[route], "POST")
    if ("const bool sync_pool = req.path == sync_pool_route || req.path == contribution_proofs_route;" in read and
            "if (sync_pool) return submit_sync_messages(snapshot, req, body, sync_publisher_port);" in read):
        add(constants["sync_pool_route"], "POST")
        add(constants["contribution_proofs_route"], "POST")
    if ("const bool slashings = slashing_port && req.path == slashing_route;" in read and
            "if (slashings) return submit_proposer_slashing(snapshot, req, body, slashing_port);" in read):
        add(constants["slashing_route"], "POST")
    if ("const bool evidence = evidence_port && req.path == evidence_route;" in read and
            "if (evidence) return submit_attester_slashing(snapshot, req, body, evidence_port, consensus_version);"
            in read):
        add(constants["evidence_route"], "POST")
    if ("const bool changes = change_port && req.path == change_route;" in read and
            "if (changes) return submit_bls_changes(snapshot, req, body, change_port);" in read):
        add(constants["change_route"], "POST")
    if ("const bool exits = exit_port && req.path == exit_route;" in read and
            "if (exits) return submit_voluntary_exit(snapshot, req, body, exit_port);" in read):
        add(constants["exit_route"], "POST")
    # A single gate selects one of three cached archive responses. A route
    # needs both its gate and the corresponding response assignment.
    debug_routes = ("/eth/v2/debug/beacon/heads", "/eth/v2/debug/fork_choice",
                    "/eth/v1/debug/fork_choice")
    gate = "if (" + " || ".join(f'path == "{path}"' for path in debug_routes) + ") {"
    _, matched, rest = compact(get[0]).partition(gate)
    if matched:
        body, end, _ = rest.partition("return result; }")
        if end and "if (!debug)" in body:
            for path, attr in zip(debug_routes, ("heads", "tree", "legacy")):
                if f"result.cached_json = debug->{attr};" in body:
                    add(path)
    for flag, name, handler in (("attesters", "attester", "attesters"), ("liveness", "liveness", "liveness"),
                                ("ptc", "ptc", "ptc_duties"), ("sync", "sync", "sync_duties")):
        route = name + "_route"
        guard = "return attesters ?" if flag == "attesters" else f"if ({flag}) return"
        if (f"const bool {flag} = req.path.starts_with({route});" in read and
                f"{guard} snapshot.{handler}(req, body)" in read):
            add(constants[route] + "{epoch}", "POST")

    for group, handler in (("blobs_route, columns_route", "availability"),
                           ("proposer_route, proposer_v2_route", "proposer_duties")):
        if (f"for (auto route : {{{group}}}) if (path.starts_with(route)) "
                f"return {handler}(req, route);") in compact(get[0]):
            for name in group.split(", "):
                add(constants[name] + "{id}")

    prefixes = {"bootstrap_route": ("GET", "parse_root(path.substr(bootstrap_route.size()))"),
                "peer_route": ("GET", "return PeerSnapshot::detail(peers, path.substr(peer_route.size()), query);"),
                "envelope_route": ("GET", "return execution_envelope("),
                "block_rewards_route": ("GET", "return block_rewards("),
                "sync_rewards_route": ("POST", "return sync_committee_rewards("),
                "attestation_rewards_route": ("POST", "return attestation_rewards(")}
    for exact, name, body in conditions(get[0], 8):
        if exact:
            add(name)
        elif name in prefixes:
            method, evidence = prefixes[name]
            if evidence in body:
                add(constants[name] + "{id}", method)
        elif name == "validator_envelope_route" and "return validator_envelope(" in body:
            add(constants[name] + "{slot}/{beacon_block_root}")
        elif (name == "states_route" and 'const auto id = split(path, "/");' in body
              and "!matches(id, true)" in body):
            base = constants[name] + "{state}/"
            for literal, segment, response in conditions(body, 12):
                if literal and "/" not in segment:
                    verbs = ("POST" if segment in ("validator_identities", "builders") else
                             "GET POST" if segment in ("validators", "validator_balances") else "GET")
                    add(base + segment, verbs)
                elif segment == "validators/" and "return validator(path.substr(11));" in response:
                    add(base + segment + "{index}")
        elif name.endswith("/debug/beacon/states/") and "return binary(req, state_bytes);" in body:
            add(name + "{state}")
        elif name.endswith("/beacon/blocks/") and 'auto id = split(path, "/");' in body:
            if ('if (path == "root") { auto result = block_resource(req, block_slot(id), BlockPart::Root);'
                    in compact(body) and 'return result;' in body):
                add(name + "{block}/root")
        elif "return block_resource(req, block_slot(path)," in body:
            if name.endswith(("/beacon/blocks/", "/beacon/blinded_blocks/", "/beacon/headers/")):
                add(name + "{block}")
                if ('suffix = "/attestations";' in body and 'path.ends_with(suffix)' in body and
                        "BlockPart::Attestations" in body):
                    add(name + "{block}/attestations")
    return routes


def inventory(operations, routes):
    return [dict(method=method, path=path, routed=(method, template(path)) in routes)
            for method, path in sorted(operations)]


def group(path):
    part = path.split("/")[3:]
    if len(part) > 1 and part[0] == "beacon":
        return {"states": "States", "pool": "Operation pool", "light_client": "Light client",
                "rewards": "Rewards"}.get(part[1], "Blocks, payloads and genesis")
    return part[0].capitalize()


def baseline(rows):
    counts = Counter(group(r["path"]) for r in rows)
    found = Counter(group(r["path"]) for r in rows if r["routed"])
    paths = {r["path"] for r in rows}
    routed = {r["path"] for r in rows if r["routed"]}
    lines = [f"Dispatch found for at least one operation on **{len(routed)} of {len(paths)} paths**.", "",
             "| Group | Operations | Routed | Unmatched |", "| --- | ---: | ---: | ---: |"]
    for label in sorted(counts):
        lines.append(f"| {label} | {counts[label]} | {found[label]} | {counts[label] - found[label]} |")
    total = sum(found.values())
    lines.append(f"| **Total** | **{len(rows)}** | **{total}** | **{len(rows) - total}** |")
    stamp = sha256(json.dumps(rows, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    return "\n".join(lines) + f"\n\nInventory SHA-256 `{stamp}`"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("api", type=Path, help="local pinned beacon-APIs checkout")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--json", action="store_true", help="emit the status of each operation")
    mode.add_argument("--list-files", action="store_true", help="list verified inputs relative to API root")
    mode.add_argument("--check", action="store_true", help="fail if the documented inventory changed")
    args = parser.parse_args()
    try:
        files = set()
        operations = pinned(args.api, files)
        if args.list_files:
            print(*sorted(files), sep="\n")
            return
        rows = inventory(operations, dispatch((ROOT / "src/rest_main.cpp").read_text()))
        if args.json:
            print(json.dumps(rows, indent=2, sort_keys=True))
        elif args.check:
            require(baseline(rows) in BASELINE.read_text(), "review the changed Beacon API inventory")
            print(f"Matched documented inventory for {len(rows)} operations")
        else:
            print(baseline(rows))
            print("\nUnmatched operations")
            for row in rows:
                if not row["routed"]:
                    print(row["method"], row["path"])
    except (OSError, ValueError, KeyError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
