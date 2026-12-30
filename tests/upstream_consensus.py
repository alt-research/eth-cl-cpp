#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Compare validator lifecycle, consolidation and withdrawal rules with pinned client tests."""
import argparse
from collections import Counter
import json
from math import prod
from pathlib import Path
import re
import subprocess

from upstream_extra import pinned, require

TEKU = "teku/ethereum/spec/src/test/java/tech/pegasys/teku/spec/logic/versions/"
MINIMAL = "teku/ethereum/spec/src/main/resources/tech/pegasys/teku/spec/config/presets/minimal/"
SOURCES = {
    "validator": ("lodestar/src/state_transition/utils/validator_test.zig",
                  "8ff4be42a615328d82254c847a8c86ed781f3924471f1e6d180891dd9b584248"),
    "sweep": ("lodestar/src/state_transition/block/process_withdrawals_gloas_test.zig",
              "b1dbc12e4240dedbe168547045f37abbabaf5ddc208a14154a0e93c5336e7c7b"),
    "mainnet": ("lodestar/src/config/networks/mainnet.zig",
                "9e4858b69081e3b6d9335f5359b23d7a193d09a380f8906b5754255bd3a8a6ef"),
    "preset": ("lodestar/src/preset/preset.zig",
               "29dafd13c12bcfc750368a6e302142f58cce0fe4cb0525f43d64060c3394288a"),
    "churn": ("prysm/beacon-chain/core/helpers/validator_churn_test.go",
              "6611abec3184d1f598d53a5898c0ca7ef16409f408d3bdcd5b4ef4c88ca28d71"),
    "queue": ("prysm/beacon-chain/core/electra/churn_test.go",
              "9682de0a87001ababb1feb60bd188a2888fac60f850bb38d43d3862272db38fa"),
    "pending": ("prysm/beacon-chain/core/electra/consolidations_test.go",
                "ed8727d4850d9a84b2717b3743f049d0b722fb226112edfc33bef52c150f006b"),
    "prysm": ("prysm/config/params/mainnet_config.go",
              "86f0e969a889e322d60b6a1b7fb869a89d83dc2cd996f1fbc90f59328862c938"),
    "capella": (TEKU + "capella/withdrawals/WithdrawalsHelpersCapellaTest.java",
                "b1cfd9b14f598bce14ce51375623b1cb4a757751628f6a973eed1e1b805e4fde"),
    "electra": (TEKU + "electra/withdrawals/WithdrawalsHelpersElectraTest.java",
                "3260baf9d1d4335e96800304dc8eea0c616971cc4d37f67f8048a7380a7361ec"),
    "gloas": (TEKU + "gloas/withdrawals/WithdrawalsHelpersGloasTest.java",
              "d16eff4d319d93277b2e96b322bf4058c4001e7fafea37e0c7a013915d513452"),
    "builder": ("teku/ethereum/spec/src/testFixtures/java/tech/pegasys/teku/spec/"
                "datastructures/state/BeaconStateTestBuilder.java",
                "8ca40646632d9d4b65dc80ab9e00ae2845b54af068909e48a853593c53e979c3"),
    "teku_base": (MINIMAL + "phase0.yaml",
                  "4b7008da5822a41a464f635b1e3e04495ea3f84d0e4a28a2b26a9ff6dffd9d64"),
    "teku_electra": (MINIMAL + "electra.yaml",
                     "c54a1f4c401d96ef32feb94ab51ff727530882f16180109715ec3ecc3f5f901e"),
    "requests": ("erigon/cl/transition/impl/eth2/operations_stale_view_test.go",
                 "ddef478ccfc81d2525d18491b2bd42b07e39b558893fddd6c46f662202e937fa"),
    "index": ("erigon/cl/transition/impl/eth2/operations_builder_index_test.go",
              "12354bc02f9b1b5ebe78f74021b0dc58bd4ef7fcfb19a3b9fa49f73fad13f27e"),
    "config": ("erigon/cl/clparams/config.go",
               "915227b29cd9ad6372efd8328146d206c3f3e17af59bd231cc7bbe5b143e0f98"),
    "constants": ("erigon/cl/clparams/constants.go",
                  "5a6a95ab1cfcd9382a2c24e8b2334f45363d75da93b398a9bdb890b1839a2be0"),
}
FAR = 2**64 - 1


def field(pattern, text):
    match = re.search(pattern, text, re.S)
    require(match, f"missing fixture field {pattern}")
    return match[1]


def number(pattern, text):
    return int(field(pattern, text), 0)


def lodestar(src):
    tests = dict(re.findall(r'test "(\w+)" \{(.*?)\n\}', src["validator"], re.S))
    for name, op in (("isActiveValidator", "active"), ("isSlashableValidator", "slashable")):
        # The Zig tests mutate a single validator between assertions.
        fields = {}
        for line in tests[name].splitlines():
            assignment = re.search(r'v\.(\w+?)\s*=\s*([^;]+);', line)
            if assignment:
                key, value = assignment.groups()
                if key == "slashed":
                    fields[key] = value == "true"
                else:
                    epoch = FAR if value == "std.math.maxInt(Epoch)" else int(value)
                    fields[key.removesuffix("_epoch")] = epoch
            check = re.search(r'expect\((!?)' + name + r'\(&v, (\d+)\)\)', line)
            if check:
                yield "Lodestar lifecycle", dict(op=op, epoch=int(check[2]), **fields), not check[1]

    maximum = tests["getMaxEffectiveBalance"]
    for key, prefix in re.findall(r'var (\w+): WithdrawalCredentials = \[_\]u8\{(0x\w+)\}', maximum):
        symbol = field(r'expectEqual\(preset\.(\w+), getMaxEffectiveBalance\(&' + key + r'\)', maximum)
        expected = number(r'pub const ' + symbol + r' = ([\d_]+);', src["preset"])
        yield "Lodestar maximum", dict(op="maximum", prefix=int(prefix, 0)), expected

    quotient = number(r'\.CHURN_LIMIT_QUOTIENT = (\d+)', src["mainnet"])
    minimum = number(r'\.MIN_PER_EPOCH_CHURN_LIMIT = (\d+)', src["mainnet"])
    cap = number(r'\.MAX_PER_EPOCH_ACTIVATION_CHURN_LIMIT = (\d+)', src["mainnet"])
    body = tests["getChurnLimit"]
    small = number(r'min_churn = getChurnLimit\(config, (\d+)', body)
    large = number(r'CHURN_LIMIT_QUOTIENT \* (\d+)', body) * quotient
    yield "Lodestar count", dict(op="count", count=small, fork="capella"), minimum
    expected = number(r'expectEqual\((\d+), large_churn', body)
    yield "Lodestar count", dict(op="count", count=large, fork="capella"), expected

    # These Zig expectations call a second helper. Derive them independently.
    body = tests["getActivationChurnLimit"]
    for fork, value in re.findall(r'getActivationChurnLimit\(config, \.(\w+), ([\d_]+)', body):
        churn = max(minimum, int(value) // quotient)
        expected = min(churn, cap) if fork == "deneb" else churn
        yield "Lodestar derived", dict(op="activation", count=int(value), fork=fork), expected
    increment = number(r'pub const EFFECTIVE_BALANCE_INCREMENT = ([\d_]+)', src["preset"])
    body = re.sub(r'//[^\n]*', '', tests["getBalanceChurnLimit"])
    for args in re.findall(r'= getBalanceChurnLimit\((.*?)\);', body, re.S):
        increments, divisor, floor = [int(v) for v in re.findall(r'[\d_]+', args)]
        require(divisor == quotient, "unexpected balance quotient")
        expected = max(increments // divisor * increment, floor)
        row = dict(op="balance", balance=increments * increment)
        yield "Lodestar derived", row, expected - expected % increment

    text = src["sweep"]
    count = number(r'validator_count = (\d+)', text)
    start = count - number(r'sweep_start = validator_count - (\d+)', text)
    edits = [[start, number(r'credentials = executionCredentials\((\d+)', text),
              number(r'i == sweep_start\) (\d+) else', text)],
             [number(r'first = try validators.get\((\d+)', text),
              number(r'&executionCredentials\((\d+)', text),
              number(r'balances.set\(0, (\d+)', text)]]
    items = []
    for i in range(number(r'@as\(usize, (\d+)\), items.len', text)):
        key = r'items\[' + str(i) + r'\]'
        index = field(r'@as\(u64, (\w+)\), ' + key + r'\.validator_index', text)
        amount = number(r'@as\(u64, (\d+)\), ' + key + r'\.amount', text)
        byte = number(r'@splat\((\d+)\)\), ' + key + r'\.address', text)
        address = "0x" + bytes([byte]).hex() * 20
        items.append([start if index == "sweep_start" else int(index), amount, address])
    yield "Lodestar sweep", dict(op="sweep", fork="gloas", count=count, start=start, edits=edits), items


def go_cases(text):
    return re.findall(r'\n\t\t\{\n\t\t\tname:(.*?)\n\t\t\},', text, re.S)


def prysm(src):
    cfg = src["prysm"]
    keys = ("MinPerEpochChurnLimitElectra", "MaxPerEpochActivationExitChurnLimit", "MinActivationBalance")
    constants = {key: number(key + r':\s*([\d_]+),', cfg) for key in keys}
    constants["ChurnLimitQuotient"] = 1 << number(r'ChurnLimitQuotient:\s*1 << (\d+),', cfg)
    constants["EffectiveBalanceIncrement"] = number(r'EffectiveBalanceIncrement:\s*(\d+) \* 1e9', cfg) * 10**9

    def amount(expression):
        for name, value in constants.items():
            expression = expression.replace("params.BeaconConfig()." + name, str(value))
        expression = re.sub(r'(?:uint64|primitives.Gwei)\(([^)]+)\)', r'\1', expression)
        require(re.fullmatch(r'[0-9+* ]+', expression), "unknown Go amount " + expression)
        return sum(prod(int(n) for n in term.split("*")) for term in expression.split("+"))

    parts = src["churn"].split("func TestActivationExitChurnLimit")
    for op, block in zip(("balance", "activation_exit"), parts):
        for case in go_cases(block):
            balance = amount(field(r'activeBalance:\s*([^,]+),', case))
            expected = amount(field(r'expected:\s*([^,]+),', case))
            yield "Prysm limits", dict(op=op, balance=balance), expected

    cases = go_cases(src["queue"])
    # The zero-amount case gives the entire independent per-epoch allowance.
    limit = number(r'expectedConsolidationBalanceToConsume:\s*(\d+),', cases[0])
    for case in cases:
        balance = number(r'(?:WithTotalActiveBalance\(|activeBal := )(\d+)', case)
        case = case.replace(f"helpers.ConsolidationChurnLimit({balance})", str(limit))

        def value(key):
            expr = field(key + r':\s*([^,]+),', case)
            m = re.fullmatch(r'(\d+)(?: ([+-]) 1)?', expr)
            require(m, "unrecognized queue expression")
            return int(m[1]) + {None: 0, "+": 1, "-": -1}[m[2]]

        key = "ConsolidationBalanceToConsume"
        left = value(key) if key + ":" in case.split("Validators:")[0] else 0
        row = dict(op="queue", epoch=number(r'UnsafeEpochStart\((\d+)', case), balance=balance,
                   earliest=value("EarliestConsolidationEpoch"), left=left,
                   amount=value("consolidationBalance"))
        epoch = value("expectedEpoch")
        yield "Prysm queue", row, [epoch, epoch, value("expectedConsolidationBalanceToConsume")]
    yield "Control", dict(row, earliest=FAR, amount=1), {"invalid": "addition overflow"}
    yield "Control", dict(row, balance=0, amount=1), {"invalid": "no balance can move"}

    for case in go_cases(src["pending"].split("func TestIsValidSwitch")[0]):
        if "PendingConsolidations:" not in case:
            continue
        validators = []
        for raw in re.findall(r'\n\t{6}\{(.*?)\n\t{6}\},', case.split("Balances:")[0], re.S):
            creds = [int(v, 16) for v in re.findall(r'0x\w+', raw)]
            balance = re.search(r'EffectiveBalance:\s*([^,]+),', raw)
            epoch = number(r'WithdrawableEpoch:\s*(\d+)', raw) if "WithdrawableEpoch:" in raw else 0
            validators.append(dict(credentials=creds or [0, 0],
                                   effective=amount(balance[1]) if balance else 0,
                                   withdrawable=epoch, slashed="Slashed: true" in raw))
        values = field(r'Balances: \[\]uint64\{(.*?)\}', case)
        balances = [amount(val.strip()) for val in values.split(",") if val.strip()]
        require(len(balances) == len(validators), "invalid Prysm consolidation fixture")
        pending = [[int(a), int(b)] for a, b in re.findall(r'SourceIndex: (\d+),\s+TargetIndex: (\d+)', case)]
        after = balances.copy()
        indexes = dict(re.findall(r'(bal\d+), err := st.BalanceAtIndex\((\d+)\)', case))
        checks = re.findall(r'require.Equal\(t, ([^,]+), (bal\d+)\)', case)
        require(len(indexes) == 2 and {var for _, var in checks} == set(indexes), "missing balances")
        for expected, var in checks:
            after[int(indexes[var])] = amount(expected)
        left = number(r'require.Equal\(t, uint64\((\d+)\), num\)', case)
        row = dict(op="pending", validators=validators, balances=balances, pending=pending)
        yield "Prysm pending", row, [after, pending[len(pending) - left:]]
    yield "Control", dict(row, pending=[[0, len(validators)]]), {"invalid": "there is no such validator"}


def teku(src):
    # Project the relevant fields from BeaconStateTestBuilder. Teku randomizes
    # its slot and addresses. All pending requests mature at the chosen slot.
    base = number(r'MAX_EFFECTIVE_BALANCE: (\d+)', src["teku_base"])
    maximum = number(r'MAX_EFFECTIVE_BALANCE_ELECTRA: (\d+)', src["teku_electra"])
    limit = number(r'MAX_PENDING_PARTIALS_PER_WITHDRAWALS_SWEEP: (\d+)', src["teku_electra"])
    require(base == number(r'MIN_ACTIVATION_BALANCE: (\d+)', src["teku_electra"]),
            "Teku activation balance differs from the pre-Electra cap")
    builder = re.sub(r'\s+', '', src["builder"])
    require("withExitEpoch(FAR_FUTURE_EPOCH.minus(1))" in builder and "computeEpochAtSlot(slot)" in builder,
            "unrecognized Teku exit or withdrawal epoch")
    for fork in ("capella", "electra"):
        for body in re.findall(r'@Test\s+void \w+\(\) \{(.*?)\n  \}', src[fork], re.S):
            text = re.sub(r'\s+', '', re.sub(r'//[^\n]*', '', body))
            values = {"UInt64.THIRTY_TWO_ETH": base, "minActivationBalance": base, "electraMaxBalance": base}

            def amount(expr):
                for symbol, value in values.items():
                    expr = expr.replace(symbol, str(value))
                # The only operations in these builder arguments are chaining
                # additions and multiplying one request by 2.
                expr = expr.replace("UInt64.valueOf(", "").replace(".plus(", "+").replace(".times(", "*")
                expr = expr.replace(")", "").replace("L", "")
                require(re.fullmatch(r'[\d_+*]+', expr), "unknown Teku balance " + expr)
                return sum(prod(int(v) for v in term.split("*")) for term in expr.split("+"))

            for name, expr in re.findall(r'(excessBalance|partialWithdrawalBalance)=([^;]+);', text):
                values[name] = amount(expr)
            validators, partials = [], []
            for call, args in re.findall(r'\.(active\w+|pendingPartialWithdrawal)\((.*?)\)'
                                         r'(?=\.(?:active\w+|pendingPartialWithdrawal|build)\()', text):
                if call == "pendingPartialWithdrawal":
                    index, expr = args.split(",")
                    partials.append([int(index), amount(expr)])
                else:
                    require("BeaconStateTestBuilder" + call + "(" in builder, "unknown Teku validator")
                    eth1 = call == "activeEth1Validator"
                    balance = amount(args)
                    validators.append(dict(balance=balance, prefix=1 if eth1 else 2,
                                           effective=min(balance, base if eth1 else maximum),
                                           exit=FAR - 1 if call.endswith("QueuedForExit") else FAR))

            consumed = number(r'processedPartialWithdrawalsCount\(\)\).isEqualTo\((\d+)', text)
            amounts = [amount(v) for v in re.findall(r'getAmount\(\)\).isEqualTo\((.*?)\);', text)]
            if not amounts:
                # The last two tests only assert queue counts. Their requests
                # cover the entire excess and exiting validators are skipped.
                amounts = [validators[i]["balance"] - base for i, _ in partials
                           if validators[i]["exit"] == FAR][:limit]
            expected = dict(partials=consumed, amounts=amounts, remaining=len(partials) - consumed,
                            next=len(amounts), count=len(validators))
            fields = {"getPendingPartialWithdrawals().size()": "remaining", "getValidators().size()": "count",
                      "getNextWithdrawalIndex()": "next", "withdrawals().size()": "size"}
            for accessor, key in fields.items():
                if accessor in text:
                    value = amount(field(re.escape(accessor) + r'\).isEqualTo\((.*?)\);', text))
                    expected_value = len(amounts) if key == "size" else expected[key]
                    require(value == expected_value, f"Teku state assertion for {key}")
            row = dict(op="withdrawals", minimal=True, fork=fork, validators=validators, partials=partials)
            yield "Teku withdrawals", row, expected
    yield "Control", dict(row, partials=[[len(validators), 1]]), {"invalid": "there is no such validator"}

    text = src["gloas"]
    eth = number(r'ONE_ETH = UInt64.valueOf\(([\d_]+)L', text)
    epoch = number(r'getSlotsPerEpoch\(\) \* (\d+)L', text)
    for body in re.findall(r'@Test\s+void buildersSweep_\w+\(\) \{(.*?)\n  \}', text, re.S):
        balance = eth * number(r'ONE_ETH.times\((\d+)', body)
        arg = field(r'stateWithSweepableBuilder\(balance, (\w+)\)', body)
        pending = {"pendingAmount": eth, "balance": balance}[arg]
        expressions = field(r'\.containsExactly\((.*?)\);', body).split(", ")
        values = {"balance": balance, "pendingAmount": pending,
                  "balance.minus(pendingAmount)": balance - pending}
        payments = number(r'processedBuilderWithdrawalsCount\(\)\).isEqualTo\((\d+)', body)
        seen = number(r'processedBuildersSweepCount\(\)\).isEqualTo\((\d+)', body)
        row = dict(op="builders", minimal=True, fork="gloas", balance=balance, amount=pending,
                   epoch=epoch, withdrawable=epoch)
        yield "Teku builders", row, [[values[expr] for expr in expressions], payments, seen]


def erigon(src):
    cfg = src["config"].split("var MainnetBeaconConfig BeaconChainConfig =")[1]
    text = src["requests"]
    period = number(r'ShardCommitteePeriod:\s*(\d+)', cfg)
    delay = number(r'MinValidatorWithdrawabilityDelay:\s*(\d+)', cfg)
    epoch = period + number(r'cfg.ShardCommitteePeriod\+(\d+)', text)
    balance = number(r'AddValidator\(v, ([\d_]+)', text)
    prefix = number(r'CompoundingWithdrawalPrefix:\s*(0x\w+)', cfg)
    for case in text.split("\nfunc Test")[1:]:
        params = (r'NewValidatorFromParameters\(\[48\]byte\{(\d+)\}, '
                  r'eth1Credentials\(&cfg, (0x\w+)\), ([\d_]+)')
        source, owner, effective = re.search(params, case).groups()
        row = dict(op="request", epoch=epoch, balance=balance, effective=int(effective), owner=int(owner, 0),
                   address=int(owner, 0), source=int(source), target=int(source))
        if case.startswith("SwitchToCompounding"):
            count = number(r'require.Equal\(t, (\d+), deposits.Len\(\)', case)
            yield "Erigon switch", row, [count, prefix]
            yield "Control", dict(row, address=row["address"] ^ 1), [0, None]
        else:
            row.update(minimum=number(r'MinPerEpochChurnLimitElectra = ([\d_]+)', case),
                       target=number(r'TargetPubKey: \[48\]byte\{(\d+)\}', case),
                       address=number(r'req.SourceAddress\[0\] = (0x\w+)', case))
            require("require.NotEqual(t, cfg.FarFutureEpoch, exit" in case, "missing Erigon exit check")
            require("exit+cfg.MinValidatorWithdrawabilityDelay" in case, "missing Erigon exit assertion")
            yield "Erigon exit", row, [True, delay, 1]
            yield "Control", dict(row, address=row["address"] ^ 1), [False, 0, 0]
            yield "Control", dict(row, minimum=0), [False, 0, 0]

    text = src["index"]
    flag = number(r'BuilderIndexFlag\s*= uint64\(1 << (\d+)', src["constants"])
    index = (1 << number(r'Validator: 1<<(\d+) \| clparams.BuilderIndexFlag', text)) | (1 << flag)
    row = dict(op="builders", fork="gloas", index=index, withdrawable=FAR,
               amount=number(r'Amount: (\d+)', text), balance=number(r'Balance: (\d+)', text))
    reason = field(r'require.ErrorContains\(t, .*?, "([^"]+)"\)', text)
    unchanged = number(r'require.Equal\(t, uint64\((\d+)\)', text)
    yield "Erigon rejection", row, ["sequence index " + reason, unchanged]


def run(binary, refs):
    src = {name: pinned(refs / path, digest) for name, (path, digest) in SOURCES.items()}
    cases = [case for generate in (lodestar, prysm, teku, erigon) for case in generate(src)]
    counts = Counter(group for group, *_ in cases)
    require(counts == {"Lodestar lifecycle": 14, "Lodestar maximum": 3, "Lodestar count": 2,
                       "Lodestar derived": 4, "Lodestar sweep": 1, "Prysm limits": 5, "Prysm queue": 8,
                       "Prysm pending": 3, "Teku withdrawals": 7, "Teku builders": 2, "Erigon switch": 1,
                       "Erigon exit": 1, "Erigon rejection": 1, "Control": 7},
            f"incomplete consensus fixture inventory {counts}")
    inputs = [json.dumps(row, sort_keys=True) for _, row, _ in cases]
    require(len(set(inputs)) == len(inputs), "duplicate consensus inputs")
    batch = "\n".join(inputs) + "\n"
    result = subprocess.run([binary], input=batch, text=True, capture_output=True, timeout=30)
    require(result.returncode == 0 and not result.stderr, f"consensus adapter failed {result.stderr[:300]}")
    output = result.stdout.splitlines()
    require(len(output) == len(cases), "wrong number of consensus responses")
    for (group, row, expected), line in zip(cases, output):
        actual = json.loads(line)
        require(json.dumps(actual, sort_keys=True) == json.dumps(expected, sort_keys=True),
                f"{group} {str(row)[:175]}: {line[:200]} != {expected}")
    print("Matched 20 Lodestar, 16 Prysm, 9 Teku and 3 Erigon validator and withdrawal checks.")
    print("Checked 4 additional Lodestar churn comparisons and 7 separate negative controls.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--list-files", action="store_true", help="print relative fixture paths and exit")
    parser.add_argument("binary", type=Path, nargs="?")
    parser.add_argument("refs", type=Path, nargs="?")
    args = parser.parse_args()
    if args.list_files:
        for path, _ in SOURCES.values():
            print(path)
    elif args.binary and args.refs:
        run(args.binary, args.refs)
    else:
        parser.error("supply binary and refs, or use --list-files")
