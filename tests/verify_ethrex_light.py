#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Verify paired C++ / Ethrex light client records without running either client."""
import argparse
from hashlib import sha256
import json
from math import isfinite
from pathlib import Path
import re
from statistics import median

from ethrex_finality import EARLY, earlier_bootstrap
from ethrex_light import DIGESTS, change, status
from orbit import require

RESULTS = Path(__file__).resolve().parents[1] / "docs/results"
# SHA-256 of each complete JSONL, keyed by (rounds per process, CPU count).
LOGS = {
    "ethrex-light-lto": {
        (1, 1): "0a1e179fc65ac9f706607cb9061c93d513aca9e982664bdca8b22c7ba3d6810b",
        (1, 8): "9a0e23b89b4c6b0b1dcd6dacf08d5b6957c9d95c8e29b61f3e55ec7df702dba0",
        (8, 1): "b03bf45766963d1368ca9d4f6948677de80350f45987aa16cf2bb89a72a1cb8c",
        (8, 8): "7d92315cd90cc088329777f50fba96030ac05c42419c9bfc32c4eaf932cb8ef7",
    },
    "ethrex-light-lto-advance": {
        (1, 1): "f8a7cbb000619436a0b0989ce51c4a3305ba8eaec3852c9cde9caf0a615bf6a1",
        (1, 8): "f4d6bf801e5bf2cc749ddafda2953decf5d7f5b2b3ef8f71b5b5e0778d0e217e",
    },
    "ethrex-light-grouped": {
        (1, 1): "4c34dbb5943f98d3e13871965a21b8abbb24c89d8f1eac6c55c97abe359a5e57",
        (1, 8): "036f7208f8b1b8b9f6403d0a860b298889a0f0eeebb243be74bb218023622277",
        (8, 1): "580d6e7948fae17834f3d25b04aa4285c736273d2a9ff8e68cfacbd1ff738a4f",
        (8, 8): "fc6f9f8192481f4ab13bc325d353b347f0e067615dc4e283e721ab1a505cb346",
    },
    "ethrex-light-grouped-advance": {
        (1, 1): "344a43221cb6bea96d78a2637678bb262b468871ddf5574a5a0e42216d0f6d80",
        (1, 8): "d3f427ac38fa08250a023bc519e168362b8085e331bb958d837d8f80ce6aa0f8",
    },
    "ethrex-light-compactkeys": {
        (1, 1): "266be09a3812e6f615b414a02d8c245cd9af8d6884e8f0b6d8e8e5b8a354abb1",
        (1, 8): "5486de172ef929e31ad05a20fa8d63727cb22b109ae631c47aaf3cd1fb9f00d3",
        (8, 1): "59f4cd9b4c623632b41662f42eb1956d79a3539b972a350041ab8d81def511a5",
        (8, 8): "77f2f2fb9454a2a9f23bf1ce41e7c2074ebff60d529df400424b2373b5679b22",
    },
    "ethrex-light-compactkeys-advance": {
        (1, 1): "efdedd821e90c56fb3c78c5fcfa3b4690daaa4c62b0a93ac2b12effe30aa25b5",
        (1, 8): "85c01ef0ff25cd8a8c78e38c05aa173be477040cd6649c22a356d4ee18a27e6e",
    },
    "ethrex-light-borrow": {
        (1, 1): "0dd97b5db79af6c532265c5a9e26415db68a1220b2e3d576d43d5b8b9cb935c7",
        (1, 8): "a6fdc6dfff44b4ff3fafe84924c9e996f7b719a682527b709a91b378dd0d1d16",
        (8, 1): "2674446beb5e7c9c6373a51e59d11512af264b3eacc2a84b6ee13704c5110feb",
        (8, 8): "965d8feacda6359b1b40fcb47b7786f6b8a09190eccf6de311c6cb3a902befa1",
    },
    "ethrex-light-borrow-advance": {
        (1, 1): "dde943436ee3fdbd301b704b92d6f97de3e6a4485c70a3fd09df954b319ea4e1",
        (1, 8): "83cb96312f5df4d6a1e73d40a1ab5fa9b3b9f6b61d96c997ee84a0e9f2e246f4",
    },
    "ethrex-light-bootstrap": {
        (1, 1): "288419aa08e7eb812a935da4993ea096fca3af65447ab010934152f1c96bfd5e",
        (1, 8): "051c1cf834c9c1d5593c664c0843bf55ca96d84c2aea9973a6d8e924a14aab44",
        (8, 1): "c07a669d44586cdeb2b12207ba737e7d82deaecf563afc665150c50f5f4cdba3",
        (8, 8): "32dbe09ad1251d53d86625482cbc64f1b794e546a459368ec8b7dd90da30ebac",
    },
    "ethrex-light-bootstrap-advance": {
        (1, 1): "86506495253b71915b48f1b2250649caa1ff3634c9a125e20c90162aa7c12aae",
        (1, 8): "409d77fe5002cb6ffb4f2523576329162131d6c8ea1bd5bf3f5ae3913eab9300",
    },
    "ethrex-light-affinity": {
        (1, 1): "70e41ed16ceebba307238677b8d7f2c38177b83a108d4cd9daf11c5c20de27ab",
        (1, 8): "d93d6320b5aec2a185d85ea86aca25c666d84be325149e95c97c3a09978f61d3",
        (8, 1): "726d8eb7fd70527084f20355fbe93aae5744051203e5c69b5135fdf37402be65",
        (8, 8): "9c5168d89dc8261de07c10316817d2b5428e4688d0ce86257f80c6b03c48ff01",
    },
    "ethrex-light-affinity-advance": {
        (1, 1): "56a226373621da99da8818f79c21a59994f0938212ed965d990ef6e4c8adce1e",
        (1, 8): "2d23ea31fe6dffd459ee3fe7ae8adb9411ae2201b273629ebc74c13cb4e879a4",
    },
    "ethrex-light-stdio": {
        (1, 1): "e068dfb6da95cdfcf52e795cba313bb7f63f24b6dde848a65006715f482b3f03",
        (1, 8): "4a25cd7f4f9183ac749e66f9a7e1d9d32bea483702bd167c61146b1bc5e8eac8",
        (8, 1): "f22df16cd34ce085fad25233a20040343b015ca2b315a7eab6a5b1826ce06d27",
        (8, 8): "a9967758d8e911b28290afbe1be0d321fffdd2a21fa3d4c203a1f150525dd0d9",
    },
    "ethrex-light-stdio-advance": {
        (1, 1): "062401d64c33a362822e33767f22cb00429ec6b0c8e47ae1cd0c78887c1e6d5e",
        (1, 8): "ebcb37338ecb48ef9adb4240f203b934489b06937f768558e08878acb089efb7",
    },
    "ethrex-light-size": {
        (1, 1): "f7608bd1218d732069d2306b4ba150541851f1829efc3d88d8a9b031ece7ff4f",
        (1, 8): "ac92e7bd3170f02104d61edb94f590a206fa0ba4cdcf498d023a1d22b5e52deb",
        (8, 1): "bcaa2e355a3efb9b250bd930b9bd48660a0879c2e2667dbe7c03f8ef187be18c",
        (8, 8): "e034da3f99cbd8fad9e90d18cf90b3cf4b89d43cece322899b95dfc85c7102e9",
    },
    "ethrex-light-size-advance": {
        (1, 1): "37f594b0900b734c3ae82688f9260c1db4b99ed3f111ddca58ede247d32548f2",
        (1, 8): "5392a4fad58c59902b7cf7df05479aed9b23ab27cfb07f19b0b6ca5e90027876",
    },
    "ethrex-light-lazy": {
        (1, 1): "aaf307d9e52088eddc888cf303cd4c625947069e211dbd46e5a1350b484b47bf",
        (1, 8): "88ec60b553763b39c8d840aad60a79f61f9abaf2cea9fab251f81ce9ec6bdef9",
        (8, 1): "edd88c238d4cf67d6bde0cb133abe9e9739d61a74a942e4b4d7bb44c34523cf3",
        (8, 8): "9cd0fe4eea1c1ea6b35a3001d6c46760dfe9626e3b74ef7f2207ddb911463d7e",
    },
    "ethrex-light-lazy-advance": {
        (1, 1): "d6bd845ae385a337bac41384249692cb190390226ff1cbbd3f3a1de3fbd70013",
        (1, 8): "3789830663b0fcb0a929344a3ef81f23a1d94c84f7653be3094fbf4e57ff6258",
    },
    "ethrex-light-packed": {
        (1, 1): "c660b69110a31419b8cc667d46027dc55d8db2e7baabb016f13bed72b632b6c7",
        (1, 8): "3494312bffbe174145fb05a9f1a2f1f602f198e302adfc8e6dd567d1b08cfed3",
        (8, 1): "93551daa3f7f72128a4f32d7dac54ec703cf0e25d77c6782018ad83b15918032",
        (8, 8): "c0360a95b92d4b4817d17fb955d5ec2d4559d194fd5ea94c36e5fc0b964d5143",
    },
    "ethrex-light-packed-advance": {
        (1, 1): "b20d1549ad25478961f61e9b4be2931db5d7ddb71090983c427c151f13d38980",
        (1, 8): "4123c9f434b5572a0af9d0b21f6e6a5defcba45700218d9d96d58c5623e2f121",
    },
    "ethrex-light-stdcompact": {
        (1, 1): "8e33505a898c5d05881dfc347670900a9cfd2a2f5cccda789073338f255c3944",
        (1, 8): "e91b4b50dceb296dc21f154a615c86eb97db0ebf9edea2536a5eeccecb65c5d2",
        (8, 1): "5beccbb01f0294e094f6c7521a5b3d9137c250a24de858e4a576b6a17b6d5fee",
        (8, 8): "bc411dfc811d1ffee5b0bb9cfc64d9b70d6aae64df774ea131d21afb3237203d",
    },
    "ethrex-light-stdcompact-advance": {
        (1, 1): "db9a893231cd83a2a56f080d3040e97e9fd4e411f050237fd2b8b5436f4e6beb",
        (1, 8): "8b4a2303037045cdfd3d9008d0e166206f47cc55be6cc92ffd0bdda243731c2a",
    },
    "ethrex-light-sync": {
        (1, 1): "70ec6abb22a9ad51ce56495c70f224e1832b58e60f1f5e073bbc528919434e58",
        (1, 8): "52fbedb9ceedae0fa34caf98c2b62120a1ebe2142a6b7cb1b439581fc670c40b",
        (8, 1): "610417824a7d11966d5b792ef4055e6104d3fc653f8086ad31e09aed69eb58cc",
        (8, 8): "6e3eb7f1501b57926fd31f8ee03eb3fabdce052d914515d10ded6ce68330530b",
    },
    "ethrex-light-sync-advance": {
        (1, 1): "467eec2898597c47d85bbaa5a4ed50bb52a491d5b7f6f46688253a963b6a4ec9",
        (1, 8): "d7d5457ee307f49bc91559c98c7a44ace4fb0dfd591a64e04c2dad9023faf003",
    },
    "ethrex-light-synccompact": {
        (1, 1): "5f99368b9dba69d00bd39a10421cf3076668608d27b9c4d672ea001852dd8f9f",
        (1, 8): "64b43232ee7443d573dd09818dd5c27d2c8b14f69db67d39a82ea7384be81da9",
        (8, 1): "06d656539c4ba345e96910e867dc575a148344a56a76ef0b1af1828c0bbb843e",
        (8, 8): "65d09874159e42317d576b15ee8b741de45b3086cd08e1c5fb2292e222a3db2d",
    },
    "ethrex-light-synccompact-advance": {
        (1, 1): "69c0ad67f8b30a754505c0cd80b9ed742340d28b2efc5c53ffb9e4ec020ef2da",
        (1, 8): "c2aaa0fe99e35847a29aad0dedf509d9727a0849a56ecd5612e2e336460899df",
    },
    "ethrex-light": {
        (1, 1): "4c83278aa7b739f63d2767cdbb26cc9fc5799a4649604bfa2a42782fefd4a070",
        (1, 8): "a93045206c8260ba1fb97215c6ca0da0c105c727dfb01261fb5939b4fe7481ce",
        (8, 1): "ccd8801e47e1eb5b94164bdbf2a3d01db2830eeef29d0109360b77f0990b08ec",
        (8, 8): "254ff61af64d18e650f59e317022bf359a255e0d3539509e5195a2db76f0adb8",
    },
    "ethrex-light-current": {
        (1, 1): "e0022cbe7140bae0341325c077a789834a1fd2e34031da2480a57a47bfde93d9",
        (1, 8): "47c03ff65f7e96074172398a13ba468ae624800fd10c285a27fa24c15dbd947a",
        (8, 1): "adef1006ed22834ae9356b81c86116191b900f09afc171baab2f91c13f3853b8",
        (8, 8): "97b48a73b12fe0b1e6efb9f957fdf3b5d23d6364e2e53e617d2ce11b216cd46c",
    },
    "ethrex-light-offline": {
        (1, 1): "502301a0501a0f37383a03b59c31ef87ea276f7a77b90df30ab7697e445c2361",
        (1, 8): "c4f4a562935746edad7bb288dcbbad9c7f977356b5ddb179b70cb1388142b393",
        (8, 1): "49760b8ba30c204262a2a0035252ab8eaf3bb1f208788d7188cd40b079f49df8",
        (8, 8): "574bce7019e3a1956eb4be1aec41f6ef233615c856d6eb4e0a7811007cece006",
    },
    "ethrex-light-static": {
        (1, 1): "61e576fb5277f9e8e033538eef72be0a2129f2ed545ca5978e29b6414e3d6285",
        (1, 8): "f5c291931dd568d6f1b59383a2da1f6a370b2d41ffd509d5ea3afa0a1b24846d",
        (8, 1): "40463e8097212e3d9a75247b5999de41e9b63a98a8d0edb1a1c6cb3a4fa4b453",
        (8, 8): "9da8310b1db4f45d2b4a507a8bf35375897e6b5b68c2f1fa341aac04448c8d71",
    },
    "ethrex-light-static-repeat": {
        (1, 1): "96d1ea5845e2558a39ebeee622dc2e7e3abee19394b66c4a8e50606410f07ef7",
        (1, 8): "4513dd86c23b452b8168bcba370538cad57c06465946d511a141a85fa9f97934",
        (8, 1): "f96e4817227c120fdaebfbb022e887aa87da928cda226c4b32eec9cbc892f342",
        (8, 8): "326607ebbf1147bbf7f915b6631bc3ba94c633da98e33c22b471d28650141e5b",
    },
    "ethrex-light-current-advance": {
        (1, 1): "d5571305f94636332cb1bb8bf74e9a8a30f3a9bc6d9c1d0f5c08f24bc93591ff",
        (1, 8): "592cc6833bc71670e73fbf82ad22b844a29d19327383998a70d4a09a33d146ee",
    },
    "ethrex-light-static-advance": {
        (1, 1): "26f13465218d02b44810ad32b4f6671e9fac97c98cdfb6ef9167e567b17d7470",
        (1, 8): "7664783a9fb0f32028ad2a560b96b149ae0945c1e10677fd99e90e461462fc72",
    },
    "ethrex-light-jan1": {
        (1, 1): "69ec4dc17f39188c0106a9e8ccf1a466fbdc873fe141f02a89245ee8cfc9cf75",
        (1, 8): "09c579d5c5d63bebbf51933f17855232bbabded675794465a4c342ebf505d15e",
        (8, 1): "b86213a27280acaf2fe936730e4b689cc79b2e1903982d72335583f906af6d5d",
        (8, 8): "cfb65028a3ccec4855cce76d766b9878d837ca6939602f3054f27ed24315ef15",
    },
    "ethrex-light-jan1-advance": {
        (1, 1): "22ee4ea52660c1dd5f6865fe9b362aeef43dfd568eb2e3b5ccb29d33787d8ab0",
        (1, 8): "220fc63cb0e59fc43e99ef5eab66adce230465d9101a8916d16f00775df2246d",
    },
    "ethrex-light-compact": {
        (1, 1): "9ba3bf239d367fdaaf461cbab4973d7f4433a1929690842a9876af5af2fbf467",
        (1, 8): "62406f813ab0c052b33c242cd45f10397bb63dbb282174524c05dac3f58d58f9",
        (8, 1): "fc58b85c94e1fff6e5300d701bdd3aa73375b488cecc1e9c362096b73dcf1879",
        (8, 8): "7b4fed73effab3fa15ba1c142c2af40910b9f5e884c08e46830bda9501459f8a",
    },
    "ethrex-light-compact-advance": {
        (1, 1): "4722f866bd6174457db8aef068e3d25984cf5217bde07c793cbf1f3aaffe5db4",
        (1, 8): "0b0f76cc6e5b6f4edde47f22b94c42e43418aa2c8a4450cd7149a8debe453e4d",
    },
}

EARLY_BOOTSTRAP = "ef5f23419da6c0c02301a4632ce55d46ca8ccffddc629e357f2e6488ab6e5374"
CLIENTS = ("cpp", "ethrex")
PAIRS = 24
REVISION = "bf2962772cfb218d11bd0379dc0b3415a99244d0"
GENESIS = "0xd8ea171f3c94aea21ebc42a1ed61052acf3f9209c00e4efbaaddac09ed9b8078"
ANCHOR = "0xa8d991bb5d16328401a8b10568b85dcb60bddf62053547069929bab00346a8a7"
NOW = 11393554
INPUTS = {
    "config.yaml": "fbd558a5b053b5f23fbcd8a6fa0e682eb1bb9af8d2d248c121733e400310f1c5",
    "bootstrap.json": DIGESTS["bootstrap"],
    "full.json": "8f89c999894d19b696d4743fd0fe631aac6735fa97487fce2309d0dec492885d",
    "optimistic.json": DIGESTS["optimistic"],
    "finality_update.json": DIGESTS["finality_update"],
}
ALTERED = {
    "full.json": "24a5fea02ea757afa765c7c440bcfc45145b03718ef7c23dc434d0c033024f21",
    "optimistic.json": "5a7759694b9562fd640730dc908ea955770c554d8adba1357726f49a8f1707cb",
    "finality_update.json": "ca350ec520d3c1eeff849888c77354d936b09b5ff2f82510c9b4a5fe38ec0cba",
}
HEADS = [
    f"finalized slot 11393472 block_root {ANCHOR} "
    "state_root 0x5fdd9490cbd0b8ce8c188caedcf5c0c700fad067071e086bf2ccb883dd18b0b6 "
    "execution_hash 0x721fee3ec5883781ecd4323242a9ee1b663d51236d485fb7946bd91855e630ca",
    "optimistic slot 11393552 block_root 0xcf9e14fbb1e4128916beb33dfa6aa55c9fb86a5fd92e5ab424fe81223d2deb83 "
    "state_root 0x872ace774cb1e88ea340560ed1ea628bc52a43e9a196686158c1ea87bd410d6c "
    "execution_hash 0x8a34e1c13731fad3516d66ba138fd355ce7958966a6855631e309fa6c8307768",
]
OUTPUT = sha256(("\n".join(HEADS) + "\n").encode()).hexdigest()


def compact_digest(obj):
    return sha256(json.dumps(obj, separators=(",", ":")).encode()).hexdigest()


def fixtures(refs):
    root = refs / "ethrex/tooling/partial/testdata/sepolia"
    data = {}
    for key, digest in DIGESTS.items():
        raw = (root / f"{key}.json").read_bytes()
        require(sha256(raw).hexdigest() == digest, f"changed Ethrex {key}.json")
        data[key] = json.loads(raw)
    config = {"PRESET_BASE": "mainnet", **data["spec"]["data"]}
    updates = [data["updates"][1], data["optimistic"], data["finality_update"]]
    require(compact_digest(config) == INPUTS["config.yaml"] and
            compact_digest(updates[0]) == INPUTS["full.json"], "changed compact inputs")
    require(data["genesis"]["data"]["genesis_validators_root"] == GENESIS and
            data["finalized_header"]["data"]["root"] == ANCHOR and
            max(int(u["data"]["signature_slot"]) for u in updates) + 1 == NOW,
            "wrong Sepolia checkpoint or current slot")
    start = data["bootstrap"]["data"]["header"]
    require(compact_digest(earlier_bootstrap(data)) == EARLY_BOOTSTRAP, "wrong earlier bootstrap")
    final = data["finality_update"]["data"]
    require(start == final["finalized_header"] and
            HEADS == [status("finalized", start), status("optimistic", final["attested_header"])],
            "unexpected Sepolia heads")
    for i, name in enumerate(("full.json", "optimistic.json", "finality_update.json")):
        sig = updates[i - 1]["data"]["sync_aggregate"]["sync_committee_signature"]
        bad = change(updates[i], "sync_aggregate", "sync_committee_signature", value=sig)
        require(compact_digest(bad) == ALTERED[name], f"wrong signature control for {name}")


def unique(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs), "duplicate JSON field")
    return obj


def exact(actual, expected):
    # Reject e.g. true in place of the integer 1.
    return json.dumps(actual, sort_keys=True) == json.dumps(expected, sort_keys=True)


def header(record, rounds, cpu_count, advance, clients=CLIENTS):
    platform = record.pop("platform")
    cpus = record.pop("cpus")
    require(platform.startswith("Linux-") and "x86_64" in platform, "wrong platform")
    require(len(cpus) == cpu_count and all(type(i) is int and i >= 0 for i in cpus)
            and cpus == sorted(set(cpus)), "wrong CPU affinity")
    binaries, launcher = record.pop("binaries"), record.pop("launcher")
    hashes = [*binaries.values(), launcher]
    require(set(binaries) == set(clients) and len(set(hashes)) == 3 and
            all(re.fullmatch("[0-9a-f]{64}", h) for h in hashes), "bad executable digests")
    packets = ["bootstrap.json", "full.json"] + ["optimistic.json", "finality_update.json"] * rounds
    controls = {packets[pos]: dict(position=pos, sha256=ALTERED[packets[pos]],
                                   outcomes=dict.fromkeys(clients, "rejected"))
                for pos in (1, len(packets) - 2, len(packets) - 1)}
    expected = dict(measurement="native_wait4", ethrex_commit=REVISION, config=INPUTS["config.yaml"],
                    genesis=GENESIS, anchor=ANCHOR, current_slot=NOW, inputs=INPUTS, packets=packets,
                    rounds=rounds, heads=HEADS, expected=OUTPUT, controls=controls, warmups=4, pairs=PAIRS)
    if advance:
        expected.update(anchor=EARLY, inputs={**INPUTS, "bootstrap.json": EARLY_BOOTSTRAP})
    require(record.keys() == expected.keys(), "wrong measurement header fields")
    for key, value in expected.items():
        require(exact(record[key], value), f"wrong measurement header {key}")
    return (binaries, launcher), (platform, cpus)


def samples(rows, summary, clients=CLIENTS):
    require(len(rows) == PAIRS * 2, "incomplete pairs")
    results = {client: [] for client in clients}
    times = ("seconds", "cpu_s", "user_s", "system_s")
    for i, row in enumerate(rows):
        pair, pos = divmod(i, 2)
        client = clients[(pair + pos) % 2]
        require(set(row) == {"pair", "client", *times, "peak_bytes", "output"}, "wrong sample fields")
        require(type(row["pair"]) is int and row["pair"] == pair + 1 and row["client"] == client,
                f"wrong client order at pair {pair + 1}")
        require(row["output"] == OUTPUT, "wrong head digest")
        require(all(type(row[k]) in (float, int) and isfinite(row[k]) and row[k] >= 0 for k in times)
                and row["seconds"] > 0 and row["cpu_s"] > 0
                and row["cpu_s"] == row["user_s"] + row["system_s"], "invalid timing")
        rss = row["peak_bytes"]
        require(type(rss) is int and rss > 0 and rss % 1024 == 0, "invalid peak RSS")
        results[client].append(row)
    medians = {}
    for metric in ("seconds", "cpu_s", "peak_bytes"):
        a, b = [[r[metric] for r in results[k]] for k in clients]
        cpp, other = median(a), median(b)
        medians[metric] = {"cpp": cpp, clients[1]: other, clients[1] + "_over_cpp": other / cpp,
                           "cpp_lower": sum(x < y for x, y in zip(a, b)),
                           "tied": sum(x == y for x, y in zip(a, b))}
    require(exact(summary, {"medians": medians}), "wrong paired summary")


def check(directory, table):
    reference = None
    builds_by_name = {}
    if table:
        print("| C++ build | CPUs | Rounds | Elapsed ms | Speedup | CPU ms | Peak MB | C++ wins |")
        print("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
    for name, digests in LOGS.items():
        executables = None
        machines = {}
        advance = name.endswith("-advance")
        for rounds in ((1,) if advance else (1, 8)):
            for count in (1, 8):
                path = directory / f"{name}-{rounds}round-{count}cpu-x86_64.jsonl"
                raw = path.read_bytes()
                require(sha256(raw).hexdigest() == digests[rounds, count], f"changed record {path.name}")
                first, *rows, last = [json.loads(line, object_pairs_hook=unique) for line in raw.splitlines()]
                builds, machine = header(first, rounds, count, advance)
                require(executables is None or executables == builds, "changed client or launcher build")
                executables = builds
                require(machines.setdefault(count, machine) == machine, "changed platform or CPU affinity")
                samples(rows, last)
                if table:
                    stats = last["medians"]
                    def pair_value(key, scale):
                        return " / ".join(f"{stats[key][client] * scale:.2f}" for client in CLIENTS)
                    wins = " / ".join(str(stats[key]["cpp_lower"]) for key in ("seconds", "cpu_s", "peak_bytes"))
                    label = name.removeprefix("ethrex-light-") if name != "ethrex-light" else "initial"
                    print(f"| [{label}](results/{path.name}) | {count} | {rounds} | "
                          f"{pair_value('seconds', 1000)} | {stats['seconds']['ethrex_over_cpp']:.2f}× | "
                          f"{pair_value('cpu_s', 1000)} | {pair_value('peak_bytes', 1e-6)} | {wins} |")
        binaries, launcher = executables
        pair = binaries["ethrex"], launcher
        require(reference is None or reference == pair, "changed Ethrex or launcher between builds")
        if advance or name.endswith("-repeat"):
            require(builds_by_name.get(name.rsplit("-", 1)[0]) == binaries["cpp"],
                    "follow-up used a different C++ build")
        else:
            require(binaries["cpp"] not in builds_by_name.values(), "duplicated C++ build")
        reference = pair
        builds_by_name[name] = binaries["cpp"]
    packed_control = "c72dbd3c26e6acec88ae2e50e1cfad485c131a44ce8eb92b50ac7437ab5229be"
    ungrouped = "c76df479cdbb73d3a3dd39b20e2a209001091d5b68d97fa4f0b9928a32732a19"
    for candidate, control, baseline, cpus, digest in (
        ("lto", "grouped", builds_by_name["ethrex-light-grouped"], 1,
         "fa66a3976cb456933706e187bf358aafdb7e24eb1af05ba94951a1cb794fdb81"),
        ("lto", "grouped", builds_by_name["ethrex-light-grouped"], 8,
         "6135714e73b8f60bdc6cddccdbf50eaf95ffa060f359efd7932fd24d56fa86b7"),
        ("grouped", "ungrouped", ungrouped, 1,
         "8b0f64faac74ef0cbbc42e0fd389128fd3d78569c1034b21b423895d19471daf"),
        ("grouped", "ungrouped", ungrouped, 8,
         "0cc343c93c784d33a059771902c059a2add26dab53d54e6d72de80d3074aaa61"),
        ("compactkeys", "borrow", builds_by_name["ethrex-light-borrow"], 1,
         "b33e532078013eb0ab3248487e42274c3084ad9773957e9d11a6f1ab9f9f01be"),
        ("compactkeys", "borrow", builds_by_name["ethrex-light-borrow"], 8,
         "d4661e9579aee67c8ca50620bc1cc720a77eb364d8a7eceff1cc02a4d1794f5f"),
        ("borrow", "bootstrap", builds_by_name["ethrex-light-bootstrap"], 1,
         "c05e264549fb03036079b772acff65f7f5a2b95b29e35a37c8a6be5457a3144b"),
        ("borrow", "bootstrap", builds_by_name["ethrex-light-bootstrap"], 8,
         "52bb0ee60b89b868c9ae424d43822bd4e0fa094b0081c5355b26a5da5695cac4"),
        ("bootstrap", "affinity", builds_by_name["ethrex-light-affinity"], 1,
         "0752b6e2000267a60a2509bd3fd636875ef04098d98aeaac5cbb0a2ad21a37e1"),
        ("bootstrap", "affinity", builds_by_name["ethrex-light-affinity"], 8,
         "074f76b1a10954c7fa555ca218f201f6e5ab8491489d8071d36c3aa61dd66c85"),
        ("affinity", "stdio", builds_by_name["ethrex-light-stdio"], 1,
         "4de0fb575ce356774c51cca9038a0fa600d88296a731995af88df83a33bb3719"),
        ("affinity", "stdio", builds_by_name["ethrex-light-stdio"], 8,
         "72944f33b241038036f46ba38266f79cdd56674ce1ef4ccf576f56c102056ba9"),
        ("stdio", "size", builds_by_name["ethrex-light-size"], 1,
         "5f43a46c874b0383790b8a4120aa6d7c919efa24ba7e670901de96615be57f84"),
        ("stdio", "size", builds_by_name["ethrex-light-size"], 8,
         "558520e9bd41fa8fd7db1b5316f51abc15e82c9bb8f7327720ce92208b50bfca"),
        ("packed", "compact", builds_by_name["ethrex-light-stdcompact"], 1,
         "cd5ec111c64844295d70f08050506a4f1ef1e6b9d883392f47c04ef423c08db8"),
        ("packed", "compact", builds_by_name["ethrex-light-stdcompact"], 8,
         "4dfc2299f8a01505d37180d9d689ab245e0ed838fbee18732072f5091a890e5a"),
        ("lazy", "packed", packed_control, 1,
         "4dd791b8d759fb8576d0923dd278569ddd7414faf9ceb63179d5064bcd214d14"),
        ("lazy", "packed", packed_control, 8,
         "4288a90790c5835c6bba1ed678bc43608c092c3c5fb2b78070e560d226d3538d"),
    ):
        path = directory / f"light-{candidate}-vs-{control}-{cpus}.jsonl"
        raw = path.read_bytes()
        require(sha256(raw).hexdigest() == digest, f"changed record {path.name}")
        first, *rows, last = [json.loads(line, object_pairs_hook=unique) for line in raw.splitlines()]
        clients = ("cpp", control)
        (binaries, launcher), _ = header(first, 1, cpus, True, clients)
        require(launcher == reference[1] and binaries == {
            "cpp": builds_by_name[f"ethrex-light-{candidate}"],
            control: baseline,
        }, "direct comparison changed builds")
        samples(rows, last, clients)
    print(f"Verified {2 * PAIRS} pairs each for packed / compact, lazy / packed, stdio / size, "
          "affinity / stdio, bootstrap / affinity, borrow / bootstrap, compactkeys / borrow, "
          "grouped / ungrouped and lto / grouped")
    count = sum(map(len, LOGS.values()))
    print(f"Verified {count} C++ / Ethrex light records, {count * PAIRS} pairs and {count * 6} signature rejections")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("results", type=Path, nargs="?", default=RESULTS)
    parser.add_argument("--table", action="store_true", help="print the comparison table in Markdown")
    parser.add_argument("--refs", type=Path, help="also reconstruct all inputs from the pinned Ethrex fixture")
    args = parser.parse_args()
    if args.refs:
        fixtures(args.refs)
    check(args.results, args.table)
