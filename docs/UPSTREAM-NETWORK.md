# Offline peer protocol checks

The [Python adapter](../tests/upstream_network.py) checks the SHA-256 of nine test files from the [pinned repositories](../tools/references.tsv) before extracting any test cases. The [C++ runner](../tests/upstream_network.cpp) receives only the inputs and calls the production RPC, gossip and Snappy codecs. Python checks the decoded fields, rejection reasons, case inventory and number of replies. Duplicate inputs fail the run.

```sh
python3 -B tests/upstream_network.py --list-files
make -j2 test-upstream-network UPSTREAM_NETWORK_REFS=../eth-cl-refs
```

The first command prints one path per line relative to the reference directory. It needs neither the client binary nor the source checkouts. The test target needs just those files from the checkouts.

## Coverage

The adapter compares 79 upstream cases across four clients. These counts are separate from the official consensus vectors and SSZ file inventory.

| Source | Cases | What is compared |
| --- | ---: | --- |
| [Lambda Ethereum Consensus](https://github.com/lambdaclass/lambda_ethereum_consensus/blob/18cd542d1c00b8b2b00bcd34b70240a650a39f9c/test/unit/req_resp_test.exs) | 8 | Four Ping values, one Ping error and three Metadata v2 replies. The four Ping requests are also decoded from the same exchanges. |
| [Nimbus](https://github.com/status-im/nimbus-eth2/blob/0608140f37b2abf9ac3a3bbc1d5579fc0904e019/tests/test_honest_validator.nim) | 32 | Exact topic strings, digest, kind and subnet. The expected kind and subnet come from the Nim function calls. |
| [Teku RPC](https://github.com/Consensys/teku/tree/92c457ef9cc8d7b69fe86fa72267c4504f981769/networking/eth2/src/test/java/tech/pegasys/teku/networking/eth2/rpc) | 19 | Twelve distinct protocol IDs, two recorded Status v1 frames, one error reply, three masked CRC32C values and one checksum mismatch. |
| [Teku gossip](https://github.com/Consensys/teku/blob/92c457ef9cc8d7b69fe86fa72267c4504f981769/networking/p2p/src/test/java/tech/pegasys/teku/networking/p2p/libp2p/gossip/GossipTopicShapeTest.java) | 14 | Eight topic labels and six malformed names. Teku groups malformed names under its fallback metrics label. The C++ parser must reject each one. |
| [Prysm](https://github.com/OffchainLabs/prysm/blob/24cc458b58fcd0a5c054d9f7f0313974d06ec1f4/beacon-chain/p2p/message_id_test.go) | 6 | Valid and invalid Snappy message IDs in Phase 0, Altair and Bellatrix. Python uses the Go test inputs, mainnet fork parameters and `hashlib` to compute the expected 20 bytes. Valid payloads use a single raw Snappy literal. |

Response checks cover payload bytes after decompression and re-encoding. Different encoders may produce different compressed bytes. Twenty local controls exercise truncation, checksums, method and metadata versions, byte limits, duplicate or trailing replies, peer fork mismatch, canonical subnet syntax and valid and out-of-range subscriptions. The subscription checks replace the fixture digest with the computed Deneb or Fulu digest for a zero genesis validators root.

## Known difference

Prysm's `TestMsgID_OverlongSnappy` encodes 700 bytes as 700 literals under a 1,000-byte payload limit. Prysm returns an invalid-domain message ID. The C++ API rejects the 1,402-byte input before hashing because its compressed wire bound is 1,198 bytes. The adapter checks that rejection separately and excludes it from the 79 matches.

These checks exercise complete messages offline. They do not run upstream test frameworks, establish peer connections or test incremental transport reads.
