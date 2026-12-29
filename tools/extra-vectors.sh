#!/bin/sh
# Supplemental archives used by the eth-cl-rattle conformance run.
set -eu
target=${1:?new output directory}
mkdir -p "$target"
cd "$target"
fetch_file() {
    if ! test -f "$1"; then
        curl -fLsS --retry 3 "$2" -o "$1.part"
        mv "$1.part" "$1"
    fi
    echo "$3  $1" | shasum -a 256 -c -
}
mkdir -p bls crypto deposits slashing ssz
fetch_file deposits/test_cases.yaml https://raw.githubusercontent.com/ethereum/EIPs/master/assets/eip-4881/test_cases.yaml 0317dfca9bcc2ba709a6f082c40b9e126e4d7670b5b8743f2078d706953dd302
fetch_file bls.tar.gz https://github.com/ethereum/bls12-381-tests/releases/download/v0.1.2/bls_tests_yaml.tar.gz a4ef909b6248395094949a3bcdeb4e1b5b999733d4436f2c5006edba99d29279
fetch_file ssz.tar.gz https://github.com/ethereum/ssz-specs/releases/download/v0.2.0/ssz-test-vectors-v0.2.0.tar.gz a4431f19f99b6f153517cc53c96a0aba6e0713255e7283f795452b13ca91a776
fetch_file slashing.tar.gz https://github.com/eth-clients/slashing-protection-interchange-tests/archive/refs/tags/v5.3.0.tar.gz 516d551cfb3e50e4ac2f42db0992f4ceb573a7cb1616d727a725c8161485329f
fetch_file crypto.zip https://github.com/ethereum/cryptography-specs/releases/download/v0.1.0/tests.zip eeb4893eb544f770810d9499007ebb0b9319431ea412bd54736e1c274da3d037
for archive in bls ssz slashing; do
    tar -xzf "$archive.tar.gz" -C "$archive"
done
unzip -oq crypto.zip -d crypto
