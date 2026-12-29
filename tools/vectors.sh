#!/bin/sh
# Consensus-specs v1.7.3. Recheck cached archives before extraction.
set -eu
target=${1:?destination directory}
mkdir -p "$target"
cd "$target"
release=https://github.com/ethereum/consensus-specs/releases/download/v1.7.3
fetch_vectors() {
    file="$1.tar.gz"
    if ! test -f "$file"; then
        curl -fLsS --retry 3 "$release/$file" -o "$file.part"
        mv "$file.part" "$file"
    fi
    echo "$2  $file" | shasum -a 256 -c -
    if ! test -f ".$1-v1.7.3"; then
        tar xzf "$file"
        touch ".$1-v1.7.3"
    fi
}
fetch_vectors minimal 4da82b30acaa225f373b708976fdbb46da23ddc09680fee8217c3ac3aabd764b
fetch_vectors mainnet b9e54e55b136396bdc756a0f032384a362378903ad970b15cc89893fc2bd4b54
