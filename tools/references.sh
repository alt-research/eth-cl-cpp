#!/bin/sh
set -eu
target=${1:?destination directory for the reference checkouts}
mkdir -p "$target"
here=$(dirname "$0")
while read -r name url rev; do
    echo "Checking out $name at $rev"
    "$here/dependency.sh" "$target/$name" "$url" "$rev"
done < "$here/references.tsv"
