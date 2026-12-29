#!/bin/sh
# Fetch into a temporary directory and publish only the exact pinned tree.
set -eu
path=$1
url=$2
rev=$3
if ! test -e "$path"; then
    mkdir -p "$(dirname "$path")"
    temp=$(mktemp -d "$path.tmp.XXXXXX")
    trap 'rm -rf "$temp"' EXIT
    git init -q "$temp"
    git -C "$temp" remote add origin "$url"
    git -C "$temp" fetch --quiet --depth 1 origin "$rev"
    git -C "$temp" checkout -q --detach FETCH_HEAD
    test "$(git -C "$temp" rev-parse HEAD)" = "$rev"
    mv "$temp" "$path"
    trap - EXIT
fi
if test "$(git -C "$path" rev-parse HEAD)" != "$rev"; then
    echo "Unexpected revision of $path. Expected $rev" >&2
    exit 1
fi
