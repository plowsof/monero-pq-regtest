#!/bin/sh
# Plonky3-recursion at the pinned rev, with patches/plonky3-recursion.patch, next to this repository.
set -e
cd "$(dirname "$0")"
dir=../../../Plonky3-recursion
[ -e "$dir" ] && exit 0
git clone -q https://github.com/Plonky3/Plonky3-recursion "$dir"
git -C "$dir" checkout -q 3a69ba61
git -C "$dir" -c user.name=pq -c user.email=pq@localhost am -q < patches/plonky3-recursion.patch
