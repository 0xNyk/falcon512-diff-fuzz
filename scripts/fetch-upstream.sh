#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
UPSTREAM_DIR="$ROOT_DIR/upstream"
mkdir -p "$UPSTREAM_DIR"

clone_pinned() {
  local name="$1"
  local url="$2"
  local sha="$3"
  local dest="$UPSTREAM_DIR/$name"
  if [ -d "$dest/.git" ]; then
    echo "[skip] $name already present"
  else
    git clone --filter=blob:none "$url" "$dest"
  fi
  git -C "$dest" checkout --detach "$sha"
}

clone_pinned "PQClean" "https://github.com/PQClean/PQClean.git" "0586a824fc0d49df0b6b6e9179d8d15d06d0974f"
clone_pinned "c-fn-dsa-fx32.64" "https://github.com/pornin/c-fn-dsa-fx32.64.git" "10e9c031bce4705965305bb7e5923f8cd8e286e5"
clone_pinned "solana-falcon512" "https://github.com/blueshift-gg/solana-falcon512.git" "0ee114f669c08bbaa37a607eb596db0214bd762f"
clone_pinned "vector-falcon512" "https://github.com/blueshift-gg/vector-falcon512.git" "57eda6bdd0f38361054dfa6811e7b87c5f423636"

# Fetch unmodified Firedancer PR #9446 ballet/falcon + ballet/keccak256 files at commit 0db222e1
FD_DIR="$UPSTREAM_DIR/firedancer-9446/src/ballet"
mkdir -p "$FD_DIR/falcon" "$FD_DIR/keccak256"
FD_RAW="https://raw.githubusercontent.com/firedancer-io/firedancer/0db222e13ad92c85ad85cd70e82b30fba3199249/src/ballet"
for rel in \
  fd_ballet_base.h \
  falcon/fd_falcon.c \
  falcon/fd_falcon.h \
  falcon/fd_falcon_fq.h \
  falcon/fd_falcon_twiddle.h \
  keccak256/fd_keccak256.c \
  keccak256/fd_keccak256.h \
  keccak256/fd_keccak256_private.h \
  keccak256/fd_keccak256_s2n.c \
  keccak256/fd_shake256.c \
  keccak256/fd_shake256.h; do
  if [ ! -f "$FD_DIR/$rel" ]; then
    curl -fsSL "$FD_RAW/$rel" -o "$FD_DIR/$rel"
  fi
done

echo "All pinned upstream sources ready in $UPSTREAM_DIR"
