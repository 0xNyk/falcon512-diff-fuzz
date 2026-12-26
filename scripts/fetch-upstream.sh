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

# fd_ballet_base.h includes "../util/fd_util.h", so the harness build also needs the
# Firedancer src/util headers at the same pinned commit. Headers only; no util sources
# are compiled. Two includes are commented out upstream and do not exist at this commit.
FD_UTIL_DIR="$UPSTREAM_DIR/firedancer-9446/src/util"
FD_UTIL_RAW="https://raw.githubusercontent.com/firedancer-io/firedancer/0db222e13ad92c85ad85cd70e82b30fba3199249/src/util"
for rel in alloc/fd_alloc.h \
  archive/fd_ar.h \
  archive/fd_tar.h \
  bits/fd_bits.h \
  bits/fd_bits_find_lsb.h \
  bits/fd_bits_find_msb.h \
  bits/fd_bits_tg.h \
  bits/fd_float.h \
  bits/fd_sat.h \
  bits/fd_uwide.h \
  checkpt/fd_checkpt.h \
  cstr/fd_cstr.h \
  env/fd_env.h \
  fd_util.h \
  fd_util_base.h \
  hist/fd_histf.h \
  io/fd_io.h \
  log/fd_log.h \
  math/fd_fxp.h \
  math/fd_sqrt.h \
  math/fd_stat.h \
  net/fd_eth.h \
  net/fd_igmp.h \
  net/fd_ip4.h \
  net/fd_pcap.h \
  net/fd_pcapng.h \
  net/fd_udp.h \
  pod/fd_pod.h \
  rng/fd_rng.h \
  sandbox/fd_sandbox.h \
  sanitize/fd_asan.h \
  sanitize/fd_backtrace.h \
  sanitize/fd_fuzz.h \
  sanitize/fd_msan.h \
  sanitize/fd_sanitize.h \
  sanitize/fd_tsa.h \
  scratch/fd_scratch.h \
  shmem/fd_shmem.h \
  simd/fd_avx.h \
  simd/fd_avx512.h \
  simd/fd_avx512_wwb.h \
  simd/fd_avx512_wwh.h \
  simd/fd_avx512_wwi.h \
  simd/fd_avx512_wwl.h \
  simd/fd_avx512_wwu.h \
  simd/fd_avx512_wwv.h \
  simd/fd_avx_wb.h \
  simd/fd_avx_wc.h \
  simd/fd_avx_wd.h \
  simd/fd_avx_wf.h \
  simd/fd_avx_wh.h \
  simd/fd_avx_wi.h \
  simd/fd_avx_wl.h \
  simd/fd_avx_ws.h \
  simd/fd_avx_wu.h \
  simd/fd_avx_wv.h \
  simd/fd_sse.h \
  simd/fd_sse_vb.h \
  simd/fd_sse_vc.h \
  simd/fd_sse_vd.h \
  simd/fd_sse_vf.h \
  simd/fd_sse_vi.h \
  simd/fd_sse_vl.h \
  simd/fd_sse_vu.h \
  simd/fd_sse_vv.h \
  spad/fd_spad.h \
  tile/fd_tile.h \
  tmpl/fd_sort.c \
  tpool/fd_map_reduce.h \
  tpool/fd_tpool.h \
  wksp/fd_wksp.h; do
  dest="$FD_UTIL_DIR/$rel"
  if [ ! -f "$dest" ]; then
    mkdir -p "$(dirname "$dest")"
    curl -fsSL "$FD_UTIL_RAW/$rel" -o "$dest"
  fi
done

echo "All pinned upstream sources ready in $UPSTREAM_DIR"
