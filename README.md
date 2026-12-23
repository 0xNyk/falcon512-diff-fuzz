# falcon512-diff-fuzz

![Falcon-512 Differential Fuzzing Receipt Card](assets/falcon512-diff-fuzz-card.png)

I built this differential fuzzing harness to cross-check four unmodified Falcon-512 / FN-DSA verifiers relevant to Solana's post-quantum ecosystem. A separate Lean 4 specification covers a small model of Falcon's number checks:

1. **PQClean Round 3** (`falcon-512` compact + `falcon-padded-512`, commit `0586a824`)
2. **Blueshift / Squads mainnet verifier** (`blueshift-gg/solana-falcon512` `0ee114f6` + `vector-falcon512` `57eda6bd`)
3. **Firedancer PR #9446** (`src/ballet/falcon/fd_falcon.c`, commit `0db222e1`, compiled both `-O2` and `-O3 -ffast-math`)
4. **NIST post-Sep-28 fixed-point FN-DSA** (`pornin/c-fn-dsa-fx32.64`, commit `10e9c031`, both AVX2 and portable)

*Status verification from primary source:* Firedancer PR `#9446` (`0db222e1`) was **closed without merging on Jul 8, 2026** (`src/ballet/falcon` is not on Firedancer `main` `f37f01eb`). Squads' mainnet Falcon-512 multisig uses Blueshift's open-source `solana-falcon512` / `vector-falcon512` crates.

## Key Verified Findings (`results.json`)

### 1. Blueshift / Squads (`solana-falcon512`) Has 0 Divergences on Round 3 Parity
- **1,000 / 1,000** valid PQClean Round 3 signatures pass on Blueshift/Squads.
- **0 divergences** vs PQClean `falcon-padded-512` across **150,000** mutated differential fuzz cases.
- **Exact L2 norm boundary verified:** algebraically constructed signatures at squared norm `34,034,725` and `34,034,726` accept; `34,034,727` rejects.

### 2. 100% Wire-Incompatible With NIST's Post-Sep-28 Fixed-Point FN-DSA
- **0 / 100** fixed-point FN-DSA signatures verify on Blueshift/Squads, PQClean, or Firedancer `#9446`.
- **0 / 1,000** Round 3 signatures verify on `pornin/c-fn-dsa-fx32.64`.
- Root cause: NIST's fixed-point FN-DSA draft adds BUFF public-key binding + domain separation and enforces `B_INF = 840` on both `s1` and `s2`. Any protocol locking native accounts into pre-standard Round 3 Falcon faces a breaking migration when NIST finalizes FN-DSA.

### 3. Five Confirmed Consensus-Splitting Bugs in Closed Firedancer PR `#9446` (`fd_falcon.c`)
If anyone revives Firedancer PR `#9446` as a native validator verifier, it diverges from PQClean in five distinct ways (**618** total fuzz divergences across 150,000 cases, **0** divergences between `-O2` and `-O3 -ffast-math`):

1. **16.8% false reject on valid PQClean compact signatures (`168 / 1,000` rejected):** `fd_falcon.c:130` checks `avail < 16` instead of consuming the final bits cleanly.
2. **Accepts `-0` malleable Golomb-Rice encodings (`B1`):** `fd_falcon.c:173` fails to reject `sign = 1, mag = 0`.
3. **Accepts out-of-range `mag = 2048` (`B3`):** `fd_falcon.c:174` permits magnitude `2048` above the canonical `2047` bound.
4. **Accepts trailing zero bytes on compact `0x39` signatures (`B5`):** `fd_falcon.c:199` accepts `+1` byte and `1,065`-byte padded-length trailing zeros on compact headers.
5. **Double-counts zero bits in the `tail == 0` slow path (`B9`):** `fd_falcon.c:147` rejects valid compact and padded signatures whose Golomb-Rice unary run crosses the slow path.

Exact hex reproducers for all boundary vectors (`B1`-`B9`) are saved in [`reproducers.txt`](reproducers.txt).

## Cross-Verifier Matrix (Directly Measured)

| Verifier | 1,000 R3 Valid Sigs | 100 FN-DSA Sigs | L2 Norm `34,034,726` / `727` | 150k Fuzz Divergences |
|---|---:|---:|:---:|---:|
| PQClean R3 (`falcon-padded-512`) | 1,000 / 1,000 | 0 / 100 | Accept / Reject | Baseline (0) |
| Blueshift / Squads (`solana-falcon512`) | 1,000 / 1,000 | 0 / 100 | Accept / Reject | **0** vs PQClean Padded |
| Firedancer PR `#9446` (`fd_falcon.c` `-O2`/`-O3`) | **832 / 1,000** (compact), 1,000 / 1,000 (padded) | 0 / 100 | Accept / Reject | **618** vs PQClean Compact |
| NIST Fixed-Point FN-DSA (`c-fn-dsa-fx32.64`) | **0 / 1,000** | 100 / 100 | N/A (FN-DSA `B_INF=840`) | **0** (AVX2 vs portable) |

## Formal Verification (Lean 4.36.0)

`lean/Falcon512Spec.lean` formally proves **16 theorems** (0 `sorry`, 0 custom axioms) covering:
- Exact L2 squared-norm acceptance boundary (`34,034,725`, `34,034,726`, `34,034,727`) and monotonicity
- Integer overflow bounds (`i64` vs `u32` for centered norm, `B_INF = 840`, and Golomb bound)
- Centered mod-`q` (`q = 12289`) bounds, congruence, injectivity, and square bound
- Signature/pubkey header injectivity (`0x39`, `0x09`)
- Uniqueness of the (sign, magnitude) pair for a coefficient, plus explicit formal counterexamples for `-0` malleability and `mod q` wraparound

The theorems describe a small specification that I wrote. They aren't connected to the four verifiers or the fuzzing harness, and they don't model the Golomb-Rice bit stream.

## Reproduce Locally

```bash
# 1. Fetch exact pinned upstream commits into upstream/
./scripts/fetch-upstream.sh

# 2. Build and run the 150,000-case differential fuzzer (Rust >= 1.87 / 1.100.1 required by solana-shake)
cargo run --manifest-path harness/Cargo.toml --release

# 3. Verify Lean 4 formal proofs (requires Lean 4 / elan)
cd lean && lake build
```

## License

MIT. See [LICENSE](LICENSE).
