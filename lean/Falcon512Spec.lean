/-
  Formal Verification of Falcon-512 Verification Acceptance Predicates
  Zero sorry, zero custom axioms.
  Covers:
  1. Exact L2 norm bound (34034726) and 32-bit / 64-bit accumulator overflow bounds
     (including FN-DSA B_INF = 840 and Round 3 Golomb-Rice bound 2047).
  2. q = 12289 centered reduction bijection [0, 12288] -> [-6144, 6144].
  3. Header byte uniqueness for Falcon-512 signatures (0x39) and public keys (0x09).
  4. Canonical Golomb-Rice coefficient encoding uniqueness (Algorithm 18) and
     exact non-canonical counterexamples (-0 malleability and mod-q wrap-around).
-/

namespace Falcon512Spec

def Q : Nat := 12289
def N : Nat := 512
def LOGN : Nat := 9
def NORM_BOUND : Nat := 34034726
def GOLOMB_MAX_MAG : Nat := 2048
def FNDSA_B_INF : Nat := 840
def U32_MAX : Nat := 4294967295
def I64_MAX : Nat := 9223372036854775807

/-! ### 1. Exact L2 Norm Acceptance Predicate & Overflow Bounds -/

def acceptNorm (sqNorm : Nat) : Bool :=
  decide (sqNorm ≤ NORM_BOUND)

theorem acceptNorm_boundary_below : acceptNorm (NORM_BOUND - 1) = true := by
  decide

theorem acceptNorm_boundary_exact : acceptNorm NORM_BOUND = true := by
  decide

theorem acceptNorm_boundary_above : acceptNorm (NORM_BOUND + 1) = false := by
  decide

theorem acceptNorm_iff (sqNorm : Nat) :
    acceptNorm sqNorm = true ↔ sqNorm ≤ NORM_BOUND := by
  unfold acceptNorm
  simp

theorem acceptNorm_monotone {a b : Nat} (h : a ≤ b) (hb : acceptNorm b = true) :
    acceptNorm a = true := by
  rw [acceptNorm_iff] at hb ⊢
  omega

/-- Maximum squared norm for 2*N = 1024 centered coefficients in [-6144, 6144]
    fits strictly inside signed 64-bit integer (I64_MAX) without overflow. -/
theorem max_centered_sqnorm_fits_i64 :
    (2 * N) * ((Q / 2) * (Q / 2)) < I64_MAX := by
  decide

/-- Maximum squared norm for 2*N = 1024 centered coefficients in [-6144, 6144]
    overflows unsigned 32-bit integer (U32_MAX), proving why 32-bit norm
    accumulators require saturation or an explicit L-infinity bound. -/
theorem max_centered_sqnorm_overflows_u32 :
    (2 * N) * ((Q / 2) * (Q / 2)) > U32_MAX := by
  decide

/-- Under FN-DSA's L-infinity bound B_INF = 840 on both s1 and s2,
    the total squared norm fits strictly inside u32 without overflow. -/
theorem fndsa_binf_sqnorm_fits_u32 :
    (2 * N) * (FNDSA_B_INF * FNDSA_B_INF) ≤ U32_MAX := by
  decide

/-- Under Round 3 Falcon-512's Golomb-Rice bound |s2[i]| <= 2047,
    even if applied to all 1024 coordinates, the sum fits inside u32. -/
theorem golomb_bound_sqnorm_fits_u32 :
    (2 * N) * ((GOLOMB_MAX_MAG - 1) * (GOLOMB_MAX_MAG - 1)) ≤ U32_MAX := by
  decide

/-! ### 2. q = 12289 Centered Reduction [-6144, 6144] -/

def centerQ (x : Nat) : Int :=
  if x > Q / 2 then (x : Int) - (Q : Int) else (x : Int)

theorem centerQ_bounds (x : Nat) (hx : x < Q) :
    -(Q / 2 : Int) ≤ centerQ x ∧ centerQ x ≤ (Q / 2 : Int) := by
  unfold centerQ Q at *
  split <;> omega

theorem centerQ_congruent_mod_q (x : Nat) (hx : x < Q) :
    centerQ x % (Q : Int) = (x : Int) := by
  unfold centerQ Q at *
  split
  · omega
  · omega

theorem centerQ_injective (x y : Nat) (hx : x < Q) (hy : y < Q)
    (heq : centerQ x = centerQ y) : x = y := by
  unfold centerQ Q at *
  split at heq <;> split at heq <;> omega

theorem centerQ_sq_bound (x : Nat) (hx : x < Q) :
    centerQ x * centerQ x ≤ (6144 : Int) * 6144 := by
  have hb := centerQ_bounds x hx
  have h1 : -(6144 : Int) ≤ centerQ x := by
    simpa [Q] using hb.1
  have h2 : centerQ x ≤ (6144 : Int) := by
    simpa [Q] using hb.2
  have hnonneg : (0 : Int) ≤ (6144 - centerQ x) * (6144 + centerQ x) :=
    Int.mul_nonneg (by omega) (by omega)
  have hexpand : (6144 - centerQ x) * (6144 + centerQ x) =
      (6144 : Int) * 6144 - centerQ x * centerQ x := by
    rw [Int.sub_mul, Int.mul_add, Int.mul_add, Int.mul_comm (centerQ x) 6144]
    omega
  omega

/-! ### 3. Header Byte Uniqueness (0x39 signature, 0x09 pubkey) -/

def sigHeader (logn : Nat) : Nat := 0x30 + logn
def pkHeader (logn : Nat) : Nat := logn

theorem sigHeader_falcon512 : sigHeader LOGN = 0x39 := by decide
theorem pkHeader_falcon512 : pkHeader LOGN = 0x09 := by decide

theorem sigHeader_injective (a b : Nat) (h : sigHeader a = sigHeader b) : a = b := by
  unfold sigHeader at h
  omega

theorem pkHeader_injective (a b : Nat) (h : pkHeader a = pkHeader b) : a = b := by
  unfold pkHeader at h
  exact h

theorem sigHeader_distinct_from_legacy_and_other_formats :
    sigHeader LOGN ≠ 0x29 ∧
    sigHeader LOGN ≠ 0x49 ∧
    sigHeader LOGN ≠ 0x59 ∧
    sigHeader LOGN ≠ 0x3A := by
  decide

/-! ### 4. Canonical Golomb-Rice Encoding Uniqueness (Algorithm 18) -/

/-- Algorithm 18 canonicality predicate for a decoded (sign, mag) coefficient. -/
def isCanonicalCoeff (sign : Bool) (mag : Nat) : Prop :=
  mag < GOLOMB_MAX_MAG ∧ ¬(sign = true ∧ mag = 0)

def decodeCoeff (sign : Bool) (mag : Nat) : Int :=
  if sign then -(mag : Int) else (mag : Int)

theorem decodeCoeff_canonical_range (sign : Bool) (mag : Nat)
    (h : isCanonicalCoeff sign mag) :
    -(2047 : Int) ≤ decodeCoeff sign mag ∧ decodeCoeff sign mag ≤ 2047 := by
  unfold isCanonicalCoeff GOLOMB_MAX_MAG at h
  unfold decodeCoeff
  cases sign <;> simp_all <;> omega

/-- Uniqueness theorem: two canonical (sign, mag) pairs decode to the same
    signed integer if and only if they are identical. -/
theorem canonical_coeff_unique (s1 s2 : Bool) (m1 m2 : Nat)
    (h1 : isCanonicalCoeff s1 m1) (h2 : isCanonicalCoeff s2 m2)
    (heq : decodeCoeff s1 m1 = decodeCoeff s2 m2) :
    s1 = s2 ∧ m1 = m2 := by
  unfold isCanonicalCoeff GOLOMB_MAX_MAG at h1 h2
  unfold decodeCoeff at heq
  cases s1 <;> cases s2 <;> simp_all <;> omega

/-- Counterexample 1 (Firedancer PR #9446 Bug B1):
    Without the ¬(sign = true ∧ mag = 0) check, (true, 0) and (false, 0) are
    distinct encodings that decode to the same value 0 (-0 malleability). -/
theorem neg_zero_malleability_counterexample :
    decodeCoeff true 0 = decodeCoeff false 0 ∧
    ¬isCanonicalCoeff true 0 ∧
    isCanonicalCoeff false 0 := by
  unfold decodeCoeff isCanonicalCoeff GOLOMB_MAX_MAG
  decide

/-- Counterexample 2 (Firedancer PR #9446 mag < Q wrap-around):
    Without the mag < 2048 check, (false, 12288) and (true, 1) are distinct
    encodings whose mod-Q reductions agree (12288 ≡ -1 mod 12289). -/
theorem mod_q_wraparound_counterexample :
    (decodeCoeff false (Q - 1)) % (Q : Int) = (decodeCoeff true 1) % (Q : Int) ∧
    ¬isCanonicalCoeff false (Q - 1) ∧
    isCanonicalCoeff true 1 := by
  unfold decodeCoeff isCanonicalCoeff GOLOMB_MAX_MAG Q
  decide

end Falcon512Spec

#print axioms Falcon512Spec.acceptNorm_boundary_below
#print axioms Falcon512Spec.acceptNorm_boundary_exact
#print axioms Falcon512Spec.acceptNorm_boundary_above
#print axioms Falcon512Spec.acceptNorm_monotone
#print axioms Falcon512Spec.max_centered_sqnorm_fits_i64
#print axioms Falcon512Spec.max_centered_sqnorm_overflows_u32
#print axioms Falcon512Spec.fndsa_binf_sqnorm_fits_u32
#print axioms Falcon512Spec.golomb_bound_sqnorm_fits_u32
#print axioms Falcon512Spec.centerQ_bounds
#print axioms Falcon512Spec.centerQ_congruent_mod_q
#print axioms Falcon512Spec.centerQ_injective
#print axioms Falcon512Spec.centerQ_sq_bound
#print axioms Falcon512Spec.sigHeader_injective
#print axioms Falcon512Spec.canonical_coeff_unique
#print axioms Falcon512Spec.neg_zero_malleability_counterexample
#print axioms Falcon512Spec.mod_q_wraparound_counterexample
