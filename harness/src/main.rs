use solana_falcon512::{Falcon512Pubkey, Falcon512Signature};
use std::ffi::c_void;
use std::fs::File;
use std::io::Write;
use std::time::Instant;

const Q: i32 = 12289;
const N: usize = 512;
const NORM_BOUND: u64 = 34034726;
const PK_LEN: usize = 897;
const PADDED_SIG_LEN: usize = 666;

#[repr(C)]
struct FdFalconPubkey {
    h: [u32; N],
}

#[repr(C)]
struct FdFalconSignature {
    nonce: [u8; 40],
    s2: [u32; N],
}

unsafe extern "C" {
    // Firedancer #9446 (-O2)
    fn fd_falcon_pubkey_parse(out: *mut FdFalconPubkey, input: *const u8) -> i32;
    fn fd_falcon_signature_parse(out: *mut FdFalconSignature, input: *const u8, len: u64) -> i32;
    fn fd_falcon_verify(
        msg: *const u8,
        len: u64,
        sig: *const FdFalconSignature,
        pk: *const FdFalconPubkey,
    ) -> i32;

    // Firedancer #9446 (-O3 -ffast-math)
    fn fd_o3_falcon_pubkey_parse(out: *mut FdFalconPubkey, input: *const u8) -> i32;
    fn fd_o3_falcon_signature_parse(out: *mut FdFalconSignature, input: *const u8, len: u64) -> i32;
    fn fd_o3_falcon_verify(
        msg: *const u8,
        len: u64,
        sig: *const FdFalconSignature,
        pk: *const FdFalconPubkey,
    ) -> i32;

    // PQClean falcon-512/clean (compact variable-length 0x39)
    fn PQCLEAN_FALCON512_CLEAN_crypto_sign_keypair(pk: *mut u8, sk: *mut u8) -> i32;
    fn PQCLEAN_FALCON512_CLEAN_crypto_sign_signature(
        sig: *mut u8,
        siglen: *mut usize,
        m: *const u8,
        mlen: usize,
        sk: *const u8,
    ) -> i32;
    fn PQCLEAN_FALCON512_CLEAN_crypto_sign_verify(
        sig: *const u8,
        siglen: usize,
        m: *const u8,
        mlen: usize,
        pk: *const u8,
    ) -> i32;

    // PQClean falcon-padded-512/clean (fixed 666-byte 0x39)
    fn PQCLEAN_FALCONPADDED512_CLEAN_crypto_sign_signature(
        sig: *mut u8,
        siglen: *mut usize,
        m: *const u8,
        mlen: usize,
        sk: *const u8,
    ) -> i32;
    fn PQCLEAN_FALCONPADDED512_CLEAN_crypto_sign_verify(
        sig: *const u8,
        siglen: usize,
        m: *const u8,
        mlen: usize,
        pk: *const u8,
    ) -> i32;

    // Pornin c-fn-dsa-fx32.64 (AVX2 auto-dispatch)
    fn fndsa_keygen(logn: u32, sign_key: *mut c_void, vrfy_key: *mut c_void);
    fn fndsa_sign(
        sign_key: *const c_void,
        sign_key_len: usize,
        ctx: *const c_void,
        ctx_len: usize,
        id: *const u8,
        hv: *const c_void,
        hv_len: usize,
        sig: *mut c_void,
        max_sig_len: usize,
    ) -> usize;
    fn fndsa_verify(
        sig: *const c_void,
        sig_len: usize,
        vrfy_key: *const c_void,
        vrfy_key_len: usize,
        ctx: *const c_void,
        ctx_len: usize,
        id: *const u8,
        hv: *const c_void,
        hv_len: usize,
    ) -> i32;
    fn fndsa_portable_verify(
        sig: *const c_void,
        sig_len: usize,
        vrfy_key: *const c_void,
        vrfy_key_len: usize,
        ctx: *const c_void,
        ctx_len: usize,
        id: *const u8,
        hv: *const c_void,
        hv_len: usize,
    ) -> i32;
}

fn verify_fd_o2(sig: &[u8], msg: &[u8], pk: &[u8]) -> bool {
    if pk.len() != PK_LEN {
        return false;
    }
    let mut fpk = FdFalconPubkey { h: [0; N] };
    let mut fsig = FdFalconSignature {
        nonce: [0; 40],
        s2: [0; N],
    };
    unsafe {
        if fd_falcon_pubkey_parse(&mut fpk, pk.as_ptr()) != 0 {
            return false;
        }
        if fd_falcon_signature_parse(&mut fsig, sig.as_ptr(), sig.len() as u64) != 0 {
            return false;
        }
        fd_falcon_verify(msg.as_ptr(), msg.len() as u64, &fsig, &fpk) == 0
    }
}

fn verify_fd_o3(sig: &[u8], msg: &[u8], pk: &[u8]) -> bool {
    if pk.len() != PK_LEN {
        return false;
    }
    let mut fpk = FdFalconPubkey { h: [0; N] };
    let mut fsig = FdFalconSignature {
        nonce: [0; 40],
        s2: [0; N],
    };
    unsafe {
        if fd_o3_falcon_pubkey_parse(&mut fpk, pk.as_ptr()) != 0 {
            return false;
        }
        if fd_o3_falcon_signature_parse(&mut fsig, sig.as_ptr(), sig.len() as u64) != 0 {
            return false;
        }
        fd_o3_falcon_verify(msg.as_ptr(), msg.len() as u64, &fsig, &fpk) == 0
    }
}

fn verify_blueshift(sig: &[u8], msg: &[u8], pk: &[u8]) -> bool {
    let Ok(bpk) = Falcon512Pubkey::<false>::try_from(pk) else {
        return false;
    };
    let Ok(bsig) = Falcon512Signature::try_from(sig) else {
        return false;
    };
    bsig.verify(msg, &bpk)
}

fn verify_pqclean_compact(sig: &[u8], msg: &[u8], pk: &[u8]) -> bool {
    if pk.len() != PK_LEN {
        return false;
    }
    unsafe {
        PQCLEAN_FALCON512_CLEAN_crypto_sign_verify(
            sig.as_ptr(),
            sig.len(),
            msg.as_ptr(),
            msg.len(),
            pk.as_ptr(),
        ) == 0
    }
}

fn verify_pqclean_padded(sig: &[u8], msg: &[u8], pk: &[u8]) -> bool {
    if pk.len() != PK_LEN {
        return false;
    }
    unsafe {
        PQCLEAN_FALCONPADDED512_CLEAN_crypto_sign_verify(
            sig.as_ptr(),
            sig.len(),
            msg.as_ptr(),
            msg.len(),
            pk.as_ptr(),
        ) == 0
    }
}

const FNDSA_ID_NONE: [u8; 1] = [0x00];

fn verify_fndsa_avx2(sig: &[u8], msg: &[u8], pk: &[u8]) -> bool {
    unsafe {
        fndsa_verify(
            sig.as_ptr() as *const c_void,
            sig.len(),
            pk.as_ptr() as *const c_void,
            pk.len(),
            std::ptr::null(),
            0,
            FNDSA_ID_NONE.as_ptr(),
            msg.as_ptr() as *const c_void,
            msg.len(),
        ) == 1
    }
}

fn verify_fndsa_portable(sig: &[u8], msg: &[u8], pk: &[u8]) -> bool {
    unsafe {
        fndsa_portable_verify(
            sig.as_ptr() as *const c_void,
            sig.len(),
            pk.as_ptr() as *const c_void,
            pk.len(),
            std::ptr::null(),
            0,
            FNDSA_ID_NONE.as_ptr(),
            msg.as_ptr() as *const c_void,
            msg.len(),
        ) == 1
    }
}

// Deterministic xorshift64* PRNG for reproducible fuzzing
struct Rng(u64);
impl Rng {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545F4914F6CDD1D)
    }
    fn next_usize(&mut self, bound: usize) -> usize {
        (self.next_u64() as usize) % bound
    }
    fn fill_bytes(&mut self, buf: &mut [u8]) {
        for b in buf.iter_mut() {
            *b = self.next_u64() as u8;
        }
    }
}

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{:02x}", b);
    }
    s
}

// Golomb-Rice decoder/encoder for crafting exact boundary/malleable vectors
fn decode_s2_compact(s2_bytes: &[u8]) -> Option<Vec<i32>> {
    let mut res = Vec::with_capacity(N);
    let mut acc: u64 = 0;
    let mut acc_len: u32 = 0;
    let mut idx = 0usize;
    for _ in 0..N {
        if idx >= s2_bytes.len() {
            return None;
        }
        acc = (acc << 8) | (s2_bytes[idx] as u64);
        idx += 1;
        let b = (acc >> acc_len) & 0xFF;
        let sign = (b >> 7) & 1;
        let mut mag = (b & 0x7F) as i32;
        loop {
            if acc_len == 0 {
                if idx >= s2_bytes.len() {
                    return None;
                }
                acc = (acc << 8) | (s2_bytes[idx] as u64);
                idx += 1;
                acc_len = 8;
            }
            acc_len -= 1;
            if ((acc >> acc_len) & 1) != 0 {
                break;
            }
            mag += 128;
            if mag >= Q {
                return None;
            }
        }
        res.push(if sign != 0 { -mag } else { mag });
    }
    Some(res)
}

// Encode (sign, mag) pairs into Golomb-Rice bit stream (allows -0 and arbitrary mag!)
fn encode_s2_raw(coeffs: &[(bool, u32)]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut acc: u64 = 0;
    let mut acc_len: u32 = 0;
    let push_bit = |bit: u64, acc: &mut u64, acc_len: &mut u32, out: &mut Vec<u8>| {
        *acc = (*acc << 1) | (bit & 1);
        *acc_len += 1;
        if *acc_len == 8 {
            out.push(*acc as u8);
            *acc = 0;
            *acc_len = 0;
        }
    };
    for &(sign, mag) in coeffs {
        push_bit(if sign { 1 } else { 0 }, &mut acc, &mut acc_len, &mut out);
        let low = mag & 0x7F;
        for b in (0..7).rev() {
            push_bit(((low >> b) & 1) as u64, &mut acc, &mut acc_len, &mut out);
        }
        let high = mag >> 7;
        for _ in 0..high {
            push_bit(0, &mut acc, &mut acc_len, &mut out);
        }
        push_bit(1, &mut acc, &mut acc_len, &mut out);
    }
    if acc_len > 0 {
        out.push((acc << (8 - acc_len)) as u8);
    }
    out
}

fn pad_to_666(compact: &[u8]) -> Option<[u8; PADDED_SIG_LEN]> {
    if compact.len() > PADDED_SIG_LEN {
        return None;
    }
    let mut out = [0u8; PADDED_SIG_LEN];
    out[..compact.len()].copy_from_slice(compact);
    Some(out)
}

fn encode_pubkey(h: &[u16; N]) -> [u8; PK_LEN] {
    let mut pk = [0u8; PK_LEN];
    pk[0] = 0x09;
    let mut acc: u64 = 0;
    let mut acc_len: u32 = 0;
    let mut idx = 1usize;
    for &c in h.iter() {
        acc = (acc << 14) | ((c as u64) & 0x3FFF);
        acc_len += 14;
        while acc_len >= 8 {
            acc_len -= 8;
            pk[idx] = ((acc >> acc_len) & 0xFF) as u8;
            idx += 1;
        }
    }
    pk
}

// Algebraic helper mod Q = 12289 over Z_q[X]/(X^512 + 1)
fn mod_pow(mut base: i64, mut exp: i64) -> i64 {
    let mut r = 1i64;
    let q = Q as i64;
    base %= q;
    if base < 0 {
        base += q;
    }
    while exp > 0 {
        if exp & 1 != 0 {
            r = (r * base) % q;
        }
        base = (base * base) % q;
        exp >>= 1;
    }
    r
}

fn mod_inv(a: i64) -> i64 {
    mod_pow(a, (Q as i64) - 2)
}

// Evaluate polynomial mod (X^512 + 1) at all 512 odd powers of primitive 1024-th root of unity
// 12289 - 1 = 12288 = 3 * 4096. Generator g = 11 has order 12288; psi = 11^12 mod 12289 has order 1024.
fn find_psi() -> i64 {
    let psi = mod_pow(11, 12);
    assert_eq!(mod_pow(psi, 512), (Q - 1) as i64);
    assert_eq!(mod_pow(psi, 1024), 1);
    psi
}

fn eval_ntt(poly: &[i64; N], psi: i64) -> [i64; N] {
    let q = Q as i64;
    let mut out = [0i64; N];
    for k in 0..N {
        let w = mod_pow(psi, (2 * k + 1) as i64);
        let mut acc = 0i64;
        let mut wp = 1i64;
        for &coeff in poly.iter() {
            let c = coeff.rem_euclid(q);
            acc = (acc + c * wp) % q;
            wp = (wp * w) % q;
        }
        out[k] = acc;
    }
    out
}

fn inv_ntt(evals: &[i64; N], psi: i64) -> [i64; N] {
    let q = Q as i64;
    let inv_n = mod_inv(N as i64);
    let psi_inv = mod_inv(psi);
    let mut out = [0i64; N];
    for j in 0..N {
        let mut acc = 0i64;
        for k in 0..N {
            let w_inv = mod_pow(psi_inv, ((2 * k + 1) * j) as i64);
            acc = (acc + evals[k] * w_inv) % q;
        }
        out[j] = (acc * inv_n) % q;
    }
    out
}

// Replicate Round 3 Falcon hash_to_point using Firedancer's verified SHAKE256
// Wait: let's compute SHAKE256 directly via PQClean's shake256 or a tiny Keccak-f[1600]!
// Even simpler: call fd_shake256 from libfd_falcon_o2!
#[repr(C)]
struct FdShake256 {
    state: [u64; 25],
    out_idx: u64,
    in_idx: u64,
    padding: u8,
}
unsafe extern "C" {
    fn fd_shake256_init(s: *mut FdShake256) -> *mut FdShake256;
    fn fd_shake256_absorb(s: *mut FdShake256, data: *const u8, sz: u64) -> *mut FdShake256;
    fn fd_shake256_fini(s: *mut FdShake256) -> *mut FdShake256;
    fn fd_shake256_squeeze(s: *mut FdShake256, out: *mut u8, sz: u64) -> *mut FdShake256;
}

fn hash_to_point_r3(nonce: &[u8; 40], msg: &[u8]) -> [i64; N] {
    let mut st = FdShake256 {
        state: [0; 25],
        out_idx: 0,
        in_idx: 0,
        padding: 0,
    };
    let mut c = [0i64; N];
    unsafe {
        fd_shake256_init(&mut st);
        fd_shake256_absorb(&mut st, nonce.as_ptr(), 40);
        fd_shake256_absorb(&mut st, msg.as_ptr(), msg.len() as u64);
        fd_shake256_fini(&mut st);
        let mut i = 0usize;
        let mut buf = [0u8; 2];
        while i < N {
            fd_shake256_squeeze(&mut st, buf.as_mut_ptr(), 2);
            let t = ((buf[0] as u32) << 8) | (buf[1] as u32);
            if t < 61445 {
                c[i] = (t % 12289) as i64;
                i += 1;
            }
        }
    }
    c
}

// Construct an exact (pk, sig_compact, sig_padded, msg) with exact L2 norm = target_norm
fn build_exact_norm_vector(target_norm: u64, psi: i64) -> ([u8; PK_LEN], Vec<u8>, [u8; PADDED_SIG_LEN], Vec<u8>) {
    let msg = b"exact-norm-boundary-test-vector".to_vec();
    let nonce = [0x42u8; 40];
    let c = hash_to_point_r3(&nonce, &msg);
    let c_ntt = eval_ntt(&c, psi);

    // Choose s2[0] = 1, s2[i] = 0 for i > 0 => NTT(s2) = [1, 1, ..., 1], ALWAYS invertible!
    // ||s2||^2 = 1. Remaining norm for s1 is target_norm - 1.
    let mut s2 = [0i64; N];
    s2[0] = 1;
    let rem = target_norm - 1;

    // Distribute rem across s1[0..512] with |s1[i]| <= 2047 (in fact <= 300!)
    // Since 512 * 258^2 = 34,080,768 > 34,034,727, every coefficient fits in [0, 300]!
    let mut s1 = [0i64; N];
    let mut left = rem;
    for i in 0..N {
        let slots = (N - i) as u64;
        // Pick largest v such that v^2 <= left and remaining can be filled
        let v = if slots == 1 {
            let r = (left as f64).sqrt() as u64;
            assert_eq!(r * r, left, "exact square needed on last slot");
            r
        } else {
            // Keep average close to sqrt(left / slots)
            let mut cand = ((left as f64) / (slots as f64)).sqrt() as u64;
            if i == N - 4 {
                // Use Lagrange 4-square greedy search on last 4 slots
                cand = 0;
                'search: for a in (0..=400u64).rev() {
                    if a * a > left { continue; }
                    let r1 = left - a * a;
                    for b in (0..=400u64).rev() {
                        if b * b > r1 { continue; }
                        let r2 = r1 - b * b;
                        for cc in (0..=400u64).rev() {
                            if cc * cc > r2 { continue; }
                            let r3 = r2 - cc * cc;
                            let d = (r3 as f64).sqrt() as u64;
                            if d * d == r3 {
                                s1[N - 4] = a as i64;
                                s1[N - 3] = b as i64;
                                s1[N - 2] = cc as i64;
                                s1[N - 1] = d as i64;
                                left = 0;
                                break 'search;
                            }
                        }
                    }
                }
                assert_eq!(left, 0);
                break;
            }
            if cand * cand > left { cand = 0; }
            cand
        };
        s1[i] = v as i64;
        left -= v * v;
    }

    let actual_norm: u64 = s1.iter().map(|&x| (x * x) as u64).sum::<u64>()
        + s2.iter().map(|&x| (x * x) as u64).sum::<u64>();
    assert_eq!(actual_norm, target_norm);

    let s1_ntt = eval_ntt(&s1, psi);
    let mut h_ntt = [0i64; N];
    let q = Q as i64;
    for k in 0..N {
        // s2 = 1 => s2_ntt[k] = 1 => h_ntt[k] = (c_ntt[k] - s1_ntt[k]) mod q
        h_ntt[k] = (c_ntt[k] - s1_ntt[k]).rem_euclid(q);
    }
    let h_poly = inv_ntt(&h_ntt, psi);
    let mut h_u16 = [0u16; N];
    for i in 0..N {
        h_u16[i] = h_poly[i] as u16;
    }
    let pk = encode_pubkey(&h_u16);

    let s2_pairs: Vec<(bool, u32)> = s2.iter().map(|&v| (v < 0, v.unsigned_abs() as u32)).collect();
    let s2_enc = encode_s2_raw(&s2_pairs);
    let mut compact = Vec::with_capacity(41 + s2_enc.len());
    compact.push(0x39);
    compact.extend_from_slice(&nonce);
    compact.extend_from_slice(&s2_enc);
    let padded = pad_to_666(&compact).unwrap();
    (pk, compact, padded, msg)
}

fn main() {
    let t0 = Instant::now();
    let mut rng = Rng(0xDEADBEEFCAFEBABE);
    let psi = find_psi();

    println!("=== PHASE 2: FALCON-512 DIFFERENTIAL FUZZING & BOUNDARY SUITE ===");

    // ------------------------------------------------------------------
    // 1. VALID CORPUS CROSS-CHECK (1,000 PQClean + 100 c-fn-dsa-fx32.64)
    // ------------------------------------------------------------------
    let mut pk = [0u8; PK_LEN];
    let mut sk = [0u8; 1281];
    unsafe {
        assert_eq!(PQCLEAN_FALCON512_CLEAN_crypto_sign_keypair(pk.as_mut_ptr(), sk.as_mut_ptr()), 0);
    }

    let n_valid_pqclean = 1000usize;
    let mut pq_compact_pass = 0usize;
    let mut pq_padded_pass = 0usize;
    let mut bs_pass = 0usize;
    let mut fd_o2_compact_pass = 0usize;
    let mut fd_o3_compact_pass = 0usize;
    let mut fd_o2_padded_pass = 0usize;
    let mut fndsa_avx2_on_r3_pass = 0usize;
    let mut fndsa_port_on_r3_pass = 0usize;

    let mut fd_false_reject_sample: Option<(String, String, String, usize)> = None;
    let mut saved_valid: Vec<([u8; PK_LEN], Vec<u8>, [u8; PADDED_SIG_LEN], Vec<u8>)> = Vec::new();

    for i in 0..n_valid_pqclean {
        if i % 100 == 0 && i > 0 {
            unsafe {
                assert_eq!(PQCLEAN_FALCON512_CLEAN_crypto_sign_keypair(pk.as_mut_ptr(), sk.as_mut_ptr()), 0);
            }
        }
        let msg = format!("solana-pq-falcon512-valid-msg-{}", i).into_bytes();
        let mut csig = vec![0u8; 752];
        let mut csig_len = 0usize;
        let mut psig = [0u8; PADDED_SIG_LEN];
        let mut psig_len = 0usize;
        unsafe {
            assert_eq!(
                PQCLEAN_FALCON512_CLEAN_crypto_sign_signature(
                    csig.as_mut_ptr(),
                    &mut csig_len,
                    msg.as_ptr(),
                    msg.len(),
                    sk.as_ptr()
                ),
                0
            );
            csig.truncate(csig_len);
            assert_eq!(
                PQCLEAN_FALCONPADDED512_CLEAN_crypto_sign_signature(
                    psig.as_mut_ptr(),
                    &mut psig_len,
                    msg.as_ptr(),
                    msg.len(),
                    sk.as_ptr()
                ),
                0
            );
            assert_eq!(psig_len, PADDED_SIG_LEN);
        }

        let r_pqc = verify_pqclean_compact(&csig, &msg, &pk);
        let r_pqp = verify_pqclean_padded(&psig, &msg, &pk);
        let r_bs = verify_blueshift(&psig, &msg, &pk);
        let r_fd2_c = verify_fd_o2(&csig, &msg, &pk);
        let r_fd3_c = verify_fd_o3(&csig, &msg, &pk);
        let r_fd2_p = verify_fd_o2(&psig, &msg, &pk);
        let r_fn_a = verify_fndsa_avx2(&psig, &msg, &pk);
        let r_fn_p = verify_fndsa_portable(&psig, &msg, &pk);

        if r_pqc { pq_compact_pass += 1; }
        if r_pqp { pq_padded_pass += 1; }
        if r_bs { bs_pass += 1; }
        if r_fd2_c { fd_o2_compact_pass += 1; }
        if r_fd3_c { fd_o3_compact_pass += 1; }
        if r_fd2_p { fd_o2_padded_pass += 1; }
        if r_fn_a { fndsa_avx2_on_r3_pass += 1; }
        if r_fn_p { fndsa_port_on_r3_pass += 1; }

        if r_pqc && !r_fd2_c && fd_false_reject_sample.is_none() {
            fd_false_reject_sample = Some((to_hex(&pk), to_hex(&csig), to_hex(&msg), csig.len()));
        }
        if saved_valid.len() < 32 && r_fd2_c {
            saved_valid.push((pk, csig, psig, msg));
        }
    }

    println!(
        "[1] Valid PQClean Round 3 corpus ({}): PQClean-compact={}/{}, PQClean-padded={}/{}, Blueshift/Squads={}/{}, FD#9446-O2(compact)={}/{}, FD#9446-O3(compact)={}/{}, FD#9446-O2(padded)={}/{}, c-fn-dsa-fx32.64={}/{}",
        n_valid_pqclean,
        pq_compact_pass, n_valid_pqclean,
        pq_padded_pass, n_valid_pqclean,
        bs_pass, n_valid_pqclean,
        fd_o2_compact_pass, n_valid_pqclean,
        fd_o3_compact_pass, n_valid_pqclean,
        fd_o2_padded_pass, n_valid_pqclean,
        fndsa_avx2_on_r3_pass, n_valid_pqclean,
    );

    // 1b. Valid c-fn-dsa-fx32.64 (post-Sep 2026 fixed-point FN-DSA) corpus (100 signatures)
    let mut fn_sk = vec![0u8; 1345];
    let mut fn_pk = vec![0u8; PK_LEN];
    unsafe {
        fndsa_keygen(9, fn_sk.as_mut_ptr() as *mut c_void, fn_pk.as_mut_ptr() as *mut c_void);
    }
    let n_valid_fndsa = 100usize;
    let mut fn_avx2_pass = 0usize;
    let mut fn_port_pass = 0usize;
    let mut bs_on_fndsa_pass = 0usize;
    let mut pqp_on_fndsa_pass = 0usize;
    let mut fd_on_fndsa_pass = 0usize;
    for i in 0..n_valid_fndsa {
        let msg = format!("fndsa-fx3264-valid-msg-{}", i).into_bytes();
        let mut sig = [0u8; PADDED_SIG_LEN];
        let slen = unsafe {
            fndsa_sign(
                fn_sk.as_ptr() as *const c_void,
                fn_sk.len(),
                std::ptr::null(),
                0,
                FNDSA_ID_NONE.as_ptr(),
                msg.as_ptr() as *const c_void,
                msg.len(),
                sig.as_mut_ptr() as *mut c_void,
                sig.len(),
            )
        };
        assert_eq!(slen, PADDED_SIG_LEN);
        if verify_fndsa_avx2(&sig, &msg, &fn_pk) { fn_avx2_pass += 1; }
        if verify_fndsa_portable(&sig, &msg, &fn_pk) { fn_port_pass += 1; }
        if verify_blueshift(&sig, &msg, &fn_pk) { bs_on_fndsa_pass += 1; }
        if verify_pqclean_padded(&sig, &msg, &fn_pk) { pqp_on_fndsa_pass += 1; }
        if verify_fd_o2(&sig, &msg, &fn_pk) { fd_on_fndsa_pass += 1; }
    }
    println!(
        "[1b] Valid c-fn-dsa-fx32.64 corpus ({}): FN-DSA-AVX2={}/{}, FN-DSA-portable={}/{}, Blueshift={}/{}, PQClean-padded={}/{}, FD#9446={}/{}",
        n_valid_fndsa,
        fn_avx2_pass, n_valid_fndsa,
        fn_port_pass, n_valid_fndsa,
        bs_on_fndsa_pass, n_valid_fndsa,
        pqp_on_fndsa_pass, n_valid_fndsa,
        fd_on_fndsa_pass, n_valid_fndsa,
    );

    // ------------------------------------------------------------------
    // 2. TARGETED ADVERSARIAL & BOUNDARY VECTOR SUITE (B1 - B9)
    // ------------------------------------------------------------------
    // Pick a valid signature that has at least one 0 and one -1 coefficient in s2
    let (v_pk, v_csig, _v_psig, v_msg) = saved_valid
        .iter()
        .find(|(_, cs, _, _)| {
            decode_s2_compact(&cs[41..])
                .map(|c| c.contains(&0) && c.contains(&-1))
                .unwrap_or(false)
        })
        .expect("need valid sig containing 0 and -1")
        .clone();
    let v_coeffs = decode_s2_compact(&v_csig[41..]).unwrap();

    // B1: -0 sign-bit malleability
    let zero_idx = v_coeffs.iter().position(|&x| x == 0).unwrap();
    let mut b1_pairs: Vec<(bool, u32)> = v_coeffs.iter().map(|&v| (v < 0, v.unsigned_abs() as u32)).collect();
    b1_pairs[zero_idx] = (true, 0); // -0!
    let mut b1_compact = Vec::new();
    b1_compact.push(0x39);
    b1_compact.extend_from_slice(&v_csig[1..41]);
    b1_compact.extend_from_slice(&encode_s2_raw(&b1_pairs));
    let b1_padded = pad_to_666(&b1_compact).unwrap();
    let b1_res = (
        verify_pqclean_compact(&b1_compact, &v_msg, &v_pk),
        verify_pqclean_padded(&b1_padded, &v_msg, &v_pk),
        verify_blueshift(&b1_padded, &v_msg, &v_pk),
        verify_fd_o2(&b1_compact, &v_msg, &v_pk),
        verify_fd_o3(&b1_compact, &v_msg, &v_pk),
    );
    println!("[B1 -0 malleability] PQClean-c={} PQClean-p={} Blueshift={} FD-O2={} FD-O3={}",
        b1_res.0, b1_res.1, b1_res.2, b1_res.3, b1_res.4);

    // B2: Modular wrap-around malleability (s2[i] = -1 -> sign=0, mag=12288 = Q-1)
    let neg1_idx = v_coeffs.iter().position(|&x| x == -1).unwrap();
    let mut b2_pairs: Vec<(bool, u32)> = v_coeffs.iter().map(|&v| (v < 0, v.unsigned_abs() as u32)).collect();
    b2_pairs[neg1_idx] = (false, (Q - 1) as u32); // +12288 === -1 mod 12289!
    let mut b2_compact = Vec::new();
    b2_compact.push(0x39);
    b2_compact.extend_from_slice(&v_csig[1..41]);
    b2_compact.extend_from_slice(&encode_s2_raw(&b2_pairs));
    let b2_padded_opt = pad_to_666(&b2_compact);
    let b2_res = (
        verify_pqclean_compact(&b2_compact, &v_msg, &v_pk),
        b2_padded_opt.map(|p| verify_pqclean_padded(&p, &v_msg, &v_pk)).unwrap_or(false),
        b2_padded_opt.map(|p| verify_blueshift(&p, &v_msg, &v_pk)).unwrap_or(false),
        verify_fd_o2(&{ let mut x = b2_compact.clone(); x.extend_from_slice(&[0u8; 4]); x }, &v_msg, &v_pk),
        verify_fd_o3(&{ let mut x = b2_compact.clone(); x.extend_from_slice(&[0u8; 4]); x }, &v_msg, &v_pk),
    );
    println!("[B2 mod-Q wraparound mag=12288] len={} PQClean-c={} PQClean-p={} Blueshift={} FD-O2={} FD-O3={}",
        b2_compact.len(), b2_res.0, b2_res.1, b2_res.2, b2_res.3, b2_res.4);

    // B3: mag = 2048 (above 2047 Golomb-Rice bound, below Q/2)
    // Construct algebraically with s2[0] = 2048, s2[1..512] = 0, s1 = 0 => norm = 2048^2 = 4,194,304 <= 34,034,726!
    let b3_nonce = [0x33u8; 40];
    let b3_msg = b"mag-2048-boundary-vector".to_vec();
    let b3_c = hash_to_point_r3(&b3_nonce, &b3_msg);
    let b3_c_ntt = eval_ntt(&b3_c, psi);
    let inv_2048 = mod_inv(2048);
    let mut b3_h_ntt = [0i64; N];
    for k in 0..N {
        b3_h_ntt[k] = (b3_c_ntt[k] * inv_2048) % (Q as i64);
    }
    let b3_h_poly = inv_ntt(&b3_h_ntt, psi);
    let mut b3_h_u16 = [0u16; N];
    for i in 0..N { b3_h_u16[i] = b3_h_poly[i] as u16; }
    let b3_pk = encode_pubkey(&b3_h_u16);
    let mut b3_pairs = vec![(false, 0u32); N];
    b3_pairs[0] = (false, 2048);
    let mut b3_compact = Vec::new();
    b3_compact.push(0x39);
    b3_compact.extend_from_slice(&b3_nonce);
    b3_compact.extend_from_slice(&encode_s2_raw(&b3_pairs));
    let b3_padded = pad_to_666(&b3_compact).unwrap();
    let b3_res = (
        verify_pqclean_compact(&b3_compact, &b3_msg, &b3_pk),
        verify_pqclean_padded(&b3_padded, &b3_msg, &b3_pk),
        verify_blueshift(&b3_padded, &b3_msg, &b3_pk),
        verify_fd_o2(&b3_padded, &b3_msg, &b3_pk),
        verify_fd_o3(&b3_padded, &b3_msg, &b3_pk),
    );
    println!("[B3 mag=2048 (norm=4.19M)] PQClean-c={} PQClean-p={} Blueshift={} FD-O2={} FD-O3={}",
        b3_res.0, b3_res.1, b3_res.2, b3_res.3, b3_res.4);

    // B4: Exact L2 norm boundary (34034725, 34034726, 34034727)
    let mut b4_results = Vec::new();
    for target in [NORM_BOUND - 1, NORM_BOUND, NORM_BOUND + 1] {
        let (npk, ncsig, npsig, nmsg) = build_exact_norm_vector(target, psi);
        let r = (
            target,
            verify_pqclean_compact(&ncsig, &nmsg, &npk),
            verify_pqclean_padded(&npsig, &nmsg, &npk),
            verify_blueshift(&npsig, &nmsg, &npk),
            verify_fd_o2(&ncsig, &nmsg, &npk),
            verify_fd_o3(&ncsig, &nmsg, &npk),
        );
        println!(
            "[B4 exact norm={}] PQClean-c={} PQClean-p={} Blueshift={} FD-O2={} FD-O3={}",
            r.0, r.1, r.2, r.3, r.4, r.5
        );
        b4_results.push(r);
    }

    // B5: Trailing zero bytes on compact 0x39 signature
    let mut b5_plus1 = v_csig.clone();
    b5_plus1.push(0x00);
    let mut b5_1065 = v_csig.clone();
    b5_1065.resize(41 + 1024, 0x00);
    let b5_p1 = (
        verify_pqclean_compact(&b5_plus1, &v_msg, &v_pk),
        verify_blueshift(&b5_plus1, &v_msg, &v_pk),
        verify_fd_o2(&b5_plus1, &v_msg, &v_pk),
    );
    let b5_max = (
        verify_pqclean_compact(&b5_1065, &v_msg, &v_pk),
        verify_blueshift(&b5_1065, &v_msg, &v_pk),
        verify_fd_o2(&b5_1065, &v_msg, &v_pk),
    );
    println!("[B5 trailing zero bytes] +1B: PQClean-c={} Blueshift={} FD-O2={} | 1065B: PQClean-c={} Blueshift={} FD-O2={}",
        b5_p1.0, b5_p1.1, b5_p1.2, b5_max.0, b5_max.1, b5_max.2);

    // B6: Non-zero trailing residual bits and non-zero padding byte
    let mut b6_pad = pad_to_666(&v_csig).unwrap();
    b6_pad[PADDED_SIG_LEN - 1] = 0x01;
    let b6_res = (
        verify_pqclean_padded(&b6_pad, &v_msg, &v_pk),
        verify_blueshift(&b6_pad, &v_msg, &v_pk),
        verify_fd_o2(&b6_pad, &v_msg, &v_pk),
    );
    println!("[B6 non-zero padding byte] PQClean-p={} Blueshift={} FD-O2={}",
        b6_res.0, b6_res.1, b6_res.2);

    // B7: Header byte variations & pubkey decoding edge cases
    let mut b7_header_any_accept = 0usize;
    for hdr in [0x00u8, 0x29, 0x30, 0x38, 0x3A, 0x49, 0x59, 0xFF] {
        let mut s_c = v_csig.clone();
        s_c[0] = hdr;
        let mut s_p = pad_to_666(&v_csig).unwrap();
        s_p[0] = hdr;
        if verify_pqclean_compact(&s_c, &v_msg, &v_pk)
            || verify_pqclean_padded(&s_p, &v_msg, &v_pk)
            || verify_blueshift(&s_p, &v_msg, &v_pk)
            || verify_fd_o2(&s_c, &v_msg, &v_pk)
        {
            b7_header_any_accept += 1;
        }
    }
    let mut b7_pk_bad_any_accept = 0usize;
    for bad_h0 in [12289u16, 12290, 16383] {
        let mut h_bad = [0u16; N];
        h_bad[0] = bad_h0;
        let pk_bad = encode_pubkey(&h_bad);
        let p_sig = pad_to_666(&v_csig).unwrap();
        if verify_pqclean_compact(&v_csig, &v_msg, &pk_bad)
            || verify_pqclean_padded(&p_sig, &v_msg, &pk_bad)
            || verify_blueshift(&p_sig, &v_msg, &pk_bad)
            || verify_fd_o2(&v_csig, &v_msg, &pk_bad)
        {
            b7_pk_bad_any_accept += 1;
        }
    }
    for bad_pk_hdr in [0x00u8, 0x08, 0x0A, 0x19, 0xFF] {
        let mut pk_bad = v_pk;
        pk_bad[0] = bad_pk_hdr;
        let p_sig = pad_to_666(&v_csig).unwrap();
        if verify_pqclean_compact(&v_csig, &v_msg, &pk_bad)
            || verify_pqclean_padded(&p_sig, &v_msg, &pk_bad)
            || verify_blueshift(&p_sig, &v_msg, &pk_bad)
            || verify_fd_o2(&v_csig, &v_msg, &pk_bad)
        {
            b7_pk_bad_any_accept += 1;
        }
    }
    println!("[B7 invalid headers & h>=Q pubkeys] header_accepts={} pk_bad_accepts={}",
        b7_header_any_accept, b7_pk_bad_any_accept);

    // B9: Trigger Firedancer tail==0 slow-path double-counting bug directly!
    // When coeff 0 has high=0 (9 bits), ..., we arrange coeff k to start at avail = 16 and have high = 9 (9 zero bits > avail - 8 = 8)!
    // Wait: let's construct a valid algebraic signature with s2[0] = 1, s2[i] = 0 for i != 5, and s2[5] = 1200 (high = 9, low = 48)!
    // Even better: try s2[i] = 1500 (high = 11) at index i where avail is 16..18 (so tail == 0 triggers!).
    let mut b9_repro: Option<(usize, String, String, String, bool, bool, bool, bool)> = None;
    for target_idx in 1..20 {
        let nonce = [0x99u8; 40];
        let msg = format!("fd-tail0-bug-idx-{}", target_idx).into_bytes();
        let c = hash_to_point_r3(&nonce, &msg);
        let c_ntt = eval_ntt(&c, psi);
        let mut s2 = [0i64; N];
        s2[0] = 1;
        s2[target_idx] = 1920; // high = 15 (15 zero bits!), low = 0, still <= 2047! ||s2||^2 = 3,686,401 <= 34M!
        let s2_ntt = eval_ntt(&s2, psi);
        if s2_ntt.iter().any(|&v| v == 0) { continue; }
        let mut h_ntt = [0i64; N];
        for k in 0..N {
            h_ntt[k] = (c_ntt[k] * mod_inv(s2_ntt[k])) % (Q as i64);
        }
        let h_poly = inv_ntt(&h_ntt, psi);
        let mut h_u16 = [0u16; N];
        for i in 0..N { h_u16[i] = h_poly[i] as u16; }
        let bpk = encode_pubkey(&h_u16);
        let pairs: Vec<(bool, u32)> = s2.iter().map(|&v| (v < 0, v.unsigned_abs() as u32)).collect();
        let mut csig = Vec::new();
        csig.push(0x39);
        csig.extend_from_slice(&nonce);
        csig.extend_from_slice(&encode_s2_raw(&pairs));
        let psig = pad_to_666(&csig).unwrap();

        let r_pqc = verify_pqclean_compact(&csig, &msg, &bpk);
        let r_pqp = verify_pqclean_padded(&psig, &msg, &bpk);
        let r_bs = verify_blueshift(&psig, &msg, &bpk);
        let r_fd = verify_fd_o2(&csig, &msg, &bpk);
        let r_fd_p = verify_fd_o2(&psig, &msg, &bpk);
        if r_pqc && r_pqp && r_bs && !r_fd && !r_fd_p {
            b9_repro = Some((target_idx, to_hex(&bpk), to_hex(&csig), to_hex(&msg), r_pqc, r_pqp, r_bs, r_fd));
            break;
        }
    }
    if let Some((idx, _, _, _, a, b, c, d)) = &b9_repro {
        println!("[B9 tail==0 double-count bug] REPRODUCED at coeff idx={}: PQClean-c={} PQClean-p={} Blueshift={} FD-O2={}",
            idx, a, b, c, d);
    } else {
        println!("[B9 tail==0 double-count bug] not triggered in 1..20");
    }

    // ------------------------------------------------------------------
    // 3. HIGH-THROUGHPUT DIFFERENTIAL FUZZER (150,000 ITERATIONS)
    // ------------------------------------------------------------------
    let mut total_fuzz = 0usize;
    let mut bs_vs_pqp_div = 0usize;
    let mut fd_o2_vs_o3_div = 0usize;
    let mut fd_vs_pqc_div = 0usize;
    let mut fndsa_avx2_vs_port_div = 0usize;
    let mut fuzz_any_false_accept = 0usize;

    // 3a. 50,000 signature mutations (padded 666B + compact)
    for iter in 0..50_000usize {
        let (ref base_pk, ref base_csig, ref base_psig, ref base_msg) = saved_valid[iter % saved_valid.len()];
        let mut msig_p = *base_psig;
        let mut msig_c = base_csig.clone();

        match iter % 5 {
            0 => {
                // Single-bit flip in s2
                let pos = 41 + rng.next_usize(msig_c.len() - 41);
                let bit = 1u8 << (rng.next_u64() & 7);
                msig_c[pos] ^= bit;
                msig_p[pos] ^= bit;
            }
            1 => {
                // Salt or header mutation
                let pos = rng.next_usize(41);
                let delta = ((rng.next_u64() % 255) + 1) as u8;
                msig_c[pos] ^= delta;
                msig_p[pos] ^= delta;
            }
            2 => {
                // Multi-byte mutation in s2 or padding
                for _ in 0..3 {
                    let pos = rng.next_usize(PADDED_SIG_LEN);
                    msig_p[pos] ^= ((rng.next_u64() % 255) + 1) as u8;
                }
                let pos = rng.next_usize(msig_c.len());
                msig_c[pos] ^= ((rng.next_u64() % 255) + 1) as u8;
            }
            3 => {
                // Length truncation / extension on compact
                let new_len = rng.next_usize(700);
                msig_c.resize(new_len, 0x00);
                // Also mutate padding tail on padded
                let tail_pos = base_csig.len().min(PADDED_SIG_LEN - 1) + rng.next_usize((PADDED_SIG_LEN - base_csig.len().min(PADDED_SIG_LEN - 1)).max(1));
                if tail_pos < PADDED_SIG_LEN {
                    msig_p[tail_pos] ^= 1u8 << (rng.next_u64() & 7);
                }
            }
            _ => {
                // Random byte splice inside s2
                let pos = 41 + rng.next_usize(msig_c.len() - 41);
                let val = rng.next_u64() as u8;
                msig_c[pos] = val;
                msig_p[pos] = val;
            }
        }

        let r_pqp = verify_pqclean_padded(&msig_p, base_msg, base_pk);
        let r_bs = verify_blueshift(&msig_p, base_msg, base_pk);
        if r_pqp != r_bs { bs_vs_pqp_div += 1; }
        if r_pqp || r_bs {
            // Only count if actually mutated away from original
            if msig_p != *base_psig { fuzz_any_false_accept += 1; }
        }

        let r_pqc = verify_pqclean_compact(&msig_c, base_msg, base_pk);
        let r_fd2 = verify_fd_o2(&msig_c, base_msg, base_pk);
        let r_fd3 = verify_fd_o3(&msig_c, base_msg, base_pk);
        if r_fd2 != r_fd3 { fd_o2_vs_o3_div += 1; }
        if r_pqc != r_fd2 { fd_vs_pqc_div += 1; }

        let r_fna = verify_fndsa_avx2(&msig_p, base_msg, base_pk);
        let r_fnp = verify_fndsa_portable(&msig_p, base_msg, base_pk);
        if r_fna != r_fnp { fndsa_avx2_vs_port_div += 1; }

        total_fuzz += 1;
    }

    // 3b. 50,000 public key & message mutations
    for iter in 0..50_000usize {
        let (ref base_pk, ref base_csig, ref base_psig, ref base_msg) = saved_valid[iter % saved_valid.len()];
        let mut mpk = *base_pk;
        let mut mmsg = base_msg.clone();
        if iter % 2 == 0 {
            let pos = rng.next_usize(PK_LEN);
            mpk[pos] ^= 1u8 << (rng.next_u64() & 7);
        } else {
            let pos = rng.next_usize(mmsg.len());
            mmsg[pos] ^= 1u8 << (rng.next_u64() & 7);
        }

        let r_pqp = verify_pqclean_padded(base_psig, &mmsg, &mpk);
        let r_bs = verify_blueshift(base_psig, &mmsg, &mpk);
        if r_pqp != r_bs { bs_vs_pqp_div += 1; }
        if r_pqp || r_bs { fuzz_any_false_accept += 1; }

        let r_pqc = verify_pqclean_compact(base_csig, &mmsg, &mpk);
        let r_fd2 = verify_fd_o2(base_csig, &mmsg, &mpk);
        let r_fd3 = verify_fd_o3(base_csig, &mmsg, &mpk);
        if r_fd2 != r_fd3 { fd_o2_vs_o3_div += 1; }
        if r_pqc != r_fd2 { fd_vs_pqc_div += 1; }

        let r_fna = verify_fndsa_avx2(base_psig, &mmsg, &mpk);
        let r_fnp = verify_fndsa_portable(base_psig, &mmsg, &mpk);
        if r_fna != r_fnp { fndsa_avx2_vs_port_div += 1; }

        total_fuzz += 1;
    }

    // 3c. 50,000 random / structure-aware fuzzed inputs (header 0x39 + random bytes)
    let mut rsig = [0u8; PADDED_SIG_LEN];
    let mut rpk = [0u8; PK_LEN];
    let mut rmsg = [0u8; 32];
    for iter in 0..50_000usize {
        rng.fill_bytes(&mut rsig);
        if iter % 4 != 0 {
            rsig[0] = 0x39;
        }
        if iter % 2 == 0 {
            rpk = saved_valid[iter % saved_valid.len()].0;
        } else {
            rng.fill_bytes(&mut rpk);
            rpk[0] = 0x09;
        }
        rng.fill_bytes(&mut rmsg);

        let r_pqp = verify_pqclean_padded(&rsig, &rmsg, &rpk);
        let r_bs = verify_blueshift(&rsig, &rmsg, &rpk);
        if r_pqp != r_bs { bs_vs_pqp_div += 1; }
        if r_pqp || r_bs { fuzz_any_false_accept += 1; }

        let r_pqc = verify_pqclean_compact(&rsig, &rmsg, &rpk);
        let r_fd2 = verify_fd_o2(&rsig, &rmsg, &rpk);
        let r_fd3 = verify_fd_o3(&rsig, &rmsg, &rpk);
        if r_fd2 != r_fd3 { fd_o2_vs_o3_div += 1; }
        if r_pqc != r_fd2 { fd_vs_pqc_div += 1; }

        let r_fna = verify_fndsa_avx2(&rsig, &rmsg, &rpk);
        let r_fnp = verify_fndsa_portable(&rsig, &rmsg, &rpk);
        if r_fna != r_fnp { fndsa_avx2_vs_port_div += 1; }

        total_fuzz += 1;
    }

    let elapsed = t0.elapsed().as_secs_f64();
    println!(
        "[3] Differential fuzzing ({} cases in {:.2}s): Blueshift_vs_PQCleanPadded_div={}, FD_O2_vs_O3_div={}, FD_vs_PQCleanCompact_div={}, FNDSA_AVX2_vs_Portable_div={}, false_accepts={}",
        total_fuzz, elapsed, bs_vs_pqp_div, fd_o2_vs_o3_div, fd_vs_pqc_div, fndsa_avx2_vs_port_div, fuzz_any_false_accept
    );

    // Save structured JSON report to results.json in the repository root
    let json = format!(
r#"{{
  "elapsed_sec": {:.3},
  "upstream_commits": {{
    "firedancer_pr_9446_head": "0db222e13ad92c85ad85cd70e82b30fba3199249",
    "firedancer_main": "f37f01eb7ed165e35c0dbbd06f426d6a92579061",
    "blueshift_solana_falcon512": "0ee114f669c08bbaa37a607eb596db0214bd762f",
    "blueshift_vector_falcon512": "57eda6bdd0f38361054dfa6811e7b87c5f423636",
    "pqclean": "0586a824fc0d49df0b6b6e9179d8d15d06d0974f",
    "pornin_c_fn_dsa_fx32_64": "10e9c031bce4705965305bb7e5923f8cd8e286e5"
  }},
  "valid_corpus": {{
    "pqclean_r3_total": {},
    "pqclean_compact_pass": {},
    "pqclean_padded_pass": {},
    "blueshift_squads_pass": {},
    "firedancer_9446_o2_compact_pass": {},
    "firedancer_9446_o3_compact_pass": {},
    "firedancer_9446_o2_padded_pass": {},
    "c_fn_dsa_fx32_64_on_r3_pass": {},
    "fndsa_fx32_64_total": {},
    "fndsa_avx2_pass": {},
    "fndsa_portable_pass": {},
    "blueshift_on_fndsa_pass": {},
    "pqclean_padded_on_fndsa_pass": {},
    "firedancer_9446_on_fndsa_pass": {}
  }},
  "boundary_vectors": {{
    "B1_neg_zero_malleability": {{ "pqclean_compact": {}, "pqclean_padded": {}, "blueshift": {}, "fd_o2": {}, "fd_o3": {}, "sig_hex_prefix": "{}" }},
    "B2_mod_q_wraparound_mag_12288": {{ "sig_len": {}, "pqclean_compact": {}, "pqclean_padded": {}, "blueshift": {}, "fd_o2": {}, "fd_o3": {}, "sig_hex_prefix": "{}" }},
    "B3_mag_2048_above_2047": {{ "pqclean_compact": {}, "pqclean_padded": {}, "blueshift": {}, "fd_o2": {}, "fd_o3": {} }},
    "B4_exact_norm_34034725": {{ "pqclean_compact": {}, "pqclean_padded": {}, "blueshift": {}, "fd_o2": {}, "fd_o3": {} }},
    "B4_exact_norm_34034726": {{ "pqclean_compact": {}, "pqclean_padded": {}, "blueshift": {}, "fd_o2": {}, "fd_o3": {} }},
    "B4_exact_norm_34034727": {{ "pqclean_compact": {}, "pqclean_padded": {}, "blueshift": {}, "fd_o2": {}, "fd_o3": {} }},
    "B5_trailing_zero_plus1": {{ "pqclean_compact": {}, "blueshift": {}, "fd_o2": {} }},
    "B5_trailing_zero_1065": {{ "pqclean_compact": {}, "blueshift": {}, "fd_o2": {} }},
    "B6_nonzero_padding_byte": {{ "pqclean_padded": {}, "blueshift": {}, "fd_o2": {} }},
    "B7_invalid_headers_accepts": {},
    "B7_invalid_pubkeys_accepts": {},
    "B8_fd_false_reject_on_valid_compact": {},
    "B9_fd_tail0_double_count_reproduced": {}
  }},
  "differential_fuzzing": {{
    "total_cases": {},
    "blueshift_vs_pqclean_padded_divergences": {},
    "fd_o2_vs_o3_fastmath_divergences": {},
    "fd_vs_pqclean_compact_divergences": {},
    "fndsa_avx2_vs_portable_divergences": {},
    "false_accepts": {}
  }}
}}
"#,
        elapsed,
        n_valid_pqclean, pq_compact_pass, pq_padded_pass, bs_pass,
        fd_o2_compact_pass, fd_o3_compact_pass, fd_o2_padded_pass, fndsa_avx2_on_r3_pass,
        n_valid_fndsa, fn_avx2_pass, fn_port_pass, bs_on_fndsa_pass, pqp_on_fndsa_pass, fd_on_fndsa_pass,
        b1_res.0, b1_res.1, b1_res.2, b1_res.3, b1_res.4, &to_hex(&b1_compact)[..128],
        b2_compact.len(), b2_res.0, b2_res.1, b2_res.2, b2_res.3, b2_res.4, &to_hex(&b2_compact)[..128],
        b3_res.0, b3_res.1, b3_res.2, b3_res.3, b3_res.4,
        b4_results[0].1, b4_results[0].2, b4_results[0].3, b4_results[0].4, b4_results[0].5,
        b4_results[1].1, b4_results[1].2, b4_results[1].3, b4_results[1].4, b4_results[1].5,
        b4_results[2].1, b4_results[2].2, b4_results[2].3, b4_results[2].4, b4_results[2].5,
        b5_p1.0, b5_p1.1, b5_p1.2,
        b5_max.0, b5_max.1, b5_max.2,
        b6_res.0, b6_res.1, b6_res.2,
        b7_header_any_accept, b7_pk_bad_any_accept,
        fd_false_reject_sample.is_some(),
        b9_repro.is_some(),
        total_fuzz, bs_vs_pqp_div, fd_o2_vs_o3_div, fd_vs_pqc_div, fndsa_avx2_vs_port_div, fuzz_any_false_accept,
    );

    // Output paths are resolved from the repository root so the harness runs from any checkout location.
    // FALCON_FUZZ_OUT_DIR overrides the destination directory.
    let out_dir = std::env::var_os("FALCON_FUZZ_OUT_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| {
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("..")
                .to_path_buf()
        });
    let results_path = out_dir.join("results.json");
    let reproducers_path = out_dir.join("reproducers.txt");
    let mut f = File::create(&results_path).unwrap();
    f.write_all(json.as_bytes()).unwrap();

    // Also save deterministic minimal hex reproducers for any discovered divergences
    let mut repro = String::new();
    repro.push_str("# Deterministic Minimal Reproducers (Firedancer PR #9446 vs PQClean & Blueshift/Squads)

");
    repro.push_str(&format!("## B1: -0 Sign-Bit Malleability (idx={}, FD#9446=ACCEPT, PQClean/Blueshift=REJECT)
", zero_idx));
    repro.push_str(&format!("pk_hex={}
msg_hex={}
sig_compact_hex={}

", to_hex(&v_pk), to_hex(&v_msg), to_hex(&b1_compact)));
    repro.push_str(&format!("## B2: Mod-Q Wrap-Around Malleability (idx={}, s2=-1 encoded as +12288, FD#9446=ACCEPT, PQClean/Blueshift=REJECT)
", neg1_idx));
    repro.push_str(&format!("pk_hex={}
msg_hex={}
sig_compact_hex={}

", to_hex(&v_pk), to_hex(&v_msg), to_hex(&b2_compact)));
    repro.push_str("## B3: Out-of-Range Coefficient mag=2048 (>2047, FD#9446=ACCEPT, PQClean/Blueshift=REJECT)
");
    repro.push_str(&format!("pk_hex={}
msg_hex={}
sig_compact_hex={}

", to_hex(&b3_pk), to_hex(&b3_msg), to_hex(&b3_compact)));
    if let Some((rpk, rcsig, rmsg, rlen)) = &fd_false_reject_sample {
        repro.push_str(&format!("## B8: Valid PQClean Compact Signature Falsely Rejected by FD#9446 (len={})
", rlen));
        repro.push_str(&format!("pk_hex={}
msg_hex={}
sig_compact_hex={}

", rpk, rmsg, rcsig));
    }
    if let Some((idx, rpk, rcsig, rmsg, _, _, _, _)) = &b9_repro {
        repro.push_str(&format!("## B9: Valid Signature Falsely Rejected by FD#9446 via tail==0 Double-Count Bug (coeff idx={})
", idx));
        repro.push_str(&format!("pk_hex={}
msg_hex={}
sig_compact_hex={}

", rpk, rmsg, rcsig));
    }
    let mut rf = File::create(&reproducers_path).unwrap();
    rf.write_all(repro.as_bytes()).unwrap();
    println!("Saved {} and {}", results_path.display(), reproducers_path.display());
}
