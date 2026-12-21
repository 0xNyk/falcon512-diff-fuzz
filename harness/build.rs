use std::path::PathBuf;

fn main() {
    let root = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap())
        .parent()
        .unwrap()
        .to_path_buf();
    let up = root.join("upstream");

    // 1a. Firedancer PR #9446 (-O2, unmodified C)
    let fd_base = up.join("firedancer-9446/src/ballet");
    cc::Build::new()
        .file(fd_base.join("falcon/fd_falcon.c"))
        .file(fd_base.join("keccak256/fd_shake256.c"))
        .file(fd_base.join("keccak256/fd_keccak256.c"))
        .opt_level(2)
        .warnings(false)
        .compile("fd_falcon_o2");

    // 1b. Firedancer PR #9446 (-O3 -ffast-math, symbol-renamed via preprocessor)
    cc::Build::new()
        .file(fd_base.join("falcon/fd_falcon.c"))
        .file(fd_base.join("keccak256/fd_shake256.c"))
        .file(fd_base.join("keccak256/fd_keccak256.c"))
        .opt_level(3)
        .flag("-ffast-math")
        .define("fd_falcon_pubkey_parse", Some("fd_o3_falcon_pubkey_parse"))
        .define("fd_falcon_signature_parse", Some("fd_o3_falcon_signature_parse"))
        .define("fd_falcon_verify", Some("fd_o3_falcon_verify"))
        .define("fd_shake256_init", Some("fd_o3_shake256_init"))
        .define("fd_shake256_absorb", Some("fd_o3_shake256_absorb"))
        .define("fd_shake256_fini", Some("fd_o3_shake256_fini"))
        .define("fd_shake256_squeeze", Some("fd_o3_shake256_squeeze"))
        .define("fd_keccak256_new", Some("fd_o3_keccak256_new"))
        .define("fd_keccak256_join", Some("fd_o3_keccak256_join"))
        .define("fd_keccak256_leave", Some("fd_o3_keccak256_leave"))
        .define("fd_keccak256_delete", Some("fd_o3_keccak256_delete"))
        .define("fd_keccak256_init", Some("fd_o3_keccak256_init"))
        .define("fd_keccak256_append", Some("fd_o3_keccak256_append"))
        .define("fd_keccak256_fini", Some("fd_o3_keccak256_fini"))
        .define("fd_keccak256_hash", Some("fd_o3_keccak256_hash"))
        .define("fd_keccak256_core", Some("fd_o3_keccak256_core"))
        .warnings(false)
        .compile("fd_falcon_o3");

    // 2. PQClean falcon-512/clean + falcon-padded-512/clean + common
    let pq = up.join("PQClean");
    let pq_common = pq.join("common");
    let pq_f512 = pq.join("crypto_sign/falcon-512/clean");
    let pq_f512p = pq.join("crypto_sign/falcon-padded-512/clean");
    let mut pq_build = cc::Build::new();
    pq_build
        .include(&pq_common)
        .include(&pq_f512)
        .file(pq_common.join("fips202.c"))
        .file(pq_common.join("randombytes.c"))
        .opt_level(2)
        .warnings(false);
    for f in ["codec.c", "common.c", "fft.c", "fpr.c", "keygen.c", "pqclean.c", "rng.c", "sign.c", "vrfy.c"] {
        pq_build.file(pq_f512.join(f));
    }
    pq_build.compile("pqclean_falcon512");

    let mut pqp_build = cc::Build::new();
    pqp_build
        .include(&pq_common)
        .include(&pq_f512p)
        .opt_level(2)
        .warnings(false);
    for f in ["codec.c", "common.c", "fft.c", "fpr.c", "keygen.c", "pqclean.c", "rng.c", "sign.c", "vrfy.c"] {
        pqp_build.file(pq_f512p.join(f));
    }
    pqp_build.compile("pqclean_falcon512_padded");

    // 3. Pornin c-fn-dsa-fx32.64 (default with AVX2 dispatch)
    let cfn = up.join("c-fn-dsa-fx32.64");
    let cfn_files = [
        "codec.c", "codec_mrm.c", "mq.c", "sha3.c", "sysrng.c", "util.c", "util_mrm.c",
        "kgen.c", "kgen_fxp.c", "kgen_gauss.c", "kgen_mp31.c", "kgen_ntru.c", "kgen_poly.c", "kgen_zint31.c",
        "sign.c", "sign_core.c", "sign_ext.c", "sign_mq2.c", "sign_mrm.c", "sign_rx.c", "sign_sampler.c", "sign_xpoly.c",
        "vrfy.c", "vrfy_mrm.c",
    ];
    let mut cfn_build = cc::Build::new();
    cfn_build.include(&cfn).opt_level(2).warnings(false);
    for f in cfn_files {
        cfn_build.file(cfn.join(f));
    }
    cfn_build.compile("c_fndsa_fx3264");

    // 3b. Pornin c-fn-dsa-fx32.64 portable (FNDSA_AVX2=0) verify-only for AVX2 vs portable check
    let mut cfnp_build = cc::Build::new();
    cfnp_build
        .include(&cfn)
        .opt_level(2)
        .define("FNDSA_AVX2", Some("0"))
        .define("fndsa_verify", Some("fndsa_portable_verify"))
        .define("fndsa_verify_temp", Some("fndsa_portable_verify_temp"))
        .define("fndsa_verify_weak", Some("fndsa_portable_verify_weak"))
        .define("fndsa_verify_weak_temp", Some("fndsa_portable_verify_weak_temp"))
        .define("fndsa_verify_krm", Some("fndsa_portable_verify_krm"))
        .define("fndsa_verify_krm_temp", Some("fndsa_portable_verify_krm_temp"))
        .warnings(false);
    for f in ["vrfy.c"] {
        cfnp_build.file(cfn.join(f));
    }
    cfnp_build.compile("c_fndsa_portable");
}
