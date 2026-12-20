//! Pure-Rust MAYO signature verifier for CosmWasm (`no_std` + `alloc`).
//!
//! This crate implements MAYO signature verification without any C dependencies,
//! making it suitable for `wasm32-unknown-unknown` targets (e.g. CosmWasm contracts).
//!
//! Supports all NIST Round 4 parameter sets — **MAYO-1/2/3/5** — each
//! cross-checked bit-for-bit against the MAYO-C reference implementation.
//! MAYO-2 (186-byte signatures) is recommended for on-chain use at Level 1;
//! MAYO-5 (964-byte signatures) provides NIST Level 5.
//!
//! # Usage
//! ```ignore
//! use junoclaw_mayo_verify::Mayo2;
//!
//! let valid = Mayo2::verify(message, signature, public_key).unwrap();
//! ```

#![cfg_attr(not(feature = "std"), no_std)]
#![cfg_attr(not(feature = "test-c"), forbid(unsafe_code))]

extern crate alloc;

pub mod error;
pub mod gf16;
pub mod params;
pub mod verify;

pub use error::{Error, Result};
pub use params::{Mayo1, Mayo2, Mayo3, Mayo5, ParameterSet};
pub use verify::{verify, ExpandedPublicKey};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mayo2_verify_rejects_garbage() {
        let msg = b"test";
        let sig = [0u8; Mayo2::SIG_BYTES];
        let pk = [0u8; Mayo2::PK_BYTES];
        assert!(!verify::<Mayo2>(msg, &sig, &pk).unwrap());
    }

    /// The expanded-key path must agree with `verify` on garbage as well as
    /// on real signatures (see `expanded_key_agrees_with_verify_*`).
    #[test]
    fn expanded_key_rejects_garbage_and_bad_lengths() {
        let message = b"test";
        let signature = [0u8; Mayo2::SIG_BYTES];
        let compact_key = [0u8; Mayo2::PK_BYTES];
        let expanded_key = ExpandedPublicKey::<Mayo2>::expand(&compact_key).unwrap();
        assert!(!expanded_key.verify(message, &signature).unwrap());
        assert_eq!(
            expanded_key.verify(message, &signature[1..]).unwrap_err(),
            Error::InvalidLength {
                expected: Mayo2::SIG_BYTES,
                actual: Mayo2::SIG_BYTES - 1,
            }
        );
        assert!(ExpandedPublicKey::<Mayo2>::expand(&compact_key[1..]).is_err());
    }

    /// For every parameter set: real signatures from the C implementation
    /// under several keys, then the same signatures with each of a spread of
    /// single bits flipped, a tampered message, and the signature checked
    /// under a different key. `verify` and `ExpandedPublicKey::verify` must
    /// return the same answer every time.
    #[cfg(feature = "test-c")]
    macro_rules! expanded_key_agreement_test {
        ($name:ident, $p:ty, $c:ty) => {
            #[test]
            fn $name() {
                use rand_chacha::ChaCha20Rng;
                use rand_core::SeedableRng;

                let mut rng = ChaCha20Rng::from_seed([7; 32]);
                let mut previous_expanded_key: Option<ExpandedPublicKey<$p>> = None;
                let mut accepted_count = 0usize;
                let mut rejected_count = 0usize;

                for key_number in 0..4u8 {
                    let (compact_key, secret_key) =
                        sriracha_mayo::SecretKey::<$c>::random(&mut rng).unwrap();
                    let compact_key: &[u8] = compact_key.as_ref();
                    let expanded_key = ExpandedPublicKey::<$p>::expand(compact_key).unwrap();

                    for message_number in 0..3u8 {
                        let message = [key_number, message_number, 0xA5, 0x5A];
                        let signature = secret_key.sign(&message).unwrap();
                        let signature: &[u8] = signature.as_ref();

                        let mut check = |message: &[u8], signature: &[u8]| {
                            let reference = verify::<$p>(message, signature, compact_key).unwrap();
                            let expanded = expanded_key.verify(message, signature).unwrap();
                            assert_eq!(expanded, reference, "expanded-key verify disagrees");
                            if reference {
                                accepted_count += 1;
                            } else {
                                rejected_count += 1;
                            }
                            reference
                        };

                        assert!(check(&message, signature), "valid signature rejected");
                        assert!(!check(b"tampered", signature));
                        for bit_number in (0..signature.len() * 8).step_by(97) {
                            let mut tampered = signature.to_vec();
                            tampered[bit_number / 8] ^= 1 << (bit_number % 8);
                            check(&message, &tampered);
                        }

                        if let Some(other_key) = &previous_expanded_key {
                            assert!(!other_key.verify(&message, signature).unwrap());
                        }
                    }
                    previous_expanded_key = Some(expanded_key);
                }
                assert_eq!(accepted_count, 12);
                assert!(rejected_count > 12);
            }
        };
    }

    #[cfg(feature = "test-c")]
    expanded_key_agreement_test!(expanded_key_agrees_with_verify_mayo1, Mayo1, sriracha_mayo::Mayo1);
    #[cfg(feature = "test-c")]
    expanded_key_agreement_test!(expanded_key_agrees_with_verify_mayo2, Mayo2, sriracha_mayo::Mayo2);
    #[cfg(feature = "test-c")]
    expanded_key_agreement_test!(expanded_key_agrees_with_verify_mayo3, Mayo3, sriracha_mayo::Mayo3);
    #[cfg(feature = "test-c")]
    expanded_key_agreement_test!(expanded_key_agrees_with_verify_mayo5, Mayo5, sriracha_mayo::Mayo5);

    /// Cross-check harness against the reference C implementation
    /// (sriracha-mayo). Generates a keypair with the C crate, signs a message,
    /// and asserts that our pure-Rust verifier accepts the signature and
    /// rejects a tampered message. Macro-based so each expansion uses concrete
    /// types (sriracha-mayo's variant trait is not publicly nameable).
    #[cfg(feature = "test-c")]
    macro_rules! cross_check_test {
        ($name:ident, $p:ty, $c:ty) => {
            #[test]
            fn $name() {
                use rand_chacha::ChaCha20Rng;
                use rand_core::SeedableRng;

                let mut rng = ChaCha20Rng::from_seed([42; 32]);
                let msg = b"hello mayo pure-rust verifier";

                let (pk, sk) = sriracha_mayo::SecretKey::<$c>::random(&mut rng).unwrap();
                let sig = sk.sign(msg).unwrap();

                // C impl should accept
                assert!(
                    sig.verify(&pk, msg),
                    "{}: C verify rejected own sig",
                    <$p as ParameterSet>::NAME
                );

                // Our verifier should accept the signature
                assert!(
                    verify::<$p>(msg, sig.as_ref(), pk.as_ref()).unwrap(),
                    "{}: pure-Rust verifier rejected valid sig",
                    <$p as ParameterSet>::NAME
                );

                // Tampered message should fail
                let bad_msg = b"tampered message";
                assert!(
                    !verify::<$p>(bad_msg, sig.as_ref(), pk.as_ref()).unwrap(),
                    "{}: pure-Rust verifier accepted tampered msg",
                    <$p as ParameterSet>::NAME
                );
            }
        };
    }

    /// Peak-heap instrumentation: a tracking global allocator measures the
    /// high-water mark of heap usage during `verify`. The verify pipeline
    /// executes fully even for garbage inputs (only the final comparison
    /// differs), so zeroed pk/sig give the true memory profile per variant.
    /// Native usize == wasm32 usize for the dominant buffers (u64 limbs),
    /// so this approximates the CosmWasm memory footprint well.
    /// Run: cargo test --features test-c -- peak_heap --nocapture --test-threads=1
    #[cfg(feature = "test-c")]
    mod peak_heap {
        use super::super::*;
        use std::alloc::{GlobalAlloc, Layout, System};
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct TrackingAlloc;
        static CURRENT: AtomicUsize = AtomicUsize::new(0);
        static PEAK: AtomicUsize = AtomicUsize::new(0);

        unsafe impl GlobalAlloc for TrackingAlloc {
            unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
                let p = System.alloc(layout);
                if !p.is_null() {
                    let cur = CURRENT.fetch_add(layout.size(), Ordering::SeqCst) + layout.size();
                    PEAK.fetch_max(cur, Ordering::SeqCst);
                }
                p
            }
            unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
                System.dealloc(ptr, layout);
                CURRENT.fetch_sub(layout.size(), Ordering::SeqCst);
            }
        }

        #[global_allocator]
        static ALLOC: TrackingAlloc = TrackingAlloc;

        fn measure<P: ParameterSet>() -> usize {
            let msg = b"memory measurement";
            let sig = vec![0u8; P::SIG_BYTES];
            let pk = vec![0u8; P::PK_BYTES];
            PEAK.store(CURRENT.load(Ordering::SeqCst), Ordering::SeqCst);
            let _ = verify::<P>(msg, &sig, &pk).unwrap();
            PEAK.load(Ordering::SeqCst) - CURRENT.load(Ordering::SeqCst)
        }

        #[test]
        fn peak_heap_all_variants() {
            for (name, peak) in [
                ("MAYO-1", measure::<Mayo1>()),
                ("MAYO-2", measure::<Mayo2>()),
                ("MAYO-3", measure::<Mayo3>()),
                ("MAYO-5", measure::<Mayo5>()),
            ] {
                println!("{name}: peak heap = {peak} bytes ({:.1} KB)", peak as f64 / 1024.0);
            }
        }
    }

    #[cfg(feature = "test-c")]
    cross_check_test!(test_mayo1_cross_check_sriracha, Mayo1, sriracha_mayo::Mayo1);
    #[cfg(feature = "test-c")]
    cross_check_test!(test_mayo2_cross_check_sriracha, Mayo2, sriracha_mayo::Mayo2);
    #[cfg(feature = "test-c")]
    cross_check_test!(test_mayo3_cross_check_sriracha, Mayo3, sriracha_mayo::Mayo3);
    #[cfg(feature = "test-c")]
    cross_check_test!(test_mayo5_cross_check_sriracha, Mayo5, sriracha_mayo::Mayo5);

    /// Emit benchmark/test vectors (PK, SIG, SHA-256 PK hash) for each variant,
    /// signed exactly like the cross-check (raw message, seed=[42;32]) so they
    /// are accepted by the on-chain `verify`. Ignored by default; run with:
    ///   cargo test --features test-c -- print_vectors --ignored --nocapture
    #[cfg(feature = "test-c")]
    macro_rules! print_vectors_test {
        ($name:ident, $label:expr, $c:ty) => {
            #[test]
            #[ignore]
            fn $name() {
                use rand_chacha::ChaCha20Rng;
                use rand_core::SeedableRng;
                use sha2::{Digest, Sha256};

                let mut rng = ChaCha20Rng::from_seed([42; 32]);
                let msg = b"hello mayo pure-rust verifier";
                let (pk, sk) = sriracha_mayo::SecretKey::<$c>::random(&mut rng).unwrap();
                let sig = sk.sign(msg).unwrap();
                let pk_hash = hex::encode(Sha256::digest(pk.as_ref()));

                println!("=== {} VECTOR (seed=[42;32]) ===", $label);
                println!("MSG: {}", core::str::from_utf8(msg).unwrap());
                println!("PK_HEX: {}", hex::encode(pk.as_ref()));
                println!("SIG_HEX: {}", hex::encode(sig.as_ref()));
                println!("PK_HASH: {}", pk_hash);
                println!("=== END {} ===", $label);
            }
        };
    }

    #[cfg(feature = "test-c")]
    print_vectors_test!(print_vectors_mayo1, "MAYO-1", sriracha_mayo::Mayo1);
    #[cfg(feature = "test-c")]
    print_vectors_test!(print_vectors_mayo2, "MAYO-2", sriracha_mayo::Mayo2);
    #[cfg(feature = "test-c")]
    print_vectors_test!(print_vectors_mayo3, "MAYO-3", sriracha_mayo::Mayo3);
    #[cfg(feature = "test-c")]
    print_vectors_test!(print_vectors_mayo5, "MAYO-5", sriracha_mayo::Mayo5);

    /// Verify our public-key expansion matches the C implementation bit-for-bit.
    #[cfg(feature = "test-c")]
    #[test]
    fn test_mayo2_expand_pk_matches_c() {
        use sriracha_mayo::Mayo2 as CMayo2;
        use rand_chacha::ChaCha20Rng;
        use rand_core::SeedableRng;
        use core::ffi::c_int;

        extern "C" {
            fn pqmayo_MAYO_2_opt_mayo_expand_pk(pk: *mut u64, cpk: *const u8) -> c_int;
        }

        let mut rng = ChaCha20Rng::from_seed([42; 32]);
        let (cpk_obj, _sk) = sriracha_mayo::SecretKey::<CMayo2>::random(&mut rng).unwrap();
        let cpk = cpk_obj.as_ref();

        // C expansion
        let mut c_epk = vec![0u64; Mayo2::EPK_LIMBS];
        let ret = unsafe { pqmayo_MAYO_2_opt_mayo_expand_pk(c_epk.as_mut_ptr(), cpk.as_ptr()) };
        assert_eq!(ret, 0, "C expand_pk failed");

        // Rust expansion
        let (rust_p1, rust_p2, rust_p3) = verify::expand_pk::<Mayo2>(cpk).unwrap();
        let mut rust_epk = Vec::new();
        rust_epk.extend_from_slice(&rust_p1);
        rust_epk.extend_from_slice(&rust_p2);
        rust_epk.extend_from_slice(&rust_p3);

        assert_eq!(c_epk, rust_epk, "expanded PK mismatch");
    }
}
