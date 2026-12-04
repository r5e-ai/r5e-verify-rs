use super::canonical::{decode_hex_32, sha256_bytes};
use super::suite::{DigestBytes, HashAlg, Suite};
use ml_dsa::{
    EncodedVerifyingKey, MlDsa87, Signature as MlDsaSignature, VerifyingKey as MlDsaVerifyingKey,
};
use std::cmp::Ordering;

pub const DSSE_PAYLOAD_TYPE_V2: &str = "application/vnd.r5e.provenance-evidence+json;v=2";
pub const ML_DSA_87_PK_LEN: usize = 2592;
pub const ML_DSA_87_SIG_LEN: usize = 4627;

const ED25519_P_LE: [u8; 32] = [
    0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
];

const ED25519_L_LE: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];

const ED25519_SMALL_ORDER_Y_HEX: [&str; 5] = [
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0100000000000000000000000000000000000000000000000000000000000000",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
];

const P256_ORDER_HEX: &str = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551";
const P384_ORDER_HEX: &str = "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973";

fn decode_hex_exact<const N: usize>(hex_str: &str) -> Option<[u8; N]> {
    if hex_str.len() != N * 2 {
        return None;
    }
    let mut out = [0u8; N];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&hex_str[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

fn shr_one_be<const N: usize>(input: &[u8; N]) -> [u8; N] {
    let mut out = [0u8; N];
    let mut carry = 0u8;
    for i in 0..N {
        let next_carry = (input[i] & 1) << 7;
        out[i] = (input[i] >> 1) | carry;
        carry = next_carry;
    }
    out
}

fn is_all_zero(bytes: &[u8]) -> bool {
    bytes.iter().all(|&b| b == 0)
}

fn encode_uvarint(mut n: usize, out: &mut Vec<u8>) {
    loop {
        let mut byte = (n & 0x7f) as u8;
        n >>= 7;
        if n != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if n == 0 {
            break;
        }
    }
}

pub fn is_registered_algorithm_for_suite(alg: &str, suite: Suite) -> bool {
    suite.is_registered_algorithm(alg)
}

pub fn is_registered_algorithm(alg: &str) -> bool {
    is_registered_algorithm_for_suite(alg, Suite::LegacyV2Sha256)
}

/// Public key admissibility check, run before trusting any key id or signature.
pub fn is_key_admissible_for_suite(alg: &str, pk: &[u8], suite: Suite) -> bool {
    if !suite.is_registered_algorithm(alg) {
        return false;
    }
    is_key_admissible(alg, pk)
}

/// Algorithm-specific public key admissibility check (independent of suite membership).
pub fn is_key_admissible(alg: &str, pk: &[u8]) -> bool {
    match alg {
        "ml-dsa-87" => {
            pk.len() == ML_DSA_87_PK_LEN && EncodedVerifyingKey::<MlDsa87>::try_from(pk).is_ok()
        }
        "es384" => pk.len() == 97 && pk[0] == 0x04 && p384::PublicKey::from_sec1_bytes(pk).is_ok(),
        "ed25519" => {
            let Ok(karr) = <&[u8; 32]>::try_from(pk) else {
                return false;
            };
            let mut y = *karr;
            y[31] &= 0x7f;
            // 1. y < 2^255 - 19
            if y.iter().rev().cmp(ED25519_P_LE.iter().rev()) != Ordering::Less {
                return false;
            }
            // 2. Not a small-order point encoding
            for hex_row in ED25519_SMALL_ORDER_Y_HEX {
                let small = decode_hex_32(hex_row).expect("constant hex");
                if y == small {
                    return false;
                }
            }
            // 3. Point lies on the Edwards25519 curve.
            ed25519_dalek::VerifyingKey::from_bytes(karr).is_ok()
        }
        "es256" => pk.len() == 65 && pk[0] == 0x04 && p256::PublicKey::from_sec1_bytes(pk).is_ok(),
        _ => false,
    }
}

/// Suite-governed key id derivation:
/// `key:<alg>:<hash>:<hex>` where digest is `H(uvarint(len(alg)) || alg || raw_pk)`.
/// Returns `None` if `alg` is not registered in `suite` or `pk` is inadmissible.
pub fn compute_keyid_for_suite(alg: &str, pk: &[u8], suite: Suite) -> Option<String> {
    if !is_key_admissible_for_suite(alg, pk, suite) {
        return None;
    }
    let mut preimage = Vec::with_capacity(1 + alg.len() + pk.len());
    encode_uvarint(alg.len(), &mut preimage);
    preimage.extend_from_slice(alg.as_bytes());
    preimage.extend_from_slice(pk);
    let hash_alg = suite.hash_alg();
    let digest = hash_alg.hash(&preimage);
    Some(format!("key:{alg}:{}:{}", hash_alg.tag(), digest.to_hex()))
}

/// Legacy SHA-256 key id helper kept for opt-in historical `v2-sha256` verification.
pub fn compute_keyid(alg: &str, pk: &[u8]) -> Option<String> {
    compute_keyid_for_suite(alg, pk, Suite::LegacyV2Sha256)
}

/// §2.4 DSSE Pre-Authentication Encoding.
pub fn dsse_pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "DSSEv1 {} {} {} ",
        payload_type.len(),
        payload_type,
        payload.len()
    )
    .into_bytes();
    out.extend_from_slice(payload);
    out
}

/// Suite-governed signature verification with strict length, FIPS 204 hint/z-bound,
/// and ECDSA low-S / Ed25519 canonicality checks.
pub fn verify_signature_for_suite(
    alg: &str,
    pk: &[u8],
    sig: &[u8],
    msg: &[u8],
    suite: Suite,
) -> bool {
    if !is_key_admissible_for_suite(alg, pk, suite) {
        return false;
    }
    verify_signature(alg, pk, sig, msg)
}

/// FIPS 204 `ML-DSA.Verify(pk, M, sig, ctx)` for ML-DSA-87 with strict wire-length,
/// `Hint::bit_unpack` canonicality, and `||z||_inf < gamma1 - beta` enforcement.
pub fn verify_ml_dsa_87_with_context(pk: &[u8], sig: &[u8], msg: &[u8], ctx: &[u8]) -> bool {
    if pk.len() != ML_DSA_87_PK_LEN || sig.len() != ML_DSA_87_SIG_LEN || ctx.len() > 255 {
        return false;
    }
    let Ok(enc_pk) = EncodedVerifyingKey::<MlDsa87>::try_from(pk) else {
        return false;
    };
    // `Signature::try_from` enforces exact length (4,627 bytes), strict FIPS 204
    // `Hint::bit_unpack` canonicality (monotonic cuts, <= omega, zero padding,
    // strictly increasing per-polynomial indices), and `||z||_inf < gamma1 - beta`.
    let Ok(signature) = MlDsaSignature::<MlDsa87>::try_from(sig) else {
        return false;
    };
    let vk = MlDsaVerifyingKey::<MlDsa87>::decode(&enc_pk);
    vk.verify_with_context(msg, ctx, &signature)
}

/// FIPS 204 `ML-DSA.Verify` for ML-DSA-87 with a pre-computed 64-byte external-μ digest.
pub fn verify_ml_dsa_87_external_mu(pk: &[u8], sig: &[u8], mu: &[u8]) -> bool {
    if pk.len() != ML_DSA_87_PK_LEN || sig.len() != ML_DSA_87_SIG_LEN {
        return false;
    }
    let Ok(mu_arr): Result<[u8; 64], _> = mu.try_into() else {
        return false;
    };
    let Ok(enc_pk) = EncodedVerifyingKey::<MlDsa87>::try_from(pk) else {
        return false;
    };
    let Ok(signature) = MlDsaSignature::<MlDsa87>::try_from(sig) else {
        return false;
    };
    let vk = MlDsaVerifyingKey::<MlDsa87>::decode(&enc_pk);
    vk.verify_mu(&mu_arr.into(), &signature)
}

/// Algorithm-specific signature verification with strict FIPS 204 / low-S / canonical checks.
pub fn verify_signature(alg: &str, pk: &[u8], sig: &[u8], msg: &[u8]) -> bool {
    if !is_key_admissible(alg, pk) {
        return false;
    }
    match alg {
        // FIPS 204 `ML-DSA.Verify(pk, M, sig, ctx = "")` over DSSEv1 PAE bytes.
        "ml-dsa-87" => verify_ml_dsa_87_with_context(pk, sig, msg, &[]),
        "es384" => {
            if sig.len() != 96 {
                return false;
            }
            let r = &sig[0..48];
            let s = &sig[48..96];
            let n: [u8; 48] = decode_hex_exact(P384_ORDER_HEX).expect("constant P-384 order");
            let n_half = shr_one_be(&n);
            if is_all_zero(r) || r >= n.as_slice() {
                return false;
            }
            if is_all_zero(s) || s > n_half.as_slice() {
                return false;
            }
            let Ok(pubkey) = p384::PublicKey::from_sec1_bytes(pk) else {
                return false;
            };
            let vk = p384::ecdsa::VerifyingKey::from(pubkey);
            let Ok(signature) = p384::ecdsa::Signature::from_slice(sig) else {
                return false;
            };
            p384::ecdsa::signature::Verifier::verify(&vk, msg, &signature).is_ok()
        }
        "ed25519" => {
            if sig.len() != 64 {
                return false;
            }
            if sig[32..64].iter().rev().cmp(ED25519_L_LE.iter().rev()) != Ordering::Less {
                return false;
            }
            let Ok(karr) = <&[u8; 32]>::try_from(pk) else {
                return false;
            };
            let Ok(vk) = ed25519_dalek::VerifyingKey::from_bytes(karr) else {
                return false;
            };
            let Ok(signature) = ed25519_dalek::Signature::from_slice(sig) else {
                return false;
            };
            ed25519_dalek::Verifier::verify(&vk, msg, &signature).is_ok()
        }
        "es256" => {
            if sig.len() != 64 {
                return false;
            }
            let r = &sig[0..32];
            let s = &sig[32..64];
            let n: [u8; 32] = decode_hex_exact(P256_ORDER_HEX).expect("constant P-256 order");
            let n_half = shr_one_be(&n);
            if is_all_zero(r) || r >= n.as_slice() {
                return false;
            }
            if is_all_zero(s) || s > n_half.as_slice() {
                return false;
            }
            let Ok(pubkey) = p256::PublicKey::from_sec1_bytes(pk) else {
                return false;
            };
            let vk = p256::ecdsa::VerifyingKey::from(pubkey);
            let Ok(signature) = p256::ecdsa::Signature::from_slice(sig) else {
                return false;
            };
            p256::ecdsa::signature::Verifier::verify(&vk, msg, &signature).is_ok()
        }
        _ => false,
    }
}

pub fn merkle_leaf_hash_for(leaf: &DigestBytes) -> DigestBytes {
    match leaf {
        DigestBytes::Sha384(d) => {
            let mut buf = [0u8; 49];
            buf[0] = 0x00;
            buf[1..49].copy_from_slice(d);
            HashAlg::Sha384.hash(&buf)
        }
        DigestBytes::Sha256(d) => {
            let mut buf = [0u8; 33];
            buf[0] = 0x00;
            buf[1..33].copy_from_slice(d);
            HashAlg::Sha256.hash(&buf)
        }
    }
}

pub fn merkle_node_hash_for(left: &DigestBytes, right: &DigestBytes) -> DigestBytes {
    match (left, right) {
        (DigestBytes::Sha384(l), DigestBytes::Sha384(r)) => {
            let mut buf = [0u8; 97];
            buf[0] = 0x01;
            buf[1..49].copy_from_slice(l);
            buf[49..97].copy_from_slice(r);
            HashAlg::Sha384.hash(&buf)
        }
        (DigestBytes::Sha256(l), DigestBytes::Sha256(r)) => {
            let mut buf = [0u8; 65];
            buf[0] = 0x01;
            buf[1..33].copy_from_slice(l);
            buf[33..65].copy_from_slice(r);
            HashAlg::Sha256.hash(&buf)
        }
        _ => panic!("merkle_node_hash_for called with mismatched digest algorithms"),
    }
}

/// RFC 9162 §2.1 Merkle tree hash parameterized by suite hash algorithm (`sha384` or `sha256`).
pub fn merkle_root_for(alg: HashAlg, leaves: &[DigestBytes]) -> DigestBytes {
    match leaves.len() {
        0 => alg.hash(&[]),
        1 => merkle_leaf_hash_for(&leaves[0]),
        n => {
            let k = 1usize << ((usize::BITS - 1 - (n - 1).leading_zeros()) as usize);
            let left = merkle_root_for(alg, &leaves[..k]);
            let right = merkle_root_for(alg, &leaves[k..]);
            merkle_node_hash_for(&left, &right)
        }
    }
}

/// RFC 9162 §2.1.3.2 Merkle inclusion proof verification parameterized by suite hash algorithm.
/// `siblings` is ordered from the leaf upward and every sibling must be consumed.
pub fn verify_inclusion_proof_for(
    leaf_digest: &DigestBytes,
    leaf_index: u64,
    tree_size: u64,
    siblings: &[DigestBytes],
    expected_root: &DigestBytes,
) -> bool {
    let alg = leaf_digest.hash_alg();
    if expected_root.hash_alg() != alg || siblings.iter().any(|s| s.hash_alg() != alg) {
        return false;
    }
    if tree_size == 0 || leaf_index >= tree_size {
        return false;
    }
    let mut fn_idx = leaf_index;
    let mut sn = tree_size - 1;
    let mut r = merkle_leaf_hash_for(leaf_digest);

    for p in siblings {
        if sn == 0 {
            return false;
        }
        if (fn_idx & 1) == 1 || fn_idx == sn {
            r = merkle_node_hash_for(p, &r);
            if (fn_idx & 1) == 0 {
                while (fn_idx & 1) == 0 && fn_idx != 0 {
                    fn_idx >>= 1;
                    sn >>= 1;
                }
            }
        } else {
            r = merkle_node_hash_for(&r, p);
        }
        fn_idx >>= 1;
        sn >>= 1;
    }

    sn == 0 && &r == expected_root
}

pub fn merkle_leaf_hash(digest_32: &[u8; 32]) -> [u8; 32] {
    let mut buf = [0u8; 33];
    buf[0] = 0x00;
    buf[1..33].copy_from_slice(digest_32);
    sha256_bytes(&buf)
}

pub fn merkle_node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut buf = [0u8; 65];
    buf[0] = 0x01;
    buf[1..33].copy_from_slice(left);
    buf[33..65].copy_from_slice(right);
    sha256_bytes(&buf)
}

/// §2.6 RFC 9162 §2.1 Merkle tree hash over 32-byte evidence digests.
pub fn merkle_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    match leaves.len() {
        0 => sha256_bytes(&[]),
        1 => merkle_leaf_hash(&leaves[0]),
        n => {
            let k = 1usize << ((usize::BITS - 1 - (n - 1).leading_zeros()) as usize);
            let left = merkle_root(&leaves[..k]);
            let right = merkle_root(&leaves[k..]);
            merkle_node_hash(&left, &right)
        }
    }
}

/// §2.6 RFC 9162 §2.1.3.2 Merkle inclusion proof verification (SHA-256).
pub fn verify_inclusion_proof(
    leaf_digest: &[u8; 32],
    leaf_index: u64,
    tree_size: u64,
    siblings: &[[u8; 32]],
    expected_root: &[u8; 32],
) -> bool {
    let leaf = DigestBytes::Sha256(*leaf_digest);
    let root = DigestBytes::Sha256(*expected_root);
    let sibs: Vec<DigestBytes> = siblings.iter().copied().map(DigestBytes::Sha256).collect();
    verify_inclusion_proof_for(&leaf, leaf_index, tree_size, &sibs, &root)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ml_dsa::{Keypair, MlDsa87, SigningKey};

    #[test]
    fn ml_dsa_87_roundtrip_external_mu_and_negative_checks() {
        let seed = ml_dsa::B32::from([0x42u8; 32]);
        let sk = SigningKey::<MlDsa87>::from_seed(&seed);
        let vk = sk.verifying_key();
        let pk_bytes: Vec<u8> = vk.encode().to_vec();
        assert_eq!(pk_bytes.len(), ML_DSA_87_PK_LEN);
        assert!(is_key_admissible_for_suite(
            "ml-dsa-87",
            &pk_bytes,
            Suite::Cnsa2V1
        ));
        assert!(!is_key_admissible_for_suite(
            "ml-dsa-87",
            &pk_bytes[..2591],
            Suite::Cnsa2V1
        ));
        assert!(!is_key_admissible_for_suite(
            "ml-dsa-87",
            &pk_bytes,
            Suite::LegacyV2Sha256
        ));

        let kid = compute_keyid_for_suite("ml-dsa-87", &pk_bytes, Suite::Cnsa2V1).unwrap();
        assert!(kid.starts_with("key:ml-dsa-87:sha384:"));
        assert_eq!(kid.len(), "key:ml-dsa-87:sha384:".len() + 96);

        let pae = dsse_pae(DSSE_PAYLOAD_TYPE_V2, br#"{"hello":"cnsa2"}"#);
        let sig = sk.expanded_key().sign_deterministic(&pae, &[]).unwrap();
        let sig_bytes: Vec<u8> = sig.encode().to_vec();
        assert_eq!(sig_bytes.len(), ML_DSA_87_SIG_LEN);
        assert!(verify_signature_for_suite(
            "ml-dsa-87",
            &pk_bytes,
            &sig_bytes,
            &pae,
            Suite::Cnsa2V1
        ));

        // External-mu signing matches standard `ML-DSA.Verify(pk, M, sig, "")`.
        let mu = vk
            .compute_mu(
                |h| {
                    ml_dsa::signature::digest::Update::update(h, &pae);
                    Ok(())
                },
                &[],
            )
            .unwrap();
        let ext_sig = sk.expanded_key().sign_mu_deterministic(&mu);
        let ext_sig_bytes: Vec<u8> = ext_sig.encode().to_vec();
        assert!(verify_signature_for_suite(
            "ml-dsa-87",
            &pk_bytes,
            &ext_sig_bytes,
            &pae,
            Suite::Cnsa2V1
        ));

        // Out-of-range `z` coefficient (`||z||_inf >= gamma1 - beta`) rejected at decode.
        // In ML-DSA-87, `c_tilde` is 64 bytes, followed by `z` (7 * 256 * 20 bits = 4480 bytes).
        // Packed value 0 decodes to `z_0 = gamma1 = 524288 >= gamma1 - beta (524168)`.
        let mut z_oob = sig_bytes.clone();
        z_oob[64] = 0;
        z_oob[65] = 0;
        z_oob[66] &= 0xf0;
        assert!(MlDsaSignature::<MlDsa87>::try_from(z_oob.as_slice()).is_err());
        assert!(!verify_signature_for_suite(
            "ml-dsa-87",
            &pk_bytes,
            &z_oob,
            &pae,
            Suite::Cnsa2V1
        ));

        // Non-empty context signature MUST fail verification (spec requires ctx = "").
        let bad_ctx_sig = sk
            .expanded_key()
            .sign_deterministic(&pae, b"non-empty")
            .unwrap()
            .encode()
            .to_vec();
        assert!(!verify_signature_for_suite(
            "ml-dsa-87",
            &pk_bytes,
            &bad_ctx_sig,
            &pae,
            Suite::Cnsa2V1
        ));

        // Wrong lengths rejected cleanly.
        assert!(!verify_signature_for_suite(
            "ml-dsa-87",
            &pk_bytes,
            &sig_bytes[..4626],
            &pae,
            Suite::Cnsa2V1
        ));
        let mut oversized = sig_bytes.clone();
        oversized.push(0);
        assert!(!verify_signature_for_suite(
            "ml-dsa-87",
            &pk_bytes,
            &oversized,
            &pae,
            Suite::Cnsa2V1
        ));

        // Bit-flip in signature rejected cleanly.
        let mut flipped = sig_bytes.clone();
        flipped[0] ^= 0x01;
        assert!(!verify_signature_for_suite(
            "ml-dsa-87",
            &pk_bytes,
            &flipped,
            &pae,
            Suite::Cnsa2V1
        ));

        // Malformed hint (cut > omega = 75) rejected cleanly without panicking.
        let mut bad_hint = sig_bytes.clone();
        let last = bad_hint.len() - 1;
        bad_hint[last] = 76;
        assert!(!verify_signature_for_suite(
            "ml-dsa-87",
            &pk_bytes,
            &bad_hint,
            &pae,
            Suite::Cnsa2V1
        ));

        // Non-monotonic hint cuts rejected cleanly.
        let mut non_mono_hint = sig_bytes.clone();
        non_mono_hint[last - 1] = 5;
        non_mono_hint[last] = 4;
        assert!(!verify_signature_for_suite(
            "ml-dsa-87",
            &pk_bytes,
            &non_mono_hint,
            &pae,
            Suite::Cnsa2V1
        ));

        // Trailing non-zero byte in hint padding rejected cleanly.
        let mut trailing_hint = sig_bytes.clone();
        let hint_start = ML_DSA_87_SIG_LEN - (75 + 8);
        for b in &mut trailing_hint[hint_start..] {
            *b = 0;
        }
        trailing_hint[hint_start + 74] = 1; // non-zero after max_cut = 0
        assert!(!verify_signature_for_suite(
            "ml-dsa-87",
            &pk_bytes,
            &trailing_hint,
            &pae,
            Suite::Cnsa2V1
        ));

        // Duplicate/unsorted hint indices within a polynomial rejected cleanly.
        let mut dup_hint = sig_bytes.clone();
        for b in &mut dup_hint[hint_start..] {
            *b = 0;
        }
        dup_hint[hint_start] = 10;
        dup_hint[hint_start + 1] = 10;
        for c in &mut dup_hint[hint_start + 75..] {
            *c = 2;
        }
        assert!(!verify_signature_for_suite(
            "ml-dsa-87",
            &pk_bytes,
            &dup_hint,
            &pae,
            Suite::Cnsa2V1
        ));

        // `ed25519` and `es256` rejected under `cnsa2-v1`.
        assert!(!is_registered_algorithm_for_suite(
            "ed25519",
            Suite::Cnsa2V1
        ));
        assert!(!is_registered_algorithm_for_suite("es256", Suite::Cnsa2V1));
        assert!(is_registered_algorithm_for_suite("es384", Suite::Cnsa2V1));
    }

    #[test]
    fn sha384_rfc9162_merkle_tree_and_inclusion_proof() {
        let leaves: Vec<DigestBytes> = (0u8..5).map(|i| HashAlg::Sha384.hash(&[i])).collect();
        let root = merkle_root_for(HashAlg::Sha384, &leaves);
        assert_eq!(root.as_slice().len(), 48);

        // Verify leaf 0 and leaf 4 proofs for 5-leaf RFC 9162 tree:
        // k = 4 -> left = root(0..4), right = leaf(4)
        let l0 = merkle_leaf_hash_for(&leaves[0]);
        let l1 = merkle_leaf_hash_for(&leaves[1]);
        let l2 = merkle_leaf_hash_for(&leaves[2]);
        let l3 = merkle_leaf_hash_for(&leaves[3]);
        let l4 = merkle_leaf_hash_for(&leaves[4]);
        let n01 = merkle_node_hash_for(&l0, &l1);
        let n23 = merkle_node_hash_for(&l2, &l3);
        let n0123 = merkle_node_hash_for(&n01, &n23);
        let expected = merkle_node_hash_for(&n0123, &l4);
        assert_eq!(root, expected);

        assert!(verify_inclusion_proof_for(
            &leaves[0],
            0,
            5,
            &[l1, n23, l4],
            &root
        ));
        assert!(verify_inclusion_proof_for(
            &leaves[4],
            4,
            5,
            &[n0123],
            &root
        ));
        assert!(!verify_inclusion_proof_for(
            &leaves[4],
            4,
            5,
            &[n0123, l0],
            &root
        ));
        assert!(!verify_inclusion_proof_for(
            &leaves[0],
            1,
            5,
            &[l1, n23, l4],
            &root
        ));
    }
}
