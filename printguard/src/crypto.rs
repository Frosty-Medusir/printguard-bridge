use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

pub fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    hex_encode(&digest)
}

/// RFC 2104 HMAC-SHA256
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 64;
    let mut k_block = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let hashed = Sha256::digest(key);
        k_block[..32].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(message);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

/// Computes a 128-bit (32 hex char) verification signature binding job_id + original_sha256.
pub fn sign_job_verification(secret: &[u8], job_id: &str, original_sha256: &str) -> String {
    let msg = format!("printguard:v1:{job_id}:{original_sha256}");
    let mac = hmac_sha256(secret, msg.as_bytes());
    hex_encode(&mac[..16])
}

/// Constant-time comparison of two byte slices.
pub fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    bool::from(a.ct_eq(b))
}

/// Constant-time signature verification for GET /verify/{job_id}?sig=...
pub fn verify_job_signature(
    secret: &[u8],
    job_id: &str,
    original_sha256: &str,
    provided_sig: &str,
) -> bool {
    let expected = sign_job_verification(secret, job_id, original_sha256);
    let provided_lower = provided_sig.to_ascii_lowercase();
    ct_eq_bytes(expected.as_bytes(), provided_lower.as_bytes())
}

/// Builds the QR payload URL: `<base>/verify/<job_id>?sig=<32-hex>`
pub fn build_verify_url(public_base_url: &str, job_id: &str, sig: &str) -> String {
    let base = public_base_url.trim_end_matches('/');
    format!("{base}/verify/{job_id}?sig={sig}")
}

/// Generates a deterministic RFC 4122-shaped UUID string from a queue name (for IPP printer-uuid).
pub fn deterministic_queue_uuid(queue_name: &str) -> String {
    let hash = Sha256::digest(format!("printguard:queue:{queue_name}").as_bytes());
    let mut b = [0u8; 16];
    b.copy_from_slice(&hash[..16]);
    // Set version 5 and variant RFC 4122 bits
    b[6] = (b[6] & 0x0f) | 0x50;
    b[8] = (b[8] & 0x3f) | 0x80;
    format!(
        "{}-{}-{}-{}-{}",
        hex_encode(&b[0..4]),
        hex_encode(&b[4..6]),
        hex_encode(&b[6..8]),
        hex_encode(&b[8..10]),
        hex_encode(&b[10..16])
    )
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc4231_hmac_sha256_test_cases() {
        // Test Case 1: 20-byte key 0x0b..., data "Hi There"
        let key1 = [0x0bu8; 20];
        let mac1 = hmac_sha256(&key1, b"Hi There");
        assert_eq!(
            hex_encode(&mac1),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );

        // Test Case 2: key "Jefe", data "what do ya want for nothing?"
        let mac2 = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            hex_encode(&mac2),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );

        // Test Case 3: 20-byte key 0xaa..., 50 bytes of 0xdd
        let key3 = [0xaau8; 20];
        let data3 = [0xddu8; 50];
        let mac3 = hmac_sha256(&key3, &data3);
        assert_eq!(
            hex_encode(&mac3),
            "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"
        );

        // Test Case 6 (RFC 4231): key longer than 64-byte block size (131 bytes of 0xaa)
        let key6 = [0xaau8; 131];
        let mac6 = hmac_sha256(
            &key6,
            b"Test Using Larger Than Block-Size Key - Hash Key First",
        );
        assert_eq!(
            hex_encode(&mac6),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    #[test]
    fn verify_signature_roundtrip_and_tamper_rejection() {
        let secret = b"super-secret-institutional-key";
        let job_id = "550e8400-e29b-41d4-a716-446655440000";
        let sha = sha256_hex(b"%PDF-1.4 hello");
        let sig = sign_job_verification(secret, job_id, &sha);

        assert_eq!(sig.len(), 32);
        assert!(verify_job_signature(secret, job_id, &sha, &sig));
        assert!(verify_job_signature(
            secret,
            job_id,
            &sha,
            &sig.to_ascii_uppercase()
        ));

        // Tampered job_id, sha, or signature must fail
        assert!(!verify_job_signature(
            secret,
            "550e8400-e29b-41d4-a716-446655440001",
            &sha,
            &sig
        ));
        assert!(!verify_job_signature(secret, job_id, "deadbeef", &sig));
        assert!(!verify_job_signature(secret, job_id, &sha, &sig[..30]));
        assert!(!verify_job_signature(
            b"wrong-secret",
            job_id,
            &sha,
            &sig
        ));
    }
}
