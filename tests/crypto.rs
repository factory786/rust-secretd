use secretd::crypto::{
    encryption,
    kdf::{self, KdfParams},
    key_wrapping, secret_sharing, Key, SALT_LEN,
};

#[test]
fn aead_round_trip_and_tamper() {
    let key = Key::generate();
    let aad = b"context";
    let (nonce, ciphertext) = encryption::encrypt(&key, b"hello", aad).unwrap();
    assert_eq!(
        encryption::decrypt(&key, &nonce, &ciphertext, aad).unwrap(),
        b"hello"
    );

    let mut tampered = ciphertext.clone();
    tampered[0] ^= 1;
    assert!(encryption::decrypt(&key, &nonce, &tampered, aad).is_err());
    assert!(encryption::decrypt(&key, &nonce, &ciphertext, b"other").is_err());
}

#[test]
fn key_wrap_round_trip_and_wrong_kek() {
    let kek = Key::generate();
    let key = Key::generate();
    let wrapped = key_wrapping::wrap(&kek, &key, b"aad").unwrap();
    let recovered = key_wrapping::unwrap(&kek, &wrapped, b"aad").unwrap();
    assert_eq!(recovered.as_bytes(), key.as_bytes());

    let wrong = Key::generate();
    assert!(key_wrapping::unwrap(&wrong, &wrapped, b"aad").is_err());
}

#[test]
fn secret_sharing_requires_all_shares() {
    let secret = Key::generate();
    let shares = secret_sharing::split(&secret, 3).unwrap();
    assert_eq!(shares.len(), 3);
    let combined = secret_sharing::combine(&shares).unwrap();
    assert_eq!(combined.as_bytes(), secret.as_bytes());

    let partial = secret_sharing::combine(&shares[..2]).unwrap();
    assert_ne!(partial.as_bytes(), secret.as_bytes());
}

#[test]
fn kdf_is_deterministic_and_salt_sensitive() {
    let params = KdfParams {
        m_cost: 16,
        t_cost: 1,
        p_cost: 1,
    };
    let salt1 = [1u8; SALT_LEN];
    let salt2 = [2u8; SALT_LEN];
    let a = kdf::derive_key("pw", &salt1, &params).unwrap();
    let b = kdf::derive_key("pw", &salt1, &params).unwrap();
    let c = kdf::derive_key("pw", &salt2, &params).unwrap();
    assert_eq!(a.as_bytes(), b.as_bytes());
    assert_ne!(a.as_bytes(), c.as_bytes());
}

#[test]
fn kdf_rejects_unbounded_parameters() {
    let salt = [1u8; SALT_LEN];
    for params in [
        KdfParams {
            m_cost: 2_000_000,
            t_cost: 1,
            p_cost: 1,
        },
        KdfParams {
            m_cost: 16,
            t_cost: 0,
            p_cost: 1,
        },
        KdfParams {
            m_cost: 16,
            t_cost: 1,
            p_cost: 0,
        },
    ] {
        assert!(kdf::derive_key("pw", &salt, &params).is_err());
    }
}

#[test]
fn nonces_are_unique_per_encryption() {
    let key = Key::generate();
    let (nonce1, ciphertext1) = encryption::encrypt(&key, b"same", b"aad").unwrap();
    let (nonce2, ciphertext2) = encryption::encrypt(&key, b"same", b"aad").unwrap();
    assert_eq!(nonce1.len(), 24);
    assert_ne!(nonce1, nonce2);
    assert_ne!(ciphertext1, ciphertext2);
}
