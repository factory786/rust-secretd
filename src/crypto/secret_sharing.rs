use super::{CryptoError, Key};

/// Split a key into `shares` shares where **all** shares are required to
/// reconstruct it (n-of-n).
///
/// This is the standard all-or-nothing XOR split: `n-1` shares are uniform
/// random and the final share is the secret XOR-ed with all others. Any subset
/// missing at least one share reveals no information about the secret.
pub fn split(secret: &Key, shares: usize) -> Result<Vec<Key>, CryptoError> {
    if shares == 0 {
        return Err(CryptoError::SecretSharing(
            "share count must be positive".into(),
        ));
    }
    if shares == 1 {
        return Ok(vec![secret.clone()]);
    }
    let mut result: Vec<Key> = (0..shares - 1).map(|_| Key::generate()).collect();
    let mut last = secret.clone();
    for share in &result {
        last.xor_in_place(share);
    }
    result.push(last);
    Ok(result)
}

pub fn combine(shares: &[Key]) -> Result<Key, CryptoError> {
    let (first, rest) = shares
        .split_first()
        .ok_or_else(|| CryptoError::SecretSharing("no shares supplied".into()))?;
    let mut out = first.clone();
    for share in rest {
        out.xor_in_place(share);
    }
    Ok(out)
}
