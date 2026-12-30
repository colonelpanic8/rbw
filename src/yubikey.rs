use anyhow::Context as _;
use rand::RngCore as _;
use zeroize::Zeroize as _;

const YUBICO_VENDOR_ID: &str = "1050";
const HKDF_INFO: &[u8] = b"rbw-yubikey-chalresp-v1";
const USER_KEY_LEN: usize = 64;

#[derive(
    serde::Serialize, serde::Deserialize, Debug, Clone, Eq, PartialEq,
)]
pub struct CachedUnlock {
    pub slot: u8,
    pub challenge: String,
    pub encrypted_user_key: String,
}

pub fn is_present() -> bool {
    let Ok(entries) = std::fs::read_dir("/sys/bus/usb/devices") else {
        return true;
    };
    for entry in entries.flatten() {
        let vendor_path = entry.path().join("idVendor");
        if let Ok(vendor) = std::fs::read_to_string(vendor_path) {
            if vendor.trim().eq_ignore_ascii_case(YUBICO_VENDOR_ID) {
                return true;
            }
        }
    }
    false
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

fn decode_hex(s: &str) -> anyhow::Result<Vec<u8>> {
    let trimmed = s.trim();
    anyhow::ensure!(
        trimmed.len() % 2 == 0,
        "invalid hex response length from YubiKey"
    );
    let mut bytes = Vec::with_capacity(trimmed.len() / 2);
    for pair in trimmed.as_bytes().chunks_exact(2) {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        bytes.push((hi << 4) | lo);
    }
    Ok(bytes)
}

fn hex_nibble(byte: u8) -> anyhow::Result<u8> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => anyhow::bail!("invalid hex character in YubiKey response"),
    }
}

pub async fn challenge_response(
    helper: &str,
    slot: u8,
    challenge_hex: &str,
) -> anyhow::Result<Vec<u8>> {
    anyhow::ensure!(
        slot == 1 || slot == 2,
        "YubiKey challenge-response slot must be 1 or 2"
    );
    let output = tokio::process::Command::new(helper)
        .args([&format!("-{slot}"), "-x", challenge_hex])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .output()
        .await
        .with_context(|| {
            format!("failed to run YubiKey helper '{helper}'")
        })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let detail = stderr.trim();
        if detail.is_empty() {
            anyhow::bail!(
                "YubiKey helper '{helper}' exited with status {}",
                output.status
            );
        }
        anyhow::bail!("{detail}");
    }
    let mut stdout = String::from_utf8(output.stdout)
        .context("YubiKey helper output was not valid utf-8")?;
    let bytes = decode_hex(&stdout);
    stdout.zeroize();
    let bytes = bytes?;
    anyhow::ensure!(
        bytes.len() == 20,
        "expected 20-byte HMAC-SHA1 response from YubiKey, got {}",
        bytes.len()
    );
    Ok(bytes)
}

fn derive_wrapping_keys(
    response: &[u8],
    challenge_hex: &str,
) -> anyhow::Result<crate::locked::Keys> {
    let hkdf = hkdf::Hkdf::<sha2::Sha256>::new(
        Some(challenge_hex.as_bytes()),
        response,
    );
    let mut okm = [0_u8; USER_KEY_LEN];
    hkdf.expand(HKDF_INFO, &mut okm).map_err(|_| {
        anyhow::anyhow!("failed to derive YubiKey wrapping key")
    })?;
    let mut locked = crate::locked::Vec::new();
    locked.extend(okm.iter().copied());
    okm.zeroize();
    Ok(crate::locked::Keys::new(locked))
}

pub fn wrap_user_key(
    user_key: &crate::locked::Keys,
    response: &[u8],
    slot: u8,
    challenge_hex: String,
) -> anyhow::Result<CachedUnlock> {
    let wrapping_keys = derive_wrapping_keys(response, &challenge_hex)?;
    let mut plaintext = [0_u8; USER_KEY_LEN];
    plaintext[..32].copy_from_slice(user_key.enc_key());
    plaintext[32..].copy_from_slice(user_key.mac_key());
    let encrypted = crate::cipherstring::CipherString::encrypt_symmetric(
        &wrapping_keys,
        &plaintext,
    );
    plaintext.zeroize();
    let encrypted =
        encrypted.context("failed to encrypt user key for YubiKey unlock")?;
    Ok(CachedUnlock {
        slot,
        challenge: challenge_hex,
        encrypted_user_key: encrypted.to_string(),
    })
}

pub fn unwrap_user_key(
    cached: &CachedUnlock,
    response: &[u8],
) -> anyhow::Result<crate::locked::Keys> {
    let wrapping_keys = derive_wrapping_keys(response, &cached.challenge)?;
    let cipherstring =
        crate::cipherstring::CipherString::new(&cached.encrypted_user_key)
            .context("invalid cached YubiKey cipherstring")?;
    let decrypted = cipherstring
        .decrypt_locked_symmetric(&wrapping_keys)
        .context("failed to decrypt cached YubiKey user key")?;
    anyhow::ensure!(
        decrypted.data().len() >= USER_KEY_LEN,
        "decrypted YubiKey user key is too short"
    );
    Ok(crate::locked::Keys::new(decrypted))
}

pub async fn enroll(
    helper: &str,
    slot: u8,
    user_key: &crate::locked::Keys,
) -> anyhow::Result<CachedUnlock> {
    let mut challenge_bytes = [0_u8; 32];
    rand::rng().fill_bytes(&mut challenge_bytes);
    let challenge_hex = encode_hex(&challenge_bytes);
    let mut response =
        challenge_response(helper, slot, &challenge_hex).await?;
    let res = wrap_user_key(user_key, &response, slot, challenge_hex);
    response.zeroize();
    res
}

pub async fn unlock(
    helper: &str,
    cached: &CachedUnlock,
) -> anyhow::Result<crate::locked::Keys> {
    let mut response =
        challenge_response(helper, cached.slot, &cached.challenge).await?;
    let res = unwrap_user_key(cached, &response);
    response.zeroize();
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_user_key() -> crate::locked::Keys {
        let mut locked = crate::locked::Vec::new();
        locked
            .extend((0_u8..64_u8).map(|i| i.wrapping_mul(3).wrapping_add(7)));
        crate::locked::Keys::new(locked)
    }

    #[test]
    fn wrap_and_unwrap_roundtrip() {
        let user_key = sample_user_key();
        let response = [0x42_u8; 20];
        let challenge = "0123456789abcdef0123456789abcdef".to_string();

        let cached =
            wrap_user_key(&user_key, &response, 2, challenge).unwrap();
        let unwrapped = unwrap_user_key(&cached, &response).unwrap();

        assert_eq!(unwrapped.enc_key(), user_key.enc_key());
        assert_eq!(unwrapped.mac_key(), user_key.mac_key());
    }

    #[test]
    fn wrong_response_is_rejected() {
        let user_key = sample_user_key();
        let response = [0x42_u8; 20];
        let wrong = [0x99_u8; 20];
        let challenge = "0123456789abcdef0123456789abcdef".to_string();

        let cached =
            wrap_user_key(&user_key, &response, 2, challenge).unwrap();
        assert!(unwrap_user_key(&cached, &wrong).is_err());
    }
}
