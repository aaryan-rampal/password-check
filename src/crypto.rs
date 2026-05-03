use aes::Aes256;
use aes::cipher::{BlockModeDecrypt, KeyIvInit, block_padding::Pkcs7};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit as HmacKeyInit, Mac};
use pbkdf2::pbkdf2_hmac;
use sha2::Sha256;
use thiserror::Error;

type Aes256CbcDec = cbc::Decryptor<Aes256>;
type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("base64 decode failed: {0}")]
    Base64(#[from] base64::DecodeError),
    #[error("encrypted string has unsupported type {0}; expected 2")]
    EncType(String),
    #[error("encrypted string is malformed")]
    MalformedEncString,
    #[error("encrypted data failed MAC validation; wrong password or corrupted export")]
    Mac,
    #[error("AES-CBC decryption failed; wrong password or corrupted export")]
    Padding,
}

struct EncString {
    iv: Vec<u8>,
    ciphertext: Vec<u8>,
    mac: Vec<u8>,
}

pub fn decrypt_export_data(
    password: &str,
    salt: String,
    iterations: u32,
    validation: String,
    data: String,
) -> Result<Vec<u8>, CryptoError> {
    let keys = derive_keys(password, &salt, iterations);
    decrypt_enc_string(&validation, &keys)?;
    decrypt_enc_string(&data, &keys)
}

fn derive_keys(password: &str, salt: &str, iterations: u32) -> [u8; 64] {
    let mut master_key = [0_u8; 32];
    pbkdf2_hmac::<Sha256>(
        password.as_bytes(),
        salt.as_bytes(),
        iterations,
        &mut master_key,
    );

    let hkdf = Hkdf::<Sha256>::from_prk(&master_key).expect("PBKDF2 output is a valid PRK");
    let mut keys = [0_u8; 64];
    hkdf.expand(b"enc", &mut keys[..32])
        .expect("HKDF expand length is valid");
    hkdf.expand(b"mac", &mut keys[32..])
        .expect("HKDF expand length is valid");
    keys
}

fn decrypt_enc_string(input: &str, keys: &[u8; 64]) -> Result<Vec<u8>, CryptoError> {
    let enc = parse_enc_string(input)?;
    validate_mac(&enc, &keys[32..])?;

    let mut ciphertext = enc.ciphertext;
    let plaintext = Aes256CbcDec::new_from_slices(&keys[..32], &enc.iv)
        .map_err(|_| CryptoError::MalformedEncString)?
        .decrypt_padded::<Pkcs7>(&mut ciphertext)
        .map_err(|_| CryptoError::Padding)?;
    Ok(plaintext.to_vec())
}

fn parse_enc_string(input: &str) -> Result<EncString, CryptoError> {
    let (kind, body) = input
        .split_once('.')
        .ok_or(CryptoError::MalformedEncString)?;
    if kind != "2" {
        return Err(CryptoError::EncType(kind.to_string()));
    }

    let mut parts = body.split('|');
    let iv = parts.next().ok_or(CryptoError::MalformedEncString)?;
    let ciphertext = parts.next().ok_or(CryptoError::MalformedEncString)?;
    let mac = parts.next().ok_or(CryptoError::MalformedEncString)?;
    if parts.next().is_some() {
        return Err(CryptoError::MalformedEncString);
    }

    Ok(EncString {
        iv: STANDARD.decode(iv)?,
        ciphertext: STANDARD.decode(ciphertext)?,
        mac: STANDARD.decode(mac)?,
    })
}

fn validate_mac(enc: &EncString, mac_key: &[u8]) -> Result<(), CryptoError> {
    let mut hmac = HmacSha256::new_from_slice(mac_key).expect("HMAC accepts any key length");
    hmac.update(&enc.iv);
    hmac.update(&enc.ciphertext);
    hmac.verify_slice(&enc.mac).map_err(|_| CryptoError::Mac)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes::cipher::BlockModeEncrypt;

    type Aes256CbcEnc = cbc::Encryptor<Aes256>;

    #[test]
    fn decrypts_synthetic_export_payload() {
        let password = "correct horse battery staple";
        let salt = "example-salt";
        let keys = derive_keys(password, salt, 10);
        let validation = encrypt_for_test(b"validation", &keys, [1_u8; 16]);
        let data = encrypt_for_test(br#"{"items":[]}"#, &keys, [2_u8; 16]);

        let plaintext =
            decrypt_export_data(password, salt.to_string(), 10, validation, data).unwrap();

        assert_eq!(plaintext, br#"{"items":[]}"#);
    }

    #[test]
    fn rejects_wrong_password() {
        let salt = "example-salt";
        let keys = derive_keys("right-password", salt, 10);
        let validation = encrypt_for_test(b"validation", &keys, [1_u8; 16]);
        let data = encrypt_for_test(br#"{"items":[]}"#, &keys, [2_u8; 16]);

        let error = decrypt_export_data("wrong-password", salt.to_string(), 10, validation, data)
            .expect_err("wrong password should fail MAC validation");

        assert!(matches!(error, CryptoError::Mac));
    }

    fn encrypt_for_test(plaintext: &[u8], keys: &[u8; 64], iv: [u8; 16]) -> String {
        let mut buffer = vec![0_u8; plaintext.len() + 16];
        buffer[..plaintext.len()].copy_from_slice(plaintext);
        let ciphertext = Aes256CbcEnc::new_from_slices(&keys[..32], &iv)
            .unwrap()
            .encrypt_padded::<Pkcs7>(&mut buffer, plaintext.len())
            .unwrap();

        let mut hmac = HmacSha256::new_from_slice(&keys[32..]).unwrap();
        hmac.update(&iv);
        hmac.update(ciphertext);
        let mac = hmac.finalize().into_bytes();

        format!(
            "2.{}|{}|{}",
            STANDARD.encode(iv),
            STANDARD.encode(ciphertext),
            STANDARD.encode(mac)
        )
    }
}
