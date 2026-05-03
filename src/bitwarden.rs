use std::fs;
use std::path::Path;

use chrono::{DateTime, Utc};
use serde::Deserialize;
use thiserror::Error;

use crate::crypto::{CryptoError, decrypt_export_data};

#[derive(Debug, Error)]
pub enum BitwardenError {
    #[error("failed to decrypt export: {0}")]
    Crypto(#[from] CryptoError),
    #[error("encrypted export is missing {field}")]
    MissingEncryptedField { field: &'static str },
    #[error("failed to read {path}: {source}")]
    Read {
        path: String,
        source: std::io::Error,
    },
    #[error("failed to parse JSON from {path}: {source}")]
    Json {
        path: String,
        source: serde_json::Error,
    },
    #[error("password prompt failed: {0}")]
    Prompt(String),
    #[error("account-restricted encrypted exports cannot be decrypted from a password alone")]
    UnsupportedAccountRestricted,
    #[error("unsupported KDF type {0}; only PBKDF2 exports are implemented")]
    UnsupportedKdf(u32),
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ExportEnvelope {
    #[serde(default)]
    encrypted: bool,
    #[serde(default)]
    password_protected: bool,
    salt: Option<String>,
    kdf_type: Option<u32>,
    kdf_iterations: Option<u32>,
    #[serde(rename = "encKeyValidation_DO_NOT_EDIT")]
    enc_key_validation_do_not_edit: Option<String>,
    data: Option<String>,
    #[serde(default)]
    items: Vec<Item>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Vault {
    #[serde(default)]
    pub items: Vec<Item>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Item {
    #[serde(default, rename = "type")]
    pub item_type: u8,
    pub name: String,
    #[serde(default)]
    pub login: Option<Login>,
    #[serde(default)]
    pub password_history: Vec<PasswordHistory>,
    #[serde(default)]
    pub deleted_date: Option<DateTime<Utc>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Login {
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub uris: Vec<LoginUri>,
}

#[derive(Debug, Deserialize)]
pub struct LoginUri {
    #[serde(default)]
    pub uri: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PasswordHistory {
    #[serde(default)]
    pub last_used_date: Option<DateTime<Utc>>,
}

pub fn load_export<F>(path: &Path, password_prompt: F) -> Result<Vault, BitwardenError>
where
    F: FnOnce(&str) -> Result<String, String>,
{
    let path_label = path.display().to_string();
    let raw = fs::read_to_string(path).map_err(|source| BitwardenError::Read {
        path: path_label.clone(),
        source,
    })?;
    let envelope: ExportEnvelope =
        serde_json::from_str(&raw).map_err(|source| BitwardenError::Json {
            path: path_label.clone(),
            source,
        })?;

    if !envelope.encrypted {
        return Ok(Vault {
            items: envelope.items,
        });
    }
    if !envelope.password_protected {
        return Err(BitwardenError::UnsupportedAccountRestricted);
    }
    if envelope.kdf_type != Some(0) {
        return Err(BitwardenError::UnsupportedKdf(
            envelope.kdf_type.unwrap_or(999),
        ));
    }

    let password = password_prompt("Export password").map_err(BitwardenError::Prompt)?;
    let plaintext = decrypt_export_data(
        &password,
        required(envelope.salt, "salt")?,
        required(envelope.kdf_iterations, "kdfIterations")?,
        required(
            envelope.enc_key_validation_do_not_edit,
            "encKeyValidation_DO_NOT_EDIT",
        )?,
        required(envelope.data, "data")?,
    )?;

    serde_json::from_slice(&plaintext).map_err(|source| BitwardenError::Json {
        path: path_label,
        source,
    })
}

fn required<T>(value: Option<T>, field: &'static str) -> Result<T, BitwardenError> {
    value.ok_or(BitwardenError::MissingEncryptedField { field })
}
