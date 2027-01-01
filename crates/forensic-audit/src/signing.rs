use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

use crate::error::{AuditError, AuditResult};
use crate::manifest::{to_canonical_json, CaseManifest, ManifestSignature};

pub const SIGNATURE_ALGORITHM_ED25519: &str = "Ed25519";
const MANIFEST_SIGNING_DOMAIN: &[u8] = b"FORENSIC-CASE-MANIFEST-ED25519-V1\0";

/// Ed25519 signing/verifying keypair for sealing [`CaseManifest`] files.
pub struct Ed25519KeyPair {
    signing_key: SigningKey,
}

impl Ed25519KeyPair {
    /// Generates a fresh Ed25519 keypair from the operating system CSPRNG.
    pub fn generate() -> AuditResult<Self> {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).map_err(|err| AuditError::RngFailure {
            reason: err.to_string(),
        })?;
        let signing_key = SigningKey::from_bytes(&seed);
        seed.fill(0);
        Ok(Self { signing_key })
    }

    /// Reconstructs an [`Ed25519KeyPair`] from 32-byte secret key material.
    pub fn from_secret_bytes(secret_bytes: &[u8; 32]) -> Self {
        Self {
            signing_key: SigningKey::from_bytes(secret_bytes),
        }
    }

    /// Reconstructs an [`Ed25519KeyPair`] from a 64-character hex secret key string.
    pub fn from_secret_hex(secret_hex: &str) -> AuditResult<Self> {
        let trimmed = secret_hex.trim();
        let decoded = hex::decode(trimmed).map_err(|err| AuditError::InvalidCryptoFormat {
            reason: format!("invalid secret key hex: {err}"),
        })?;
        let bytes: [u8; 32] = decoded
            .try_into()
            .map_err(|_| AuditError::InvalidCryptoFormat {
                reason: String::from("Ed25519 secret key must be exactly 32 bytes"),
            })?;
        Ok(Self::from_secret_bytes(&bytes))
    }

    /// Loads a persistent examiner [`Ed25519KeyPair`] from a file containing a 64-character hex secret key.
    pub fn from_secret_file(path: &std::path::Path) -> AuditResult<Self> {
        let content = std::fs::read_to_string(path)?;
        Self::from_secret_hex(&content)
    }

    pub fn secret_key_bytes(&self) -> [u8; 32] {
        self.signing_key.to_bytes()
    }

    pub fn secret_key_hex(&self) -> String {
        hex::encode(self.secret_key_bytes())
    }

    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    pub fn public_key_hex(&self) -> String {
        hex::encode(self.public_key_bytes())
    }
}

/// Computes the domain-separated canonical byte payload over a [`CaseManifest`] (with `signature` stripped).
pub fn canonical_manifest_signing_bytes(manifest: &CaseManifest) -> AuditResult<Vec<u8>> {
    manifest.validate_legal_disclaimer()?;
    let mut unsigned = manifest.clone();
    unsigned.signature = None;
    let canonical_json = to_canonical_json(&unsigned)?;

    let mut message = Vec::with_capacity(MANIFEST_SIGNING_DOMAIN.len() + canonical_json.len());
    message.extend_from_slice(MANIFEST_SIGNING_DOMAIN);
    message.extend_from_slice(canonical_json.as_bytes());
    Ok(message)
}

/// Signs `manifest` in place using `keypair` and returns the attached [`ManifestSignature`].
pub fn sign_manifest(
    manifest: &mut CaseManifest,
    keypair: &Ed25519KeyPair,
) -> AuditResult<ManifestSignature> {
    let payload = canonical_manifest_signing_bytes(manifest)?;
    let sig: Signature = keypair.signing_key.sign(&payload);
    let manifest_sig = ManifestSignature {
        algorithm: String::from(SIGNATURE_ALGORITHM_ED25519),
        public_key_hex: keypair.public_key_hex(),
        signature_hex: hex::encode(sig.to_bytes()),
    };
    manifest.signature = Some(manifest_sig.clone());
    Ok(manifest_sig)
}

/// Verifies the Ed25519 signature embedded in `manifest`.
///
/// When `expected_public_key_hex` is provided, also checks that `manifest.signature.public_key_hex`
/// matches the trusted public key so an attacker cannot re-sign a tampered manifest with a rogue key.
pub fn verify_manifest_signature(
    manifest: &CaseManifest,
    expected_public_key_hex: Option<&str>,
) -> AuditResult<()> {
    manifest.validate_legal_disclaimer()?;

    let sig_block = manifest
        .signature
        .as_ref()
        .ok_or(AuditError::MissingSignature)?;

    if sig_block.algorithm != SIGNATURE_ALGORITHM_ED25519 {
        return Err(AuditError::InvalidCryptoFormat {
            reason: format!("unsupported signature algorithm: {}", sig_block.algorithm),
        });
    }

    if let Some(expected_pk) = expected_public_key_hex {
        if !sig_block.public_key_hex.eq_ignore_ascii_case(expected_pk) {
            return Err(AuditError::SignatureVerificationFailed {
                reason: String::from("manifest public key does not match trusted public key"),
            });
        }
    }

    let pk_vec =
        hex::decode(&sig_block.public_key_hex).map_err(|err| AuditError::InvalidCryptoFormat {
            reason: format!("invalid public_key_hex: {err}"),
        })?;
    let pk_bytes: [u8; 32] = pk_vec
        .try_into()
        .map_err(|_| AuditError::InvalidCryptoFormat {
            reason: String::from("Ed25519 public key must be 32 bytes"),
        })?;
    let verifying_key =
        VerifyingKey::from_bytes(&pk_bytes).map_err(|err| AuditError::InvalidCryptoFormat {
            reason: format!("invalid Ed25519 public key point: {err}"),
        })?;

    let sig_vec =
        hex::decode(&sig_block.signature_hex).map_err(|err| AuditError::InvalidCryptoFormat {
            reason: format!("invalid signature_hex: {err}"),
        })?;
    let sig_bytes: [u8; 64] = sig_vec
        .try_into()
        .map_err(|_| AuditError::InvalidCryptoFormat {
            reason: String::from("Ed25519 signature must be 64 bytes"),
        })?;
    let signature = Signature::from_bytes(&sig_bytes);

    let payload = canonical_manifest_signing_bytes(manifest)?;
    verifying_key
        .verify_strict(&payload, &signature)
        .map_err(|err| AuditError::SignatureVerificationFailed {
            reason: err.to_string(),
        })
}
