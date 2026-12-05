use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::types::PqcGuardError;

/// Production Ed25519 verifying public key embedded in PQCGuard Local binaries & Wasm.
/// Corresponding private signing key is kept strictly outside git (.secrets/ & Cloudflare Worker Secret).
pub const EMBEDDED_PUBLIC_KEY_HEX: &str =
    "b6c78a14ad7f13cfa98a7aa43180913c07bec739af1ae58c353ae3648304c85d";

pub const LICENSE_PREFIX: &str = "PQCG1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LicenseTier {
    Free,
    Pro,
    Studio,
}

impl LicenseTier {
    pub fn unlocks_pro(&self) -> bool {
        matches!(self, LicenseTier::Pro | LicenseTier::Studio)
    }

    pub fn unlocks_studio(&self) -> bool {
        matches!(self, LicenseTier::Studio)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LicensePayload {
    pub v: u8,
    pub tier: LicenseTier,
    pub seats: u8,
    pub id: String,
    pub holder: String,
    pub iat: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifiedLicense {
    pub valid: bool,
    pub tier: LicenseTier,
    pub seats: u8,
    pub id: String,
    pub holder: String,
    pub org: Option<String>,
    pub iat: u64,
    pub watermark_line: String,
}

/// Verify an offline Ed25519-signed license key (`PQCG1.<b64url_json>.<b64url_sig>`)
/// using the embedded verifying key. Zero network calls.
pub fn verify_license(token: &str) -> Result<VerifiedLicense, PqcGuardError> {
    verify_license_with_pubkey_hex(token, EMBEDDED_PUBLIC_KEY_HEX)
}

/// Verify an offline license key against an explicit hex-encoded 32-byte Ed25519 public key.
pub fn verify_license_with_pubkey_hex(
    token: &str,
    pubkey_hex: &str,
) -> Result<VerifiedLicense, PqcGuardError> {
    let trimmed = token.trim();
    let mut parts = trimmed.split('.');
    let prefix = parts
        .next()
        .ok_or_else(|| PqcGuardError::LicenseError("Empty license token".into()))?;
    let payload_b64 = parts
        .next()
        .ok_or_else(|| PqcGuardError::LicenseError("Missing license payload segment".into()))?;
    let sig_b64 = parts
        .next()
        .ok_or_else(|| PqcGuardError::LicenseError("Missing license signature segment".into()))?;
    if parts.next().is_some() {
        return Err(PqcGuardError::LicenseError(
            "Unexpected extra segments in license token".into(),
        ));
    }
    if prefix != LICENSE_PREFIX {
        return Err(PqcGuardError::LicenseError(format!(
            "Unsupported license version prefix: {prefix}"
        )));
    }

    let pub_bytes = hex::decode(pubkey_hex.trim())
        .map_err(|e| PqcGuardError::LicenseError(format!("Invalid verifying key hex: {e}")))?;
    let pub_arr: [u8; 32] = pub_bytes
        .try_into()
        .map_err(|_| PqcGuardError::LicenseError("Verifying key must be 32 bytes".into()))?;
    let verifying_key = VerifyingKey::from_bytes(&pub_arr)
        .map_err(|e| PqcGuardError::LicenseError(format!("Malformed Ed25519 public key: {e}")))?;

    let payload_bytes = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|e| PqcGuardError::LicenseError(format!("Invalid base64url payload: {e}")))?;
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(sig_b64)
        .map_err(|e| PqcGuardError::LicenseError(format!("Invalid base64url signature: {e}")))?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| PqcGuardError::LicenseError("Signature must be 64 bytes".into()))?;
    let signature = Signature::from_bytes(&sig_arr);

    // Signed message is exact canonical "PQCG1.<payload_b64>" ASCII bytes (matches Cloudflare Worker)
    let signing_input = format!("{prefix}.{payload_b64}");
    verifying_key
        .verify(signing_input.as_bytes(), &signature)
        .map_err(|_| {
            PqcGuardError::LicenseError("Ed25519 signature verification failed (invalid or tampered key)".into())
        })?;

    let payload: LicensePayload = serde_json::from_slice(&payload_bytes)
        .map_err(|e| PqcGuardError::LicenseError(format!("Invalid license JSON payload: {e}")))?;
    if payload.v != 1 {
        return Err(PqcGuardError::LicenseError(format!(
            "Unsupported license payload schema version {}",
            payload.v
        )));
    }

    let watermark_line = match &payload.org {
        Some(org) if !org.trim().is_empty() => format!(
            "Licensed to: {} ({}) | Tier: {:?} | ID: {}",
            org.trim(),
            payload.holder,
            payload.tier,
            payload.id
        ),
        _ => format!(
            "Licensed to: {} | Tier: {:?} | ID: {}",
            payload.holder, payload.tier, payload.id
        ),
    };

    Ok(VerifiedLicense {
        valid: true,
        tier: payload.tier,
        seats: payload.seats,
        id: payload.id,
        holder: payload.holder,
        org: payload.org,
        iat: payload.iat,
        watermark_line,
    })
}

/// Sign a license payload with a 32-byte hex-encoded Ed25519 private seed (used by CLI dev tooling & tests).
pub fn sign_license_with_privkey_hex(
    payload: &LicensePayload,
    privkey_hex: &str,
) -> Result<String, PqcGuardError> {
    let priv_bytes = hex::decode(privkey_hex.trim())
        .map_err(|e| PqcGuardError::LicenseError(format!("Invalid private key hex: {e}")))?;
    let seed: [u8; 32] = priv_bytes
        .try_into()
        .map_err(|_| PqcGuardError::LicenseError("Private key seed must be 32 bytes".into()))?;
    let signing_key = SigningKey::from_bytes(&seed);

    let json_bytes = serde_json::to_vec(payload)
        .map_err(|e| PqcGuardError::LicenseError(format!("Serialization error: {e}")))?;
    let payload_b64 = URL_SAFE_NO_PAD.encode(&json_bytes);
    let signing_input = format!("{LICENSE_PREFIX}.{payload_b64}");
    let sig = signing_key.sign(signing_input.as_bytes());
    let sig_b64 = URL_SAFE_NO_PAD.encode(sig.to_bytes());
    Ok(format!("{signing_input}.{sig_b64}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_sign_verify_and_reject_tamper() {
        let seed_hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
        let seed_bytes: [u8; 32] = hex::decode(seed_hex).unwrap().try_into().unwrap();
        let pub_hex = hex::encode(SigningKey::from_bytes(&seed_bytes).verifying_key().to_bytes());

        let payload = LicensePayload {
            v: 1,
            tier: LicenseTier::Pro,
            seats: 1,
            id: "PG-2026-8F4A9C".into(),
            holder: "alice@example.com".into(),
            iat: 1796428800,
            org: None,
        };
        let token = sign_license_with_privkey_hex(&payload, seed_hex).unwrap();
        let verified = verify_license_with_pubkey_hex(&token, &pub_hex).unwrap();
        assert!(verified.valid);
        assert_eq!(verified.tier, LicenseTier::Pro);
        assert!(verified.watermark_line.contains("alice@example.com"));

        // Tamper with one char in payload -> must fail verification
        let mut tampered = token.clone().into_bytes();
        let idx = 10;
        tampered[idx] = if tampered[idx] == b'A' { b'B' } else { b'A' };
        let tampered_str = String::from_utf8(tampered).unwrap();
        assert!(verify_license_with_pubkey_hex(&tampered_str, &pub_hex).is_err());
    }
}
