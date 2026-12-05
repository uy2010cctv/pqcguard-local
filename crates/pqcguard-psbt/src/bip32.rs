use bech32::{Fe32, Hrp};
use hmac::{Hmac, Mac};
use k256::elliptic_curve::{Curve, Group};
use k256::elliptic_curve::ops::Reduce;
use k256::elliptic_curve::point::AffineCoordinates;
use k256::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
use k256::{AffinePoint, EncodedPoint, ProjectivePoint, Scalar, U256};
use ripemd::Ripemd160;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};

use pqcguard_core::secret_guard::enforce_secret_guard;
use pqcguard_core::types::PqcGuardError;

type HmacSha512 = Hmac<Sha512>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BtcNetwork {
    Mainnet,
    Testnet,
    Regtest,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScriptTemplate {
    P2pkh,
    P2shP2wpkh,
    P2wpkh,
    P2tr,
}

#[derive(Debug, Clone)]
pub struct WatchOnlyXpub {
    pub network: BtcNetwork,
    pub default_template: ScriptTemplate,
    pub depth: u8,
    pub parent_fingerprint: [u8; 4],
    pub child_number: u32,
    pub chain_code: [u8; 32],
    pub pubkey_bytes: [u8; 33],
}

impl WatchOnlyXpub {
    /// Parse a watch-only extended public key (`xpub`, `ypub`, `zpub`, `tpub`, `upub`, `vpub`).
    /// Never accepts extended private keys (`xprv`, etc.).
    pub fn parse(encoded: &str) -> Result<Self, PqcGuardError> {
        enforce_secret_guard(encoded, false)?;
        let trimmed = encoded.trim();
        let raw = bs58::decode(trimmed)
            .with_check(None)
            .into_vec()
            .map_err(|e| PqcGuardError::ParseError(format!("Invalid Base58Check extended public key: {e}")))?;
        if raw.len() != 78 {
            return Err(PqcGuardError::ParseError(format!(
                "Invalid extended key byte length {} (expected 78)",
                raw.len()
            )));
        }

        let version = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let (network, default_template) = match version {
            0x0488_B21E => (BtcNetwork::Mainnet, ScriptTemplate::P2pkh),     // xpub
            0x049D_7CB2 => (BtcNetwork::Mainnet, ScriptTemplate::P2shP2wpkh), // ypub
            0x04B2_4746 => (BtcNetwork::Mainnet, ScriptTemplate::P2wpkh),    // zpub
            0x0435_87CF => (BtcNetwork::Testnet, ScriptTemplate::P2pkh),     // tpub
            0x044A_5262 => (BtcNetwork::Testnet, ScriptTemplate::P2shP2wpkh), // upub
            0x045F_1CF6 => (BtcNetwork::Testnet, ScriptTemplate::P2wpkh),    // vpub
            0x0488_ADE4 | 0x049D_7878 | 0x04B2_430C | 0x0435_8394 => {
                return Err(PqcGuardError::SecretDetected {
                    secret_kind: "EXTENDED_PRIVATE_KEY".into(),
                    detail: "Extended private key version bytes rejected by watch-only parser.".into(),
                    platform_boundary_note: pqcguard_core::secret_guard::PLATFORM_BOUNDARY_NOTE.into(),
                });
            }
            other => {
                return Err(PqcGuardError::ParseError(format!(
                    "Unsupported extended public key version 0x{other:08x}"
                )));
            }
        };

        let depth = raw[4];
        let mut parent_fingerprint = [0u8; 4];
        parent_fingerprint.copy_from_slice(&raw[5..9]);
        let child_number = u32::from_be_bytes([raw[9], raw[10], raw[11], raw[12]]);
        let mut chain_code = [0u8; 32];
        chain_code.copy_from_slice(&raw[13..45]);
        let mut pubkey_bytes = [0u8; 33];
        pubkey_bytes.copy_from_slice(&raw[45..78]);

        // Validate point lies on secp256k1
        decode_secp_point(&pubkey_bytes)?;

        Ok(Self {
            network,
            default_template,
            depth,
            parent_fingerprint,
            child_number,
            chain_code,
            pubkey_bytes,
        })
    }

    /// BIP-32 non-hardened public child derivation (`CKDpub`).
    pub fn derive_child(&self, index: u32) -> Result<Self, PqcGuardError> {
        if index >= 0x8000_0000 {
            return Err(PqcGuardError::InvalidInput(
                "Hardened derivation is impossible from a watch-only public key".into(),
            ));
        }

        let mut mac = HmacSha512::new_from_slice(&self.chain_code)
            .map_err(|_| PqcGuardError::ParseError("Invalid chain code length".into()))?;
        mac.update(&self.pubkey_bytes);
        mac.update(&index.to_be_bytes());
        let il_ir = mac.finalize().into_bytes();

        let il: [u8; 32] = il_ir[0..32].try_into().unwrap();
        let mut ir = [0u8; 32];
        ir.copy_from_slice(&il_ir[32..64]);

        let tweak_u256 = U256::from_be_slice(&il);
        let scalar = <Scalar as Reduce<U256>>::reduce_bytes(&il.into());
        // Verify scalar != 0 and il < curve order n
        if bool::from(scalar.is_zero()) || tweak_u256 >= k256::Secp256k1::ORDER {
            return Err(PqcGuardError::ParseError(
                "Derived BIP-32 scalar out of secp256k1 range".into(),
            ));
        }

        let parent_pt = decode_secp_point(&self.pubkey_bytes)?;
        let child_pt = ProjectivePoint::GENERATOR * scalar + parent_pt;
        if bool::from(child_pt.is_identity()) {
            return Err(PqcGuardError::ParseError(
                "Derived BIP-32 child point is infinity".into(),
            ));
        }
        let child_affine = child_pt.to_affine();
        let encoded = child_affine.to_encoded_point(true);
        let mut child_pk = [0u8; 33];
        child_pk.copy_from_slice(encoded.as_bytes());

        let fp = hash160(&self.pubkey_bytes);
        Ok(Self {
            network: self.network,
            default_template: self.default_template,
            depth: self.depth.saturating_add(1),
            parent_fingerprint: [fp[0], fp[1], fp[2], fp[3]],
            child_number: index,
            chain_code: ir,
            pubkey_bytes: child_pk,
        })
    }

    pub fn derive_path(&self, indices: &[u32]) -> Result<Self, PqcGuardError> {
        let mut cur = self.clone();
        for &idx in indices {
            cur = cur.derive_child(idx)?;
        }
        Ok(cur)
    }

    pub fn fingerprint(&self) -> [u8; 4] {
        let h = hash160(&self.pubkey_bytes);
        [h[0], h[1], h[2], h[3]]
    }

    pub fn encode_address(&self, template: ScriptTemplate) -> Result<String, PqcGuardError> {
        pubkey_to_address(&self.pubkey_bytes, template, self.network)
    }
}

pub fn decode_secp_point(compressed_33: &[u8; 33]) -> Result<ProjectivePoint, PqcGuardError> {
    let ep = EncodedPoint::from_bytes(compressed_33)
        .map_err(|_| PqcGuardError::ParseError("Invalid SEC1 compressed public key".into()))?;
    let opt = AffinePoint::from_encoded_point(&ep);
    if bool::from(opt.is_some()) {
        Ok(ProjectivePoint::from(opt.unwrap()))
    } else {
        Err(PqcGuardError::ParseError(
            "Public key point is not on secp256k1".into(),
        ))
    }
}

pub fn hash160(data: &[u8]) -> [u8; 20] {
    let sha = Sha256::digest(data);
    let rip = Ripemd160::digest(sha);
    let mut out = [0u8; 20];
    out.copy_from_slice(&rip);
    out
}

/// BIP-341 Taproot key-path tweak (no script tree): Q = P_even + tagged_hash("TapTweak", P_x) * G.
pub fn taproot_tweaked_xonly(compressed_33: &[u8; 33]) -> Result<[u8; 32], PqcGuardError> {
    let pt = decode_secp_point(compressed_33)?;
    let affine = pt.to_affine();
    // Lift to even Y per BIP-340/341
    let p_even = if bool::from(affine.y_is_odd()) {
        -pt
    } else {
        pt
    };
    let p_x_bytes: [u8; 32] = p_even.to_affine().x().into();

    let tag_hash = Sha256::digest(b"TapTweak");
    let mut hasher = Sha256::new();
    hasher.update(tag_hash);
    hasher.update(tag_hash);
    hasher.update(p_x_bytes);
    let tweak_bytes: [u8; 32] = hasher.finalize().into();

    let tweak_u256 = U256::from_be_slice(&tweak_bytes);
    if tweak_u256 >= k256::Secp256k1::ORDER {
        return Err(PqcGuardError::ParseError("TapTweak scalar out of range".into()));
    }
    let tweak_scalar = <Scalar as Reduce<U256>>::reduce_bytes(&tweak_bytes.into());
    let q = p_even + ProjectivePoint::GENERATOR * tweak_scalar;
    if bool::from(q.is_identity()) {
        return Err(PqcGuardError::ParseError("Taproot tweaked point is infinity".into()));
    }
    let q_x: [u8; 32] = q.to_affine().x().into();
    Ok(q_x)
}

pub fn pubkey_to_address(
    compressed_33: &[u8; 33],
    template: ScriptTemplate,
    network: BtcNetwork,
) -> Result<String, PqcGuardError> {
    let hrp_str = match network {
        BtcNetwork::Mainnet => "bc",
        BtcNetwork::Testnet => "tb",
        BtcNetwork::Regtest => "bcrt",
    };
    let hrp = Hrp::parse(hrp_str).map_err(|e| PqcGuardError::ParseError(e.to_string()))?;

    match template {
        ScriptTemplate::P2pkh => {
            let ver = if network == BtcNetwork::Mainnet { 0x00u8 } else { 0x6Fu8 };
            let mut payload = Vec::with_capacity(21);
            payload.push(ver);
            payload.extend_from_slice(&hash160(compressed_33));
            Ok(bs58::encode(payload).with_check().into_string())
        }
        ScriptTemplate::P2shP2wpkh => {
            let mut redeem = Vec::with_capacity(22);
            redeem.push(0x00);
            redeem.push(0x14);
            redeem.extend_from_slice(&hash160(compressed_33));
            let ver = if network == BtcNetwork::Mainnet { 0x05u8 } else { 0xC4u8 };
            let mut payload = Vec::with_capacity(21);
            payload.push(ver);
            payload.extend_from_slice(&hash160(&redeem));
            Ok(bs58::encode(payload).with_check().into_string())
        }
        ScriptTemplate::P2wpkh => {
            let prog = hash160(compressed_33);
            bech32::segwit::encode(hrp, Fe32::Q, &prog)
                .map_err(|e| PqcGuardError::ParseError(format!("Bech32 P2WPKH encode failed: {e}")))
        }
        ScriptTemplate::P2tr => {
            let q_x = taproot_tweaked_xonly(compressed_33)?;
            bech32::segwit::encode(hrp, Fe32::P, &q_x)
                .map_err(|e| PqcGuardError::ParseError(format!("Bech32m P2TR encode failed: {e}")))
        }
    }
}
