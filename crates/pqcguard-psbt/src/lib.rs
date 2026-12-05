pub mod bip32;
pub mod descriptor;
pub mod psbt;

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use bitcoin::bip32::{ChildNumber, Xpub};
    use bitcoin::key::Secp256k1;
    use bitcoin::psbt::Psbt;
    use bitcoin::{Address, CompressedPublicKey, Network};

    use crate::bip32::{ScriptTemplate, WatchOnlyXpub};
    use crate::descriptor::derive_and_audit_watch_only;
    use crate::psbt::{
        address_to_script_pubkey, build_migration_psbt, compute_btc_txid_display,
        PsbtMigrationRequest, UtxoInputSpec,
    };

    // Official BIP-84 test vector account zpub (m/84'/0'/0' from "abandon ... about")
    const BIP84_ZPUB: &str = "zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs";
    // Official BIP-32 test vector 1 master xpub
    const BIP32_XPUB: &str = "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8";

    #[test]
    fn bip84_derivation_matches_official_vector_exactly() {
        let report = derive_and_audit_watch_only(BIP84_ZPUB, 2, 1).unwrap();
        assert_eq!(report.entries.len(), 3);
        // Official BIP-84 vectors:
        assert_eq!(report.entries[0].address, "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu");
        assert_eq!(report.entries[1].address, "bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g");
        assert_eq!(report.entries[2].address, "bc1q8c6fshw2dlwun7ekn9qwf37cu2rn755upcp6el");
    }

    #[test]
    fn bip86_taproot_derivation_matches_rust_bitcoin_reference() {
        let secp = Secp256k1::verification_only();
        let ref_xpub = Xpub::from_str(BIP32_XPUB).unwrap();
        let ref_child = ref_xpub
            .derive_pub(&secp, &[ChildNumber::from_normal_idx(0).unwrap(), ChildNumber::from_normal_idx(0).unwrap()])
            .unwrap();
        let ref_xonly = ref_child.public_key.x_only_public_key().0;
        let ref_tr_addr = Address::p2tr(&secp, ref_xonly, None, Network::Bitcoin).to_string();

        let desc = format!("tr([73c5da0a/86'/0'/0']{BIP32_XPUB}/0/*)");
        let report = derive_and_audit_watch_only(&desc, 1, 0).unwrap();
        assert_eq!(report.entries[0].address, ref_tr_addr);
        assert!(report.entries[0].pubkey_exposed_static);

        // Also cross-check P2WPKH against rust-bitcoin
        let cpk = CompressedPublicKey(ref_child.public_key);
        let ref_wpkh = Address::p2wpkh(&cpk, Network::Bitcoin).to_string();
        let ours = WatchOnlyXpub::parse(BIP32_XPUB)
            .unwrap()
            .derive_path(&[0, 0])
            .unwrap()
            .encode_address(ScriptTemplate::P2wpkh)
            .unwrap();
        assert_eq!(ours, ref_wpkh);
    }

    fn make_synthetic_prev_tx(out_script: &[u8], amount_sats: u64) -> (String, String) {
        let mut tx = Vec::new();
        tx.extend_from_slice(&2u32.to_le_bytes()); // version
        tx.push(0x01); // 1 input
        tx.extend_from_slice(&[0xABu8; 32]); // dummy prevout txid
        tx.extend_from_slice(&0u32.to_le_bytes()); // vout 0
        tx.push(0x00); // empty scriptSig
        tx.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // seq
        tx.push(0x01); // 1 output
        tx.extend_from_slice(&amount_sats.to_le_bytes());
        tx.push(out_script.len() as u8);
        tx.extend_from_slice(out_script);
        tx.extend_from_slice(&0u32.to_le_bytes()); // locktime
        let txid = compute_btc_txid_display(&tx).unwrap();
        (txid, hex::encode(tx))
    }

    #[test]
    fn generated_psbt_deserializes_cleanly_in_rust_bitcoin_and_enforces_non_witness_utxo() {
        let p2tr_addr = "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr";
        let dest_wpkh = "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu";
        let spk = address_to_script_pubkey(p2tr_addr).unwrap();
        let (txid, prev_tx_hex) = make_synthetic_prev_tx(&spk, 100_000);

        // 1. Default strict mode rejects missing prev_tx_hex
        let strict_err = build_migration_psbt(&PsbtMigrationRequest {
            utxos: vec![UtxoInputSpec {
                txid: txid.clone(),
                vout: 0,
                amount_sats: 100_000,
                address: p2tr_addr.into(),
                script_pubkey_hex: None,
                prev_tx_hex: None,
                master_fingerprint_hex: None,
                derivation_path: None,
                pubkey_hex: None,
                is_reused_address: false,
            }],
            destination_address: dest_wpkh.into(),
            fee_rate_sat_vb: 10,
            exposed_only: true,
            allow_witness_only: false,
        });
        assert!(strict_err.is_err());

        // 2. With valid prev_tx_hex, builds BIP-174 PSBT that rust-bitcoin deserializes with 0 errors
        let built = build_migration_psbt(&PsbtMigrationRequest {
            utxos: vec![UtxoInputSpec {
                txid: txid.clone(),
                vout: 0,
                amount_sats: 100_000,
                address: p2tr_addr.into(),
                script_pubkey_hex: None,
                prev_tx_hex: Some(prev_tx_hex),
                master_fingerprint_hex: Some("73c5da0a".into()),
                derivation_path: Some("m/86'/0'/0'/0/0".into()),
                pubkey_hex: Some("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798".into()),
                is_reused_address: false,
            }],
            destination_address: dest_wpkh.into(),
            fee_rate_sat_vb: 10,
            exposed_only: true,
            allow_witness_only: false,
        })
        .unwrap();

        assert!(built.has_all_non_witness_utxo);
        assert_eq!(built.selected_inputs, 1);
        assert_eq!(built.output_sats + built.fee_sats, 100_000);

        // Cross-verify binary PSBT in independent `rust-bitcoin` library!
        let psbt_bytes = hex::decode(&built.psbt_hex).unwrap();
        let parsed = Psbt::deserialize(&psbt_bytes).expect("rust-bitcoin must parse our BIP-174 PSBT");
        assert_eq!(parsed.unsigned_tx.input.len(), 1);
        assert_eq!(parsed.unsigned_tx.output.len(), 1);
        assert_eq!(parsed.unsigned_tx.output[0].value.to_sat(), built.output_sats);
        assert!(parsed.inputs[0].non_witness_utxo.is_some());
        assert!(parsed.inputs[0].witness_utxo.is_some());
        assert_eq!(parsed.inputs[0].bip32_derivation.len(), 1);

        // 3. Rejects migrating into a Taproot P2TR destination
        let bad_dest = build_migration_psbt(&PsbtMigrationRequest {
            utxos: vec![UtxoInputSpec {
                txid,
                vout: 0,
                amount_sats: 100_000,
                address: p2tr_addr.into(),
                script_pubkey_hex: None,
                prev_tx_hex: None,
                master_fingerprint_hex: None,
                derivation_path: None,
                pubkey_hex: None,
                is_reused_address: false,
            }],
            destination_address: "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0".into(),
            fee_rate_sat_vb: 10,
            exposed_only: true,
            allow_witness_only: true,
        });
        assert!(bad_dest.is_err());
    }
}
