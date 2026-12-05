use pqcguard_psbt::descriptor::derive_and_audit_watch_only;
use pqcguard_psbt::psbt::{
    address_to_script_pubkey, build_migration_psbt, compute_btc_txid_display,
    PsbtMigrationRequest, UtxoInputSpec,
};

fn make_prev_tx(spk: &[u8], sats: u64) -> (String, String) {
    let mut tx = Vec::new();
    tx.extend_from_slice(&2u32.to_le_bytes());
    tx.push(0x01);
    tx.extend_from_slice(&[0x55u8; 32]);
    tx.extend_from_slice(&0u32.to_le_bytes());
    tx.push(0x00);
    tx.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    tx.push(0x01);
    tx.extend_from_slice(&sats.to_le_bytes());
    tx.push(spk.len() as u8);
    tx.extend_from_slice(spk);
    tx.extend_from_slice(&0u32.to_le_bytes());
    (compute_btc_txid_display(&tx).unwrap(), hex::encode(tx))
}

#[test]
fn legacy_p2pkh_always_requires_prev_tx_even_when_allow_witness_only_true() {
    let p2pkh = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa";
    let err = build_migration_psbt(&PsbtMigrationRequest {
        utxos: vec![UtxoInputSpec {
            txid: "11".repeat(32),
            vout: 0,
            amount_sats: 100_000,
            address: p2pkh.into(),
            script_pubkey_hex: None,
            prev_tx_hex: None,
            master_fingerprint_hex: None,
            derivation_path: None,
            pubkey_hex: None,
            is_reused_address: true,
        }],
        destination_address: "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu".into(),
        fee_rate_sat_vb: 5,
        exposed_only: true,
        allow_witness_only: true,
    });
    assert!(err.is_err());
    assert!(err.unwrap_err().to_string().contains("Legacy"));
}

#[test]
fn skips_safe_unspent_p2wpkh_and_filters_dust_utxos() {
    let p2tr = "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr";
    let safe_wpkh = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
    let dest_p2wsh = "bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3";
    let spk = address_to_script_pubkey(p2tr).unwrap();
    let (txid_big, raw_big) = make_prev_tx(&spk, 250_000);
    let (txid_dust, raw_dust) = make_prev_tx(&spk, 400); // dust at 20 sat/vB (58*20 = 1160)

    let out = build_migration_psbt(&PsbtMigrationRequest {
        utxos: vec![
            UtxoInputSpec {
                txid: txid_big,
                vout: 0,
                amount_sats: 250_000,
                address: p2tr.into(),
                script_pubkey_hex: None,
                prev_tx_hex: Some(raw_big),
                master_fingerprint_hex: None,
                derivation_path: None,
                pubkey_hex: None,
                is_reused_address: false,
            },
            UtxoInputSpec {
                txid: txid_dust,
                vout: 0,
                amount_sats: 400,
                address: p2tr.into(),
                script_pubkey_hex: None,
                prev_tx_hex: Some(raw_dust),
                master_fingerprint_hex: None,
                derivation_path: None,
                pubkey_hex: None,
                is_reused_address: false,
            },
            UtxoInputSpec {
                txid: "22".repeat(32),
                vout: 1,
                amount_sats: 500_000,
                address: safe_wpkh.into(),
                script_pubkey_hex: None,
                prev_tx_hex: None,
                master_fingerprint_hex: None,
                derivation_path: None,
                pubkey_hex: None,
                is_reused_address: false,
            },
        ],
        destination_address: dest_p2wsh.into(),
        fee_rate_sat_vb: 20,
        exposed_only: true,
        allow_witness_only: false,
    })
    .unwrap();

    assert_eq!(out.selected_inputs, 1);
    assert_eq!(out.skipped_safe_inputs, 1);
    assert_eq!(out.skipped_dust_inputs, 1);
    assert!(out.has_all_non_witness_utxo);
}

#[test]
fn rejects_self_reusing_destination_and_bad_prev_tx_hash() {
    let p2wpkh = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
    let err_self = build_migration_psbt(&PsbtMigrationRequest {
        utxos: vec![UtxoInputSpec {
            txid: "33".repeat(32),
            vout: 0,
            amount_sats: 100_000,
            address: p2wpkh.into(),
            script_pubkey_hex: None,
            prev_tx_hex: None,
            master_fingerprint_hex: None,
            derivation_path: None,
            pubkey_hex: None,
            is_reused_address: true,
        }],
        destination_address: p2wpkh.into(),
        fee_rate_sat_vb: 10,
        exposed_only: true,
        allow_witness_only: true,
    });
    assert!(err_self.is_err());

    let p2tr = "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr";
    let spk = address_to_script_pubkey(p2tr).unwrap();
    let (_real_txid, raw_tx) = make_prev_tx(&spk, 100_000);
    let err_mismatch = build_migration_psbt(&PsbtMigrationRequest {
        utxos: vec![UtxoInputSpec {
            txid: "44".repeat(32), // wrong txid for raw_tx!
            vout: 0,
            amount_sats: 100_000,
            address: p2tr.into(),
            script_pubkey_hex: None,
            prev_tx_hex: Some(raw_tx),
            master_fingerprint_hex: None,
            derivation_path: None,
            pubkey_hex: None,
            is_reused_address: false,
        }],
        destination_address: "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu".into(),
        fee_rate_sat_vb: 10,
        exposed_only: true,
        allow_witness_only: false,
    });
    assert!(err_mismatch.is_err());
    assert!(err_mismatch.unwrap_err().to_string().contains("mismatch"));
}

#[test]
fn rejects_xprv_in_watch_only_descriptor() {
    let xprv = "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi";
    assert!(derive_and_audit_watch_only(xprv, 5, 2).is_err());
}
