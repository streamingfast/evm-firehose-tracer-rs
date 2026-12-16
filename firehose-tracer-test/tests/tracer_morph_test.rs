//! Morph transaction types and header/receipt field wiring tests.

use alloy_primitives::{Bytes, B256, U256};
use firehose_tracer::pb::sf::ethereum::r#type::v2 as pbeth;
use firehose_tracer::types::{
    BlockData, BlockEvent, ReceiptData, TransactionPlacement, TxEvent, TxType,
};
use firehose_tracer_test::{
    alice_addr, bob_addr, hash32, miner_addr, success_receipt, BlockInvariants, TracerTester,
};

fn pb_u256(value: u64) -> Option<pbeth::BigInt> {
    if value == 0 {
        None
    } else {
        Some(pbeth::BigInt {
            bytes: U256::from(value).to_be_bytes_trimmed_vec(),
        })
    }
}

#[test]
fn morph_header_next_l1_msg_index_and_tx_types() {
    let mut block_event = BlockEvent::new(BlockData {
        number: 42,
        hash: hash32(42),
        parent_hash: hash32(41),
        coinbase: miner_addr(),
        gas_limit: 30_000_000,
        time: 1_704_067_200,
        base_fee: Some(U256::from(1_000_000u64)),
        morph_next_l1_msg_index: Some(7),
        ..Default::default()
    });
    block_event.finalized = None;

    let l1_msg = TxEvent {
        tx_type: TxType::MorphL1Message,
        hash: hash32(0x7e),
        from: alice_addr(),
        to: Some(bob_addr()),
        gas: 100_000,
        gas_price: U256::ZERO,
        nonce: 0,
        index: 0,
        morph_l1_message_trx_input: Some(pbeth::MorphL1MessageTrxInput { queue_index: 6 }),
        ..Default::default()
    };

    let morph_tx = TxEvent {
        tx_type: TxType::Morph,
        hash: hash32(0x7f),
        from: alice_addr(),
        to: Some(bob_addr()),
        gas: 50_000,
        max_fee_per_gas: Some(U256::from(2_000_000u64)),
        max_priority_fee_per_gas: Some(U256::from(500_000u64)),
        nonce: 1,
        index: 1,
        morph_trx_input: Some(pbeth::MorphTrxInput {
            version: 1,
            fee_token_id: 0,
            fee_limit: None,
            reference: vec![0xab; 32],
            memo: b"morph-memo".to_vec(),
        }),
        ..Default::default()
    };

    let mut morph_receipt = ReceiptData::new(1, 21_000, 1, 42_000);
    morph_receipt.morph_trx_output = Some(pbeth::MorphTrxOutput {
        l1_fee: pb_u256(12_345),
        fee_rate: pb_u256(1_000_000_000),
        token_scale: pb_u256(1_000_000),
        main_call_index: 1,
        ..Default::default()
    });

    let mut tester = TracerTester::new();
    tester.tracer.on_block_start(block_event);
    tester
        .start_trx(l1_msg)
        .nonce_change(alice_addr(), 0, 1)
        .start_call(alice_addr(), bob_addr(), U256::ZERO, 100_000, vec![])
        .end_call(vec![], 21_000)
        .end_trx(Some(success_receipt(21_000)), None)
        .start_trx(morph_tx)
        .nonce_change(alice_addr(), 1, 2)
        .start_call(alice_addr(), bob_addr(), U256::ZERO, 50_000, vec![])
        .end_call(vec![], 21_000)
        .end_trx(Some(morph_receipt), None)
        .end_block(None)
        .validate(|block| {
            BlockInvariants::assert(block).expect("block invariants hold");

            let header = block.header.as_ref().expect("header");
            assert_eq!(header.morph_next_l1_msg_index, Some(7));

            assert_eq!(block.transaction_traces.len(), 2);

            let l1_trace = &block.transaction_traces[0];
            assert_eq!(
                l1_trace.r#type,
                pbeth::transaction_trace::Type::TrxTypeMorphL1Message as i32
            );
            assert_eq!(l1_trace.nonce, 0);
            assert!(
                l1_trace.gas_price.is_none(),
                "zero gas price on L1 message is omitted"
            );
            assert_eq!(
                l1_trace
                    .morph_l1_message_trx_input
                    .as_ref()
                    .map(|i| i.queue_index),
                Some(6)
            );
            assert!(l1_trace.morph_trx_input.is_none());
            assert!(l1_trace
                .receipt
                .as_ref()
                .and_then(|r| r.morph_trx_output.as_ref())
                .is_none());

            let morph_trace = &block.transaction_traces[1];
            assert_eq!(
                morph_trace.r#type,
                pbeth::transaction_trace::Type::TrxTypeMorph as i32
            );
            // effective gas price = min(max_fee=2_000_000, base_fee=1_000_000 + tip=500_000)
            assert_eq!(morph_trace.gas_price, pb_u256(1_500_000));
            let input = morph_trace
                .morph_trx_input
                .as_ref()
                .expect("morph_trx_input");
            assert_eq!(input.version, 1);
            assert_eq!(input.fee_token_id, 0);
            assert_eq!(input.reference, vec![0xab; 32]);
            assert_eq!(input.memo, b"morph-memo");

            let output = morph_trace
                .receipt
                .as_ref()
                .and_then(|r| r.morph_trx_output.as_ref())
                .expect("morph_trx_output");
            assert_eq!(output.l1_fee, pb_u256(12_345));
            assert_eq!(output.fee_rate, pb_u256(1_000_000_000));
            assert_eq!(output.token_scale, pb_u256(1_000_000));
            assert_eq!(output.main_call_index, 1);
            assert_eq!(output.fee_deduction_call_index, 0);
            assert_eq!(output.fee_refund_call_index, 0);
        });
}

#[test]
fn morph_detached_transaction_preserves_morph_fields() {
    let block_event = BlockEvent::new(BlockData {
        number: 10,
        hash: hash32(10),
        parent_hash: hash32(9),
        coinbase: miner_addr(),
        gas_limit: 30_000_000,
        time: 1_704_067_200,
        base_fee: Some(U256::from(1_000_000u64)),
        morph_next_l1_msg_index: Some(3),
        ..Default::default()
    });

    let mut tester = TracerTester::new();
    tester.tracer.on_block_start(block_event.clone());

    let mut detached = tester.tracer.detached();
    detached.on_block_start(block_event);
    detached.on_tx_start(
        TxEvent {
            tx_type: TxType::Morph,
            hash: hash32(0x99),
            from: alice_addr(),
            to: Some(bob_addr()),
            gas: 30_000,
            max_fee_per_gas: Some(U256::from(2_000_000u64)),
            max_priority_fee_per_gas: Some(U256::from(100_000u64)),
            nonce: 0,
            index: 0,
            input: Bytes::new(),
            morph_trx_input: Some(pbeth::MorphTrxInput {
                version: 2,
                fee_token_id: 0,
                fee_limit: None,
                reference: B256::repeat_byte(0x11).to_vec(),
                memo: vec![],
            }),
            ..Default::default()
        },
        None,
    );
    detached.on_call_enter(0, 0xf1, alice_addr(), bob_addr(), &[], 30_000, U256::ZERO);
    detached.on_call_exit(0, &[], 21_000, None, false);

    let mut receipt = ReceiptData::new(0, 21_000, 1, 21_000);
    receipt.morph_trx_output = Some(pbeth::MorphTrxOutput {
        l1_fee: pb_u256(5_000),
        fee_rate: None,
        token_scale: None,
        ..Default::default()
    });
    let trace = detached.on_tx_end_detached(Some(&receipt), None);

    tester.tracer.attach_transaction(
        trace,
        TransactionPlacement {
            index: 0,
            cumulative_gas_used: 21_000,
            log_index_start: 0,
        },
    );
    tester.tracer.on_block_end(None);

    tester.validate(|block| {
        BlockInvariants::assert(block).expect("block invariants hold");
        assert_eq!(
            block
                .header
                .as_ref()
                .and_then(|h| h.morph_next_l1_msg_index),
            Some(3)
        );
        let trx = &block.transaction_traces[0];
        assert_eq!(
            trx.r#type,
            pbeth::transaction_trace::Type::TrxTypeMorph as i32
        );
        assert_eq!(trx.morph_trx_input.as_ref().map(|i| i.version), Some(2));
        assert_eq!(
            trx.receipt
                .as_ref()
                .and_then(|r| r.morph_trx_output.as_ref())
                .and_then(|o| o.l1_fee.clone()),
            pb_u256(5_000)
        );
    });
}

#[test]
fn morph_token_fee_wrapped_root_keeps_fee_transfers_on_main_call_revert_and_reth_oog() {
    use alloy_primitives::{keccak256, Address};
    use firehose_tracer::types::LogData;

    let token_addr = Address::repeat_byte(0x22);
    let deployed_addr = Address::repeat_byte(0xdd);
    let transfer_topic = hash32(0xef);

    let block_event = BlockEvent::new(BlockData {
        number: 50,
        hash: hash32(50),
        parent_hash: hash32(49),
        coinbase: Address::ZERO,
        gas_limit: 30_000_000,
        time: 1_704_067_200,
        base_fee: Some(U256::from(1_000_000u64)),
        morph_next_l1_msg_index: Some(0),
        ..Default::default()
    });

    let mut tester = TracerTester::new_reth();
    tester.tracer.on_block_start(block_event);

    // Tx 0: Call-mode fee deduction (call#2) + reverted main call (call#3) + slot-mode fee refund
    // (call#4) under synthetic wrapper root (call#1).
    tester.tracer.on_tx_start(
        TxEvent {
            tx_type: TxType::Morph,
            hash: hash32(0xa1),
            from: alice_addr(),
            to: Some(bob_addr()),
            gas: 100_000,
            max_fee_per_gas: Some(U256::from(2_000_000u64)),
            max_priority_fee_per_gas: Some(U256::from(500_000u64)),
            nonce: 3,
            index: 0,
            morph_trx_input: Some(pbeth::MorphTrxInput {
                version: 1,
                fee_token_id: 1,
                fee_limit: pb_u256(1_000_000),
                ..Default::default()
            }),
            ..Default::default()
        },
        None,
    );
    // call#1: synthetic wrapper root (depth 0, executed_code = false, never reverted)
    tester.tracer.on_call_enter(
        0,
        0xf1,
        alice_addr(),
        bob_addr(),
        &[0xca, 0xfe],
        100_000,
        U256::ZERO,
    );
    tester.tracer.on_nonce_change(alice_addr(), 3, 4);

    // call#2: Call-mode fee deduction (depth 1) emitting a surviving Transfer log
    tester.tracer.on_call_enter(
        1,
        0xf1,
        alice_addr(),
        token_addr,
        &[0xa9, 0x05],
        50_000,
        U256::ZERO,
    );
    tester.tracer.on_opcode(0, 0xa3, 50_000, 375, &[], 1, None);
    tester
        .tracer
        .on_log(token_addr, &[transfer_topic], &[0x01], 0);
    tester.tracer.on_call_exit(1, &[0x01], 10_000, None, false);

    // call#3: Main call (depth 1) reverting with revert data and a reverted log
    tester.tracer.on_call_enter(
        1,
        0xf1,
        alice_addr(),
        bob_addr(),
        &[0xca, 0xfe],
        79_000,
        U256::ZERO,
    );
    assert_eq!(tester.tracer.active_call_index(), Some(3));
    tester.tracer.on_opcode(0, 0xfd, 79_000, 0, &[], 1, None);
    tester
        .tracer
        .on_log(bob_addr(), &[hash32(0xbb)], &[0xff], 1);
    let revert_err = std::io::Error::other("execution reverted");
    tester
        .tracer
        .on_call_exit(1, &[0xde, 0xad], 5_000, Some(&revert_err), true);

    // Simulate a reverted Call-Mode refund attempt with a nested proxy DELEGATECALL that is
    // discarded before a subsequent call, leaving indices contiguous.
    tester.tracer.on_call_enter(
        1,
        0xf1,
        miner_addr(),
        token_addr,
        &[0xa9, 0x05],
        50_000,
        U256::ZERO,
    );
    let failed_refund_idx = tester.tracer.active_call_index().expect("active call");
    assert_eq!(failed_refund_idx, 4);
    tester.tracer.on_call_enter(
        2,
        0xf4,
        token_addr,
        bob_addr(),
        &[0xa9, 0x05],
        45_000,
        U256::ZERO,
    );
    tester
        .tracer
        .on_call_exit(2, &[], 1_000, Some(&revert_err), true);
    tester
        .tracer
        .on_call_exit(1, &[], 2_000, Some(&revert_err), true);
    tester
        .tracer
        .discard_completed_calls_from(failed_refund_idx);
    assert_eq!(tester.tracer.active_call_index(), Some(1));

    // call#4: Slot-mode synthetic fee refund (depth 1, executed_code = false) with storage + keccak
    let mut preimage = [0u8; 64];
    preimage[12..32].copy_from_slice(alice_addr().as_slice());
    let slot_key = keccak256(preimage);
    tester
        .tracer
        .on_call_enter(1, 0xf1, miner_addr(), token_addr, &[], 0, U256::ZERO);
    tester.tracer.on_keccak_preimage(slot_key, &preimage);
    tester.tracer.on_storage_change(
        token_addr,
        slot_key,
        B256::from(U256::from(100u64).to_be_bytes::<32>()),
        B256::from(U256::from(150u64).to_be_bytes::<32>()),
    );
    tester.tracer.on_call_exit(1, &[], 0, None, false);

    // Close wrapper root (never failed)
    tester.tracer.on_call_exit(0, &[], 26_000, None, false);

    let mut receipt0 = ReceiptData::new(0, 26_000, 0, 26_000);
    receipt0.add_log(LogData::new(
        token_addr,
        vec![transfer_topic],
        Bytes::from_static(&[0x01]),
        0,
    ));
    receipt0.morph_trx_output = Some(pbeth::MorphTrxOutput {
        l1_fee: pb_u256(100),
        fee_rate: pb_u256(2_000_000),
        token_scale: pb_u256(1_000_000),
        fee_deduction_call_index: 2,
        main_call_index: 3,
        fee_refund_call_index: 4,
    });
    receipt0.wrapped_main_call_index = Some(3);
    tester.tracer.on_tx_end(Some(&receipt0), None);

    // Tx 1: Wrapped CREATE MorphTx where Reth reports receipt status=0 without call error (Step 4.5
    // reconciles call#2 as out-of-gas while keeping wrapper call#1 non-failed and patching trx.to).
    tester.tracer.on_tx_start(
        TxEvent {
            tx_type: TxType::Morph,
            hash: hash32(0xa2),
            from: alice_addr(),
            to: None,
            gas: 80_000,
            max_fee_per_gas: Some(U256::from(2_000_000u64)),
            max_priority_fee_per_gas: Some(U256::from(500_000u64)),
            nonce: 4,
            index: 1,
            morph_trx_input: Some(pbeth::MorphTrxInput {
                version: 1,
                fee_token_id: 1,
                ..Default::default()
            }),
            ..Default::default()
        },
        None,
    );
    tester.tracer.on_call_enter(
        0,
        0xf1,
        alice_addr(),
        Address::ZERO,
        &[0x60, 0x00],
        80_000,
        U256::ZERO,
    );
    tester.tracer.on_nonce_change(alice_addr(), 4, 5);
    tester.tracer.on_call_enter(
        1,
        0xf0,
        alice_addr(),
        deployed_addr,
        &[0x60, 0x00],
        27_000,
        U256::ZERO,
    );
    tester.tracer.on_call_exit(1, &[], 27_000, None, false);
    tester.tracer.on_call_exit(0, &[], 80_000, None, false);

    let mut receipt1 = ReceiptData::new(1, 80_000, 0, 106_000);
    receipt1.morph_trx_output = Some(pbeth::MorphTrxOutput {
        fee_rate: pb_u256(2_000_000),
        token_scale: pb_u256(1_000_000),
        main_call_index: 2,
        ..Default::default()
    });
    receipt1.wrapped_main_call_index = Some(2);
    tester.tracer.on_tx_end(Some(&receipt1), None);
    tester.tracer.on_block_end(None);

    tester.validate(|block| {
        BlockInvariants::assert(block)
            .expect("block invariants hold for wrapped Morph token-fee txs");

        let trx0 = &block.transaction_traces[0];
        assert_eq!(
            trx0.status,
            pbeth::TransactionTraceStatus::Reverted as i32,
            "status comes from main call revert"
        );
        assert_eq!(trx0.return_data, vec![0xde, 0xad]);
        assert!(!trx0.calls[0].status_failed && !trx0.calls[0].state_reverted);
        assert!(!trx0.calls[0].executed_code);
        assert!(
            !trx0.calls[1].state_reverted,
            "fee deduction survives main call revert"
        );
        assert!(trx0.calls[2].state_reverted, "main call is reverted");
        assert!(
            !trx0.calls[3].state_reverted,
            "fee refund survives main call revert"
        );
        assert!(!trx0.calls[3].executed_code);
        assert_eq!(
            trx0.calls[3]
                .keccak_preimages
                .get(&hex::encode(slot_key))
                .map(String::as_str),
            Some(hex::encode(preimage).as_str()),
            "slot-mode synthetic fee call carries keccak preimage"
        );

        let trx1 = &block.transaction_traces[1];
        assert_eq!(trx1.status, pbeth::TransactionTraceStatus::Failed as i32);
        assert_eq!(
            trx1.to,
            deployed_addr.as_slice(),
            "wrapped CREATE patches trx.to"
        );
        assert!(!trx1.calls[0].status_failed && !trx1.calls[0].state_reverted);
        assert!(trx1.calls[1].status_failed && trx1.calls[1].state_reverted);
        assert_eq!(trx1.calls[1].failure_reason, "out of gas");
    });
}

#[test]
fn morph_token_fee_wrapped_root_succeeds_without_fee_refund() {
    use alloy_primitives::Address;

    let token_addr = Address::repeat_byte(0x22);
    let mut tester = TracerTester::new_reth();
    tester.tracer.on_block_start(BlockEvent::new(BlockData {
        number: 51,
        hash: hash32(51),
        parent_hash: hash32(50),
        coinbase: Address::ZERO,
        gas_limit: 30_000_000,
        time: 1_704_067_200,
        base_fee: Some(U256::from(1_000_000u64)),
        morph_next_l1_msg_index: Some(0),
        ..Default::default()
    }));
    tester.tracer.on_tx_start(
        TxEvent {
            tx_type: TxType::Morph,
            hash: hash32(0xb1),
            from: alice_addr(),
            to: Some(bob_addr()),
            gas: 100_000,
            max_fee_per_gas: Some(U256::from(2_000_000u64)),
            max_priority_fee_per_gas: Some(U256::from(500_000u64)),
            nonce: 3,
            index: 0,
            morph_trx_input: Some(pbeth::MorphTrxInput {
                version: 1,
                fee_token_id: 1,
                ..Default::default()
            }),
            ..Default::default()
        },
        None,
    );
    // call#1 synthetic root, call#2 fee deduction, call#3 main; no fee refund (index 0).
    tester.tracer.on_call_enter(
        0,
        0xf1,
        alice_addr(),
        bob_addr(),
        &[0xca, 0xfe],
        100_000,
        U256::ZERO,
    );
    tester.tracer.on_nonce_change(alice_addr(), 3, 4);
    tester.tracer.on_call_enter(
        1,
        0xf1,
        alice_addr(),
        token_addr,
        &[0xa9, 0x05],
        50_000,
        U256::ZERO,
    );
    tester.tracer.on_call_exit(1, &[0x01], 10_000, None, false);
    tester.tracer.on_call_enter(
        1,
        0xf1,
        alice_addr(),
        bob_addr(),
        &[0xca, 0xfe],
        79_000,
        U256::ZERO,
    );
    tester
        .tracer
        .on_call_exit(1, &[0xbe, 0xef], 5_000, None, false);
    tester.tracer.on_call_exit(0, &[], 26_000, None, false);

    let mut receipt = ReceiptData::new(0, 26_000, 1, 26_000);
    receipt.morph_trx_output = Some(pbeth::MorphTrxOutput {
        fee_deduction_call_index: 2,
        main_call_index: 3,
        fee_refund_call_index: 0,
        ..Default::default()
    });
    receipt.wrapped_main_call_index = Some(3);
    tester.tracer.on_tx_end(Some(&receipt), None);
    tester.tracer.on_block_end(None);

    tester.validate(|block| {
        BlockInvariants::assert(block).expect("block invariants hold");
        let trx = &block.transaction_traces[0];
        assert_eq!(trx.status, pbeth::TransactionTraceStatus::Succeeded as i32);
        assert_eq!(
            trx.return_data,
            vec![0xbe, 0xef],
            "return data comes from the main call"
        );
        assert_eq!(trx.calls.len(), 3);
        assert!(trx
            .calls
            .iter()
            .all(|c| !c.state_reverted && !c.status_failed));
    });
}
