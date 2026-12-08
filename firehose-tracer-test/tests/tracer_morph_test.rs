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
