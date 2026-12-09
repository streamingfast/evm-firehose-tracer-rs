use alloy_primitives::{Address, Bloom, Bytes, B256, U256};
use base64_simd::STANDARD as B64_SIMD;
use firehose_tracer::config::{ChainClient, ChainConfig, Config};
use firehose_tracer::pb::sf::ethereum::r#type::v2 as pbeth;
use firehose_tracer::types::{BlockData, BlockEvent, Opcode, ReceiptData, TxEvent};
use firehose_tracer::Tracer;
use prost::Message;
use std::io::{BufRead, BufReader};

use crate::mock_state::MockStateDB;
use crate::testing_helpers::*;

/// Compute a deterministic genesis block hash from key block components.
/// This doesn't match Ethereum's exact RLP encoding but is sufficient for tests
/// and matches the Golang implementation for Protobuf validation.
fn compute_genesis_block_hash(
    block_number: u64,
    state_root: B256,
    uncle_hash: B256,
    tx_hash: B256,
) -> B256 {
    use alloy_primitives::Keccak256;

    // Create a simple deterministic hash by hashing key block components
    let mut hasher = Keccak256::new();

    // Add state root
    hasher.update(state_root.as_slice());

    // Add block number (8 bytes, big-endian)
    hasher.update(&block_number.to_be_bytes());

    // Add uncle hash
    hasher.update(uncle_hash.as_slice());

    // Add tx hash
    hasher.update(tx_hash.as_slice());

    hasher.finalize()
}

/// TestBlock provides a standard test block with reasonable defaults
/// This block represents block #100 with typical Ethereum mainnet settings
pub fn test_block() -> BlockEvent {
    BlockEvent::new(BlockData {
        number: 100,
        hash: hash_from_hex("0xe74fcc728df762055c71a999736bb89dd47c541807c3021a1b94de6761afaf25"),
        parent_hash: hash_from_hex(
            "0x0000000000000000000000000000000000000000000000000000000000000063",
        ),
        uncle_hash: B256::ZERO, // Use zeros to match Golang testdata
        coinbase: miner_addr(),
        root: B256::ZERO,
        tx_hash: B256::ZERO, // Use zeros to match Golang testdata (transactions_root)
        receipt_hash: B256::ZERO, // Use zeros to match Golang testdata
        bloom: Bloom::ZERO,
        difficulty: U256::ZERO,
        gas_limit: 30_000_000,
        gas_used: 0,
        time: 1704067200,
        extra: Bytes::new(),
        mix_digest: B256::ZERO,
        nonce: 0,
        base_fee: None,
        uncles: vec![],
        size: 509,
        withdrawals: vec![],
        withdrawals_root: None,
        blob_gas_used: None,
        excess_blob_gas: None,
        parent_beacon_root: None,
        requests_hash: None,
        tx_dependency: None,
        slot_number: None,
        block_access_list_hash: None,
        block_access_list_rlp: None,
        morph_next_l1_msg_index: None,
    })
}

/// TestLegacyTrx provides a legacy (type 0) test transaction
pub fn test_legacy_trx() -> TxEvent {
    TxEvent {
        tx_type: firehose_tracer::types::TxType::Legacy, // Legacy
        hash: B256::ZERO,
        from: alice_addr(),
        to: Some(bob_addr()),
        input: Bytes::new(),
        value: big_int(100),
        gas: 21000,
        gas_price: big_int(10),
        nonce: 0,
        index: 0,
        v: None,
        r: B256::ZERO,
        s: B256::ZERO,
        max_fee_per_gas: None,
        max_priority_fee_per_gas: None,
        access_list: vec![],
        blob_gas_fee_cap: None,
        blob_hashes: vec![],
        set_code_authorizations: vec![],
        account_abstraction_trx_input: None,
        morph_trx_input: None,
        morph_l1_message_trx_input: None,
    }
}

/// TestAccessListTrx provides an EIP-2930 access list (type 1) test transaction
pub fn test_access_list_trx() -> TxEvent {
    TxEvent {
        tx_type: firehose_tracer::types::TxType::AccessList, // EIP-2930
        hash: B256::from([
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 1,
        ]),
        from: alice_addr(),
        to: Some(bob_addr()),
        input: Bytes::new(),
        value: big_int(100),
        gas: 21000,
        gas_price: big_int(10),
        nonce: 0,
        index: 0,
        v: None,
        r: B256::ZERO,
        s: B256::ZERO,
        max_fee_per_gas: None,
        max_priority_fee_per_gas: None,
        access_list: vec![firehose_tracer::types::AccessTuple {
            address: bob_addr(),
            storage_keys: vec![B256::from([
                1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0,
            ])],
        }],
        blob_gas_fee_cap: None,
        blob_hashes: vec![],
        set_code_authorizations: vec![],
        account_abstraction_trx_input: None,
        morph_trx_input: None,
        morph_l1_message_trx_input: None,
    }
}

/// Provides an account abstraction (type 0x79) test transaction from alice, paid by alice, whose
/// phases call the given accounts in order with no value and no data.
pub fn test_account_abstraction_trx(phases: Vec<Vec<Address>>) -> TxEvent {
    use pbeth::{AccountAbstractionCallInput, AccountAbstractionCallPhase};

    TxEvent {
        tx_type: firehose_tracer::types::TxType::AccountAbstraction,
        hash: B256::from([
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0x79,
        ]),
        from: alice_addr(),
        to: None,
        input: Bytes::new(),
        value: U256::ZERO,
        gas: 100_000,
        gas_price: big_int(10),
        nonce: 0,
        index: 0,
        v: None,
        r: B256::ZERO,
        s: B256::ZERO,
        max_fee_per_gas: Some(big_int(20)),
        max_priority_fee_per_gas: Some(big_int(2)),
        access_list: vec![],
        blob_gas_fee_cap: None,
        blob_hashes: vec![],
        set_code_authorizations: vec![],
        account_abstraction_trx_input: Some(pbeth::AccountAbstractionTrxInput {
            nonce_key: None,
            payer: alice_addr().to_vec(),
            call_phases: phases
                .into_iter()
                .map(|calls| AccountAbstractionCallPhase {
                    calls: calls
                        .into_iter()
                        .map(|to| AccountAbstractionCallInput {
                            to: to.to_vec(),
                            ..Default::default()
                        })
                        .collect(),
                })
                .collect(),
            ..Default::default()
        }),
        morph_trx_input: None,
        morph_l1_message_trx_input: None,
    }
}

/// TestDynamicFeeTrx provides an EIP-1559 dynamic fee (type 2) test transaction
pub fn test_dynamic_fee_trx() -> TxEvent {
    TxEvent {
        tx_type: firehose_tracer::types::TxType::DynamicFee, // EIP-1559
        hash: B256::from([
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 2,
        ]),
        from: alice_addr(),
        to: Some(bob_addr()),
        input: Bytes::new(),
        value: big_int(100),
        gas: 21000,
        gas_price: big_int(10),
        nonce: 0,
        index: 0,
        v: None,
        r: B256::ZERO,
        s: B256::ZERO,
        max_fee_per_gas: Some(big_int(20)),
        max_priority_fee_per_gas: Some(big_int(2)),
        access_list: vec![firehose_tracer::types::AccessTuple {
            address: bob_addr(),
            storage_keys: vec![B256::from([
                1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0,
            ])],
        }],
        blob_gas_fee_cap: None,
        blob_hashes: vec![],
        set_code_authorizations: vec![],
        account_abstraction_trx_input: None,
        morph_trx_input: None,
        morph_l1_message_trx_input: None,
    }
}

/// TestBlobTrx provides an EIP-4844 blob (type 3) test transaction
pub fn test_blob_trx() -> TxEvent {
    TxEvent {
        tx_type: firehose_tracer::types::TxType::Blob, // EIP-4844
        hash: B256::from([
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 3,
        ]),
        from: alice_addr(),
        to: Some(bob_addr()),
        input: Bytes::new(),
        value: big_int(100),
        gas: 21000,
        gas_price: big_int(10),
        nonce: 0,
        index: 0,
        v: None,
        r: B256::ZERO,
        s: B256::ZERO,
        max_fee_per_gas: Some(big_int(20)),
        max_priority_fee_per_gas: Some(big_int(2)),
        access_list: vec![],
        blob_gas_fee_cap: Some(big_int(5)),
        blob_hashes: vec![B256::from([
            1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0,
        ])],
        set_code_authorizations: vec![],
        account_abstraction_trx_input: None,
        morph_trx_input: None,
        morph_l1_message_trx_input: None,
    }
}

/// TestSetCodeTrx provides an EIP-7702 set code (type 4) test transaction
/// TestSetCodeTrx provides an EIP-7702 SetCode (type 4) test transaction
///
/// NOTE: This uses FIXED signature values matching the Golang golden file.
/// The Golang implementation uses non-deterministic ECDSA signing (rand.Reader),
/// while the Rust implementation uses deterministic signing (RFC 6979). To achieve
/// byte-for-byte protobuf validation, we use the exact signature from the Golang
/// golden file rather than generating a new one.
pub fn test_set_code_trx() -> TxEvent {
    // Use the exact signature values from Golang golden file
    // Generated from: SignSetCodeAuth(AliceKey, 1, CharlieAddr, 0)
    // where AliceKey = 0x0000...0001
    let chain_id = B256::from([
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 1,
    ]);
    let v = 1u32;
    let r = B256::from([
        56, 220, 16, 104, 151, 230, 71, 126, 199, 48, 19, 93, 118, 214, 77, 140, 65, 206, 17, 56,
        95, 32, 235, 91, 180, 224, 180, 254, 233, 252, 245, 38,
    ]);
    let s = B256::from([
        62, 196, 89, 234, 97, 242, 118, 108, 254, 198, 34, 23, 160, 213, 139, 78, 218, 45, 198,
        223, 217, 63, 226, 158, 251, 143, 233, 242, 223, 199, 87, 33,
    ]);

    TxEvent {
        tx_type: firehose_tracer::types::TxType::SetCode, // EIP-7702
        hash: B256::from([
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 4,
        ]),
        from: alice_addr(),
        to: Some(bob_addr()),
        input: Bytes::new(),
        value: big_int(100),
        gas: 21000,
        gas_price: big_int(10),
        nonce: 0,
        index: 0,
        v: None,
        r: B256::ZERO,
        s: B256::ZERO,
        max_fee_per_gas: Some(big_int(20)),
        max_priority_fee_per_gas: Some(big_int(2)),
        access_list: vec![],
        blob_gas_fee_cap: None,
        blob_hashes: vec![],
        set_code_authorizations: vec![firehose_tracer::types::SetCodeAuthorization {
            chain_id,
            address: charlie_addr(),
            nonce: 0,
            v,
            r,
            s,
        }],
        account_abstraction_trx_input: None,
        morph_trx_input: None,
        morph_l1_message_trx_input: None,
    }
}

pub fn test_set_code_trx_with_auth(
    authorizations: Vec<firehose_tracer::types::SetCodeAuthorization>,
) -> TxEvent {
    TxEvent {
        tx_type: firehose_tracer::types::TxType::SetCode, // EIP-7702
        hash: B256::from([
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 4,
        ]),
        from: alice_addr(),
        to: Some(bob_addr()),
        input: Bytes::new(),
        value: big_int(100),
        gas: 21000,
        gas_price: big_int(10),
        nonce: 0,
        index: 0,
        v: None,
        r: B256::ZERO,
        s: B256::ZERO,
        max_fee_per_gas: Some(big_int(20)),
        max_priority_fee_per_gas: Some(big_int(2)),
        access_list: vec![],
        blob_gas_fee_cap: None,
        blob_hashes: vec![],
        set_code_authorizations: authorizations,
        account_abstraction_trx_input: None,
        morph_trx_input: None,
        morph_l1_message_trx_input: None,
    }
}

// Re-export InMemoryBuffer from the core crate for backwards compatibility.
pub use firehose_tracer::InMemoryBuffer;

/// FirehoseBlockEntry holds a parsed FIRE BLOCK line: the decoded protobuf block
/// together with every header field from the wire line.
///
/// Wire format:
///
///   FIRE BLOCK <block_num> <flash_block_idx> <block_hash> <prev_num> <prev_hash> <lib_num> <timestamp_unix_nano> <payload_base64>
#[derive(Debug)]
pub struct FirehoseBlockEntry {
    pub block: pbeth::Block,

    // Header fields parsed from the FIRE BLOCK line (not in the protobuf).
    pub block_num: u64,
    pub flash_block_idx: u64,
    pub block_hash: String,
    pub prev_num: u64,
    pub prev_hash: String,
    pub lib_num: u64,
    pub timestamp_nano: i64,
}

/// Parses the first FIRE BLOCK line from raw output bytes and returns the decoded protobuf Block.
pub fn parse_firehose_block(output: &[u8]) -> pbeth::Block {
    let entries = parse_firehose_output(output);
    assert!(!entries.is_empty(), "No FIRE BLOCK found in output");
    entries.into_iter().next().unwrap().block
}

/// Parses all FIRE BLOCK lines from raw output bytes and returns full entries
/// including wire-level header fields.
pub fn parse_firehose_block_entries(output: &[u8]) -> Vec<FirehoseBlockEntry> {
    parse_firehose_output(output)
}

/// Parses all FIRE BLOCK lines, reporting malformed output as an error instead of panicking.
///
/// The panicking [`parse_firehose_block_entries`] is right for the tracer's own unit tests, where
/// malformed output is a bug in the code under test. [`crate::FirehoseCapture`] reads output
/// produced by a live node while it is still running, so a partially written line is expected
/// rather than exceptional and must be reportable.
pub fn try_parse_firehose_block_entries(output: &[u8]) -> eyre::Result<Vec<FirehoseBlockEntry>> {
    let mut entries = Vec::new();

    for line in BufReader::new(output).lines() {
        let line = line.map_err(|error| eyre::eyre!("reading Firehose output line: {error}"))?;
        if !line.starts_with("FIRE BLOCK ") {
            continue;
        }

        entries.push(parse_fire_block_line(&line)?);
    }

    Ok(entries)
}

/// Decodes a single `FIRE BLOCK <num> <flash_idx> <hash> <prev_num> <prev_hash> <lib> <ts> <b64>`
/// line.
fn parse_fire_block_line(line: &str) -> eyre::Result<FirehoseBlockEntry> {
    let parts: Vec<&str> = line.splitn(10, ' ').collect();
    if parts.len() < 10 {
        return Err(eyre::eyre!(
            "FIRE BLOCK line should have 10 parts, got {}: {line}",
            parts.len()
        ));
    }

    let field = |index: usize, name: &str| -> eyre::Result<u64> {
        parts[index]
            .parse()
            .map_err(|error| eyre::eyre!("parsing {name} from {:?}: {error}", parts[index]))
    };

    let block_num = field(2, "block_num")?;
    let flash_block_idx = field(3, "flash_block_idx")?;
    let prev_num = field(5, "prev_num")?;
    let lib_num = field(7, "lib_num")?;
    let timestamp_nano: i64 = parts[8]
        .parse()
        .map_err(|error| eyre::eyre!("parsing timestamp from {:?}: {error}", parts[8]))?;

    let decoded = B64_SIMD.decode_to_vec(parts[9]).map_err(|error| {
        eyre::eyre!("decoding base64 payload (len={}): {error}", parts[9].len())
    })?;
    let block = pbeth::Block::decode(&decoded[..])
        .map_err(|error| eyre::eyre!("decoding protobuf block #{block_num}: {error}"))?;

    if block_num != block.number {
        return Err(eyre::eyre!(
            "FIRE BLOCK header says #{block_num} but the protobuf says #{}",
            block.number
        ));
    }

    Ok(FirehoseBlockEntry {
        block,
        block_num,
        flash_block_idx,
        block_hash: parts[4].to_string(),
        prev_num,
        prev_hash: parts[6].to_string(),
        lib_num,
        timestamp_nano,
    })
}

/// Shared parser for FIRE BLOCK output. Returns full entries including wire-level header fields.
fn parse_firehose_output(output: &[u8]) -> Vec<FirehoseBlockEntry> {
    let reader = BufReader::new(output);
    let mut init_seen = false;
    let mut entries = Vec::new();

    for line in reader.lines() {
        let line = line.expect("Failed to read line");

        if line.starts_with("FIRE INIT ") {
            init_seen = true;
            continue;
        }

        if line.starts_with("FIRE BLOCK ") {
            assert!(init_seen, "FIRE INIT must appear before FIRE BLOCK");

            // FIRE BLOCK <block_num> <flash_block_idx> <block_hash> <prev_num> <prev_hash> <lib_num> <timestamp_unix_nano> <payload_base64>
            let parts: Vec<&str> = line.splitn(10, ' ').collect();
            assert!(
                parts.len() >= 10,
                "FIRE BLOCK line should have 10 parts, got {}",
                parts.len()
            );

            let block_num: u64 = parts[2].parse().expect("parse block_num");
            let flash_block_idx: u64 = parts[3].parse().expect("parse flash_block_idx");
            let block_hash = parts[4].to_string();
            let prev_num: u64 = parts[5].parse().expect("parse prev_num");
            let prev_hash = parts[6].to_string();
            let lib_num: u64 = parts[7].parse().expect("parse lib_num");
            let timestamp_nano: i64 = parts[8].parse().expect("parse timestamp");

            let payload_base64 = parts[9];
            let decoded = B64_SIMD.decode_to_vec(payload_base64).expect(&format!(
                "Failed to decode base64 (len={})",
                payload_base64.len(),
            ));
            let block = pbeth::Block::decode(&decoded[..]).expect("Failed to decode protobuf");

            // Validate block_num matches protobuf
            assert_eq!(
                block_num, block.number,
                "block number in header should match protobuf"
            );

            entries.push(FirehoseBlockEntry {
                block,
                block_num,
                flash_block_idx,
                block_hash,
                prev_num,
                prev_hash,
                lib_num,
                timestamp_nano,
            });
        }
    }

    entries
}

/// TracerTester provides a fluent API for building test scenarios
pub struct TracerTester {
    pub tracer: Tracer,
    mock_state_db: MockStateDB,
    depth: i32,
    block_log_index: u32,
    output_buffer: InMemoryBuffer,
}

impl TracerTester {
    /// Creates a new tester with default chain config
    pub fn new() -> Self {
        Self::new_with_config(ChainConfig::new(1))
    }

    /// Creates a tester with Prague fork enabled (for EIP-7702 testing)
    pub fn new_prague() -> Self {
        let mut config = ChainConfig::new(1);
        config.prague_time = Some(0); // Prague activated at genesis
        Self::new_with_config(config)
    }

    /// Creates a tester simulating Reth chain client behavior
    pub fn new_reth() -> Self {
        let mut tracer_config = Config::new();
        tracer_config.chain_client = ChainClient::Reth;
        Self::new_full(ChainConfig::new(1), tracer_config)
    }

    /// Creates a tester with a specific chain config
    pub fn new_with_config(chain_config: ChainConfig) -> Self {
        Self::new_full(chain_config, Config::new())
    }

    /// Creates a tester with both chain config and tracer config
    pub fn new_full(chain_config: ChainConfig, tracer_config: Config) -> Self {
        let output_buffer = InMemoryBuffer::new();

        let tracer = Tracer::new_with_writer(tracer_config, Box::new(output_buffer.clone()));

        let mut tester = Self {
            tracer,
            mock_state_db: MockStateDB::new(),
            depth: 0,
            block_log_index: 0,
            output_buffer,
        };

        // Initialize the tracer
        tester
            .tracer
            .on_blockchain_init("test", "1.0.0", chain_config);

        tester
    }

    /// Decompose this tester into its tracer and output buffer, discarding
    /// the mock state. Useful when you want the setup ergonomics of TracerTester
    /// (Prague preset, Reth chain-client preset, etc.) but intend to drive a
    /// real EVM rather than the mock state machine.
    pub fn into_parts(self) -> (Tracer, InMemoryBuffer) {
        (self.tracer, self.output_buffer)
    }

    // ========================================================================
    // Mock State Management
    // ========================================================================

    pub fn set_mock_state_code(&mut self, addr: Address, code: Vec<u8>) -> &mut Self {
        self.mock_state_db.set_code(addr, code);
        self
    }

    pub fn set_mock_state_nonce(&mut self, addr: Address, nonce: u64) -> &mut Self {
        self.mock_state_db.set_nonce(addr, nonce);
        self
    }

    pub fn set_mock_state_exist(&mut self, addr: Address, exists: bool) -> &mut Self {
        self.mock_state_db.set_exist(addr, exists);
        self
    }

    // ========================================================================
    // Block Lifecycle
    // ========================================================================

    pub fn start_block(&mut self) -> &mut Self {
        self.tracer.on_block_start(test_block());
        self.block_log_index = 0; // Reset log counter for new block
        self
    }

    /// Creates a genesis block with the given allocation
    /// This is a complete block processing including on_block_start, on_genesis_block, and on_block_end
    pub fn genesis_block(
        &mut self,
        number: u64,
        state_root: B256,
        alloc: std::collections::HashMap<Address, firehose_tracer::types::GenesisAccount>,
    ) -> &mut Self {
        // Standard genesis block header values
        let empty_uncle_hash =
            hash_from_hex("0x1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347");
        let empty_txs_hash =
            hash_from_hex("0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421");

        // Compute deterministic block hash from state root (matching Golang implementation)
        let block_hash =
            compute_genesis_block_hash(number, state_root, empty_uncle_hash, empty_txs_hash);

        // Create a minimal block event for genesis
        let block_event = BlockEvent::new(BlockData {
            number,
            hash: block_hash,
            parent_hash: B256::ZERO,
            uncle_hash: empty_uncle_hash,
            coinbase: Address::ZERO,
            root: state_root,
            tx_hash: empty_txs_hash,
            receipt_hash: empty_txs_hash,
            bloom: Bloom::ZERO,
            difficulty: U256::ZERO,
            gas_limit: 8_000_000,
            gas_used: 0,
            time: 0,
            extra: Bytes::new(),
            mix_digest: B256::ZERO,
            nonce: 0,
            base_fee: None,
            uncles: vec![],
            size: 539,
            withdrawals: vec![],
            withdrawals_root: None,
            blob_gas_used: None,
            excess_blob_gas: None,
            parent_beacon_root: None,
            requests_hash: None,
            tx_dependency: None,
            slot_number: None,
            block_access_list_hash: None,
            block_access_list_rlp: None,
            morph_next_l1_msg_index: None,
        });

        self.tracer.on_genesis_block(block_event, alloc);
        self.block_log_index = 0;
        self
    }

    pub fn start_block_trx(&mut self, tx: TxEvent) -> &mut Self {
        self.tracer.on_block_start(test_block());
        self.block_log_index = 0;

        // Clone the mock state DB and wrap it in the expected type
        let state_reader: Box<dyn firehose_tracer::types::StateReader + Send> =
            Box::new(self.mock_state_db.clone());
        self.tracer.on_tx_start(tx, Some(state_reader));
        self
    }

    pub fn start_trx(&mut self, tx: TxEvent) -> &mut Self {
        let state_reader: Box<dyn firehose_tracer::types::StateReader + Send> =
            Box::new(self.mock_state_db.clone());
        self.tracer.on_tx_start(tx, Some(state_reader));
        self
    }

    pub fn end_block(&mut self, err: Option<&dyn std::error::Error>) -> &mut Self {
        self.tracer.on_block_end(err);
        self
    }

    // ========================================================================
    // Transaction Lifecycle
    // ========================================================================

    pub fn end_trx(
        &mut self,
        receipt: Option<ReceiptData>,
        tx_err: Option<&dyn std::error::Error>,
    ) -> &mut Self {
        if let Some(mut receipt) = receipt {
            self.populate_receipt_log_block_index(&mut receipt);
            self.tracer.on_tx_end(Some(&receipt), tx_err);
        } else {
            self.tracer.on_tx_end(None, tx_err);
        }
        self
    }

    pub fn end_block_trx(
        &mut self,
        receipt: Option<ReceiptData>,
        tx_err: Option<&dyn std::error::Error>,
        block_err: Option<&dyn std::error::Error>,
    ) -> &mut Self {
        if let Some(mut receipt) = receipt {
            self.populate_receipt_log_block_index(&mut receipt);
            self.tracer.on_tx_end(Some(&receipt), tx_err);
        } else {
            self.tracer.on_tx_end(None, tx_err);
        }
        self.tracer.on_block_end(block_err);
        self
    }

    fn populate_receipt_log_block_index(&self, receipt: &mut ReceiptData) {
        for (i, log) in receipt.logs.iter_mut().enumerate() {
            log.block_index = i as u32;
        }
    }

    // ========================================================================
    // Call Lifecycle
    // ========================================================================

    pub fn start_call(
        &mut self,
        from: Address,
        to: Address,
        value: U256,
        gas: u64,
        input: Vec<u8>,
    ) -> &mut Self {
        self.start_call_raw(Opcode::Call, from, to, input, gas, value)
    }

    pub fn start_static_call(
        &mut self,
        from: Address,
        to: Address,
        gas: u64,
        input: Vec<u8>,
    ) -> &mut Self {
        self.start_call_raw(Opcode::StaticCall, from, to, input, gas, U256::ZERO)
    }

    pub fn start_create_call(
        &mut self,
        from: Address,
        to: Address,
        value: U256,
        gas: u64,
        input: Vec<u8>,
    ) -> &mut Self {
        self.start_call_raw(Opcode::Create, from, to, input, gas, value)
    }

    pub fn start_create2_call(
        &mut self,
        from: Address,
        to: Address,
        value: U256,
        gas: u64,
        input: Vec<u8>,
    ) -> &mut Self {
        self.start_call_raw(Opcode::Create2, from, to, input, gas, value)
    }

    pub fn start_delegate_call(
        &mut self,
        from: Address,
        to: Address,
        value: U256,
        gas: u64,
        input: Vec<u8>,
    ) -> &mut Self {
        self.start_call_raw(Opcode::DelegateCall, from, to, input, gas, value)
    }

    pub fn start_call_code(
        &mut self,
        from: Address,
        to: Address,
        value: U256,
        gas: u64,
        input: Vec<u8>,
    ) -> &mut Self {
        self.start_call_raw(Opcode::CallCode, from, to, input, gas, value)
    }

    fn start_call_raw(
        &mut self,
        typ: Opcode,
        from: Address,
        to: Address,
        input: Vec<u8>,
        gas: u64,
        value: U256,
    ) -> &mut Self {
        self.tracer
            .on_call_enter(self.depth, typ as u8, from, to, &input, gas, value);
        self.depth += 1;
        self
    }

    /// Records the committed phase count of the current account abstraction transaction, as
    /// the integration does before `on_tx_end`.
    pub fn account_abstraction_committed_phases(&mut self, committed_phases: u64) -> &mut Self {
        self.tracer
            .set_account_abstraction_trx_output(pbeth::AccountAbstractionTrxOutput {
                committed_phases,
            });
        self
    }

    pub fn end_call(&mut self, output: Vec<u8>, gas_used: u64) -> &mut Self {
        self.depth -= 1;
        self.tracer
            .on_call_exit(self.depth, &output, gas_used, None, false);
        self
    }

    pub fn end_call_failed(
        &mut self,
        output: Vec<u8>,
        gas_used: u64,
        err: &dyn std::error::Error,
        reverted: bool,
    ) -> &mut Self {
        self.depth -= 1;
        self.tracer
            .on_call_exit(self.depth, &output, gas_used, Some(err), reverted);
        self
    }

    // ========================================================================
    // State Changes
    // ========================================================================

    pub fn balance_change(
        &mut self,
        addr: Address,
        old_balance: U256,
        new_balance: U256,
        reason: pbeth::balance_change::Reason,
    ) -> &mut Self {
        self.tracer
            .on_balance_change(addr, old_balance, new_balance, reason);
        self
    }

    pub fn nonce_change(&mut self, addr: Address, old_nonce: u64, new_nonce: u64) -> &mut Self {
        self.tracer.on_nonce_change(addr, old_nonce, new_nonce);
        self
    }

    pub fn code_change(
        &mut self,
        addr: Address,
        old_code_hash: B256,
        new_code_hash: B256,
        old_code: Vec<u8>,
        new_code: Vec<u8>,
    ) -> &mut Self {
        self.tracer
            .on_code_change(addr, old_code_hash, new_code_hash, &old_code, &new_code);
        self
    }

    pub fn storage_change(
        &mut self,
        addr: Address,
        slot: B256,
        old_value: B256,
        new_value: B256,
    ) -> &mut Self {
        self.tracer
            .on_storage_change(addr, slot, old_value, new_value);
        self
    }

    // ========================================================================
    // Events & Operations
    // ========================================================================

    pub fn log(
        &mut self,
        addr: Address,
        topics: Vec<B256>,
        data: Vec<u8>,
        block_index: u32,
    ) -> &mut Self {
        self.tracer.on_log(addr, &topics, &data, block_index);
        self.block_log_index += 1;
        self
    }

    pub fn opcode(&mut self, pc: u64, op: u8, gas: u64, cost: u64) -> &mut Self {
        let active_call_depth = self.depth - 1;
        self.tracer
            .on_opcode(pc, op, gas, cost, &[], active_call_depth, None);
        self
    }

    pub fn opcode_fault(
        &mut self,
        pc: u64,
        op: u8,
        gas: u64,
        cost: u64,
        err: &dyn std::error::Error,
    ) -> &mut Self {
        let active_call_depth = self.depth - 1;
        self.tracer
            .on_opcode_fault(pc, op, gas, cost, active_call_depth, err);
        self
    }

    pub fn keccak(&mut self, hash: B256, preimage: Vec<u8>) -> &mut Self {
        self.tracer.on_keccak_preimage(hash, &preimage);
        self
    }

    /// Simulates a SELFDESTRUCT opcode execution
    ///
    /// This method mimics the sequence of events when a contract self-destructs:
    /// 1. Calls OnOpcode(SELFDESTRUCT) to mark the active call as suicided
    /// 2. Calls OnCallEnter(SELFDESTRUCT) at depth+1 to set latestCallEnterSuicided flag
    /// 3. Emits SUICIDE_WITHDRAW balance change (contract balance → 0)
    /// 4. Emits SUICIDE_REFUND balance change (beneficiary receives balance)
    /// 5. Calls OnCallExit to clear the suicided flag
    ///
    /// # Arguments
    /// * `contract_addr` - Address of the contract being destroyed
    /// * `beneficiary_addr` - Address receiving the contract's balance
    /// * `contract_balance` - Current balance of the contract being transferred
    pub fn suicide(
        &mut self,
        contract_addr: Address,
        beneficiary_addr: Address,
        contract_balance: U256,
    ) -> &mut Self {
        // Step 1: Call OnOpcode(SELFDESTRUCT) - marks active call as suicided and executed
        let active_call_depth = self.depth - 1; // Depth of the active call
        self.tracer
            .on_opcode(0, 0xff, 0, 0, &[], active_call_depth, None); // 0xff is SELFDESTRUCT

        // Step 2: Trigger OnCallEnter(SELFDESTRUCT) at depth = active_call_depth + 1
        // This sets latestCallEnterSuicided flag
        let selfdestruct_depth = active_call_depth + 1;
        self.tracer.on_call_enter(
            selfdestruct_depth,
            0xff, // CallTypeSelfDestruct
            contract_addr,
            beneficiary_addr,
            &[],
            0,
            contract_balance,
        );

        // Step 3: Apply balance changes in the order Ethereum emits them
        // 1. SUICIDE_WITHDRAW: Contract balance goes to 0
        self.tracer.on_balance_change(
            contract_addr,
            contract_balance,
            U256::ZERO,
            pbeth::balance_change::Reason::SuicideWithdraw,
        );

        // 2. SUICIDE_REFUND: Beneficiary receives the balance
        let beneficiary_old_balance = if contract_addr == beneficiary_addr {
            // Special case: suicide to self (balance was just zeroed)
            U256::ZERO
        } else {
            // Normal case: assume beneficiary starts at 0 for simplicity
            U256::ZERO
        };

        self.tracer.on_balance_change(
            beneficiary_addr,
            beneficiary_old_balance,
            beneficiary_old_balance + contract_balance,
            pbeth::balance_change::Reason::SuicideRefund,
        );

        // Step 4: Call OnCallExit for SELFDESTRUCT at the same depth as OnCallEnter
        // This clears the latestCallEnterSuicided flag
        self.tracer
            .on_call_exit(selfdestruct_depth, &[], 0, None, false);

        self
    }

    // ========================================================================
    // System Calls
    // ========================================================================

    pub fn start_system_call(&mut self) -> &mut Self {
        self.tracer.on_system_call_start();
        self
    }

    pub fn end_system_call(&mut self) -> &mut Self {
        self.tracer.on_system_call_end();
        self
    }

    pub fn system_call(
        &mut self,
        from: Address,
        to: Address,
        input: Vec<u8>,
        gas: u64,
        output: Vec<u8>,
        gas_used: u64,
    ) -> &mut Self {
        self.tracer.on_system_call_start();
        self.tracer
            .on_call_enter(0, Opcode::Call as u8, from, to, &input, gas, U256::ZERO);
        self.tracer.on_call_exit(0, &output, gas_used, None, false);
        self.tracer.on_system_call_end();
        self
    }

    // ========================================================================
    // Validation
    // ========================================================================

    pub fn validate<F>(&self, validate_func: F)
    where
        F: FnOnce(&pbeth::Block),
    {
        let block = self.parse_firehose_block();
        validate_func(&block);
    }

    pub fn validate_with_category<F>(&self, _category: &str, validate_func: F)
    where
        F: FnOnce(&pbeth::Block),
    {
        let block = self.parse_firehose_block();
        validate_func(&block);
    }

    /// Validate a block with custom BlockEvent (for testing specific block header fields)
    pub fn validate_with_custom_block<F>(
        &mut self,
        block_event: firehose_tracer::types::BlockEvent,
        validate_func: F,
    ) -> &mut Self
    where
        F: FnOnce(&pbeth::Block),
    {
        self.tracer.on_block_start(block_event);
        self.tracer.on_block_end(None);
        let block = self.parse_firehose_block();
        validate_func(&block);
        self
    }

    fn parse_firehose_block(&self) -> pbeth::Block {
        parse_firehose_block(&self.output_buffer.get_bytes())
    }

    /// Parse all FIRE BLOCK lines from output buffer (for testing multiple blocks)
    pub fn parse_firehose_blocks(&self) -> Vec<pbeth::Block> {
        let entries = self.parse_firehose_block_entries();
        entries.into_iter().map(|e| e.block).collect()
    }

    /// Parse all FIRE BLOCK lines from output buffer and return full entries
    /// including wire-level header fields (LibNum, FlashBlockIdx, etc.).
    pub fn parse_firehose_block_entries(&self) -> Vec<FirehoseBlockEntry> {
        parse_firehose_block_entries(&self.output_buffer.get_bytes())
    }

    /// Helper method to create a skipped block with default values
    pub fn skipped_block(&mut self, block_number: u64) -> &mut Self {
        use alloy_primitives::{Bloom, Bytes, B256, U256};
        use firehose_tracer::types::{BlockData, BlockEvent};
        use std::str::FromStr;

        let block_data = BlockData {
            number: block_number,
            hash: B256::from_str(
                "0xe74fcc728df762055c71a999736bb89dd47c541807c3021a1b94de6761afaf25",
            )
            .unwrap(),
            parent_hash: B256::from_str(
                "0x0000000000000000000000000000000000000000000000000000000000000063",
            )
            .unwrap(),
            uncle_hash: B256::ZERO,
            coinbase: miner_addr(),
            root: B256::ZERO,
            tx_hash: B256::ZERO,
            receipt_hash: B256::ZERO,
            bloom: Bloom::ZERO,
            difficulty: U256::ZERO,
            gas_limit: 30_000_000,
            gas_used: 0,
            time: 1704067200,
            extra: Bytes::new(),
            mix_digest: B256::ZERO,
            nonce: 0,
            base_fee: Some(U256::ZERO),
            uncles: vec![],
            size: 509,
            withdrawals: vec![],
            withdrawals_root: None,
            blob_gas_used: None,
            excess_blob_gas: None,
            parent_beacon_root: None,
            requests_hash: None,
            tx_dependency: None,
            slot_number: None,
            block_access_list_hash: None,
            block_access_list_rlp: None,
            morph_next_l1_msg_index: None,
        };

        let block_event = BlockEvent {
            block: block_data,
            finalized: None,
            flash_block: None,
        };

        self.tracer.on_skipped_block(block_event);
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tracer_tester_creation() {
        let tester = TracerTester::new();
        assert_eq!(tester.depth, 0);
        assert_eq!(tester.block_log_index, 0);
    }

    #[test]
    fn test_test_block() {
        let block = test_block();
        assert_eq!(block.block.number, 100);
        assert_eq!(block.block.gas_limit, 30_000_000);
    }

    #[test]
    fn test_test_legacy_trx() {
        let trx = test_legacy_trx();
        assert_eq!(trx.tx_type, firehose_tracer::types::TxType::Legacy);
        assert_eq!(trx.from, alice_addr());
        assert_eq!(trx.to, Some(bob_addr()));
    }
}
