use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{sync_channel, SyncSender};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::SystemTime;

use alloy_primitives::{Address, B256, U256};

use super::{
    call_data_limit,
    callstack::CallStack,
    config,
    config::Config,
    deferred_call_state::DeferredCallState,
    finality::FinalityStatus,
    keccak_filter,
    open_callstack::{OpenCall, OpenCallStack},
    ordinal::Ordinal,
};
use crate::config::EmissionMode;
pub use crate::emission::ShutdownHandle;
use crate::emission::{background_writer_loop, read_cursor_file, update_cursor_file, RawBlock};
use crate::pb::sf::ethereum::r#type::v2::{
    transaction_trace, AccountAbstractionTrxOutput, Block, Call, TransactionTrace, Withdrawal,
};
use crate::types::{
    BlockEvent, FlashBlockData, ReceiptData, StateReader, TransactionPlacement, TxEvent,
};
use crate::{
    config::ChainConfig, config::Rules, firehose_debug, firehose_info, firehose_trace,
    firehose_trace_full, logging::OpCodeView, utils, version::PROTOCOL_VERSION,
};

/// FlashBlockSnapshot holds the state of a flash block at a snapshot point in time.
/// It is used to restore state at the start of the next flash block iteration,
/// allowing each iteration to include all data from the previous snapshot point.
struct FlashBlockSnapshot {
    block: Block,               // The block at snapshot time (source for slice restoration)
    tx_traces_len: usize,       // Number of transaction traces at snapshot time
    system_calls_len: usize,    // Number of system calls at snapshot time
    balance_changes_len: usize, // Number of balance changes at snapshot time
    code_changes_len: usize,    // Number of code changes at snapshot time
    ordinal: u64,               // Block ordinal value at snapshot time
    flash_index: u64,           // Flash block index at snapshot time (for validation)
}

/// InMemoryBuffer is a thread-safe in-memory buffer that implements Write.
/// Useful for capturing tracer output in tests or when driving a real EVM
/// without writing to stdout/file.
#[derive(Clone)]
pub struct InMemoryBuffer {
    buffer: Arc<Mutex<Vec<u8>>>,
}

impl InMemoryBuffer {
    pub fn new() -> Self {
        Self {
            buffer: Arc::new(Mutex::new(Vec::new())),
        }
    }

    pub fn get_bytes(&self) -> Vec<u8> {
        self.buffer.lock().unwrap().clone()
    }
}

impl Write for InMemoryBuffer {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.buffer.lock().unwrap().write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.buffer.lock().unwrap().flush()
    }
}

/// Tracer is the main Firehose tracer that captures EVM execution and produces
/// protobuf blocks for indexing.
pub struct Tracer {
    // Global state
    output_writer: Arc<Mutex<Box<dyn Write + Send>>>,
    init_sent: Arc<AtomicBool>,
    config: Config,
    chain_config: Option<ChainConfig>,
    /// Set on a tracer made by [`Self::detached`], which has no block of its own to put
    /// block-level events in.
    detached: bool,

    // Async emission state (None when mode is Blocking)
    async_sender: Option<SyncSender<RawBlock>>,
    async_writer_thread: Option<JoinHandle<()>>,

    // Block state
    block: Option<Block>,
    block_base_fee: Option<U256>,
    block_ordinal: Ordinal,
    block_finality: FinalityStatus,
    block_rules: Rules, // Fork rules for current block (computed once per block)
    block_is_genesis: bool,
    block_time: Option<SystemTime>, // FIRE BLOCK line time from Config::fire_block_time

    // Transaction state
    transaction: Option<TransactionTrace>,
    transaction_log_index: u32,
    transaction_state_reader: Option<Box<dyn StateReader + Send>>,
    // KECCAK256 preimages of the current transaction or system call, kept as raw bytes until it
    // ends; keccak_filter then hex-encodes the ones that explain a storage change into the calls.
    transaction_keccak_preimages: keccak_filter::RecordedPreimages,
    // Input and return data passed to the internal calls of the current transaction or system
    // call so far, counted in full even once call_data_limit truncates what is recorded.
    transaction_call_input_bytes: usize,
    transaction_return_data_bytes: usize,
    // Whether the current transaction or system call already logged its first truncation.
    transaction_call_input_truncation_logged: bool,
    transaction_return_data_truncation_logged: bool,
    // Receipt values of the current account abstraction transaction, set by the caller before
    // `on_tx_end` and written to the receipt when the transaction completes.
    transaction_account_abstraction_trx_output: Option<AccountAbstractionTrxOutput>,
    in_system_call: bool,

    // Flash block state
    // flashBlockIndex is None when not in a flash block, or Some(idx) when processing
    // a flash block iteration. The value persists across resetBlock so the previous index
    // can be validated when the next flash block starts.
    flash_block_index: Option<u64>,
    flash_block_is_final: bool,
    snapshot_for_next_flash_block: Option<FlashBlockSnapshot>,

    // Cumulative-across-block adjustments applied to transaction / receipt / log
    // fields produced by the EVM. Always 0 on regular (non-flash) blocks. For
    // flash-block continuations they're set from `block.transaction_traces`
    // immediately after `restore_flash_block_snapshot` runs.
    //
    // Background: geth's `StateProcessor` shares `usedGas`, `gp`, and
    // `lastTxIndex` across the `Process()` calls that span a single block's
    // flashblocks, so the receipts it produces already carry cumulative
    // values. Other ports that drive the EVM with a fresh executor per
    // flashblock (e.g. the alloy_evm `BlockExecutor` pattern in
    // `streamingfast/base/crates/firehose-flashblocks`) get per-iteration
    // values from revm — `cumulative_gas_used` starts at 0 again, tx
    // indices start at 0 again, log block_index starts at 0 again. To keep
    // the wire-level FIRE BLOCK protobuf consistent (every flashblock at
    // index K must report values cumulative across the *whole block* through
    // K, not just this iteration), the tracer offsets the EVM-supplied
    // values by these three counters.
    flashblock_tx_index_offset: u32,
    flashblock_cumulative_gas_offset: u64,
    flashblock_log_block_index_offset: u32,

    // Call state
    call_stack: CallStack,
    open_calls: OpenCallStack,
    deferred_call_state: DeferredCallState,
    latest_call_enter_suicided: bool,
    latest_call_enter_suicided_depth: i32, // Depth of the SELFDESTRUCT OnCallEnter
}

impl Tracer {
    /// Creates a new Firehose tracer with the given configuration.
    /// Output is written to stdout.
    pub fn new(config: Config) -> Self {
        Self::new_with_writer(config, Box::new(std::io::stdout()))
    }

    /// Creates a fully initialized tracer backed by an in-memory buffer.
    ///
    /// Bundles `new_with_writer` + `on_blockchain_init`, returning both the
    /// tracer and the captured buffer. This replaces ~15 lines of setup when
    /// driving a real EVM (or any non-mock scenario) in tests.
    pub fn with_buffer(
        config: Config,
        chain_config: ChainConfig,
        tracer_id: &str,
        version: &str,
    ) -> (Self, InMemoryBuffer) {
        let buffer = InMemoryBuffer::new();
        let mut tracer = Self::new_with_writer(config, Box::new(buffer.clone()));
        tracer.on_blockchain_init(tracer_id, version, chain_config);
        (tracer, buffer)
    }

    /// Creates a new Firehose tracer with a custom output writer.
    /// This is useful for testing where you want to capture output to a buffer.
    pub fn new_with_writer(config: Config, output_writer: Box<dyn Write + Send>) -> Self {
        // Wrap the writer in an Arc<Mutex<...>> so it can be shared with the
        // background writer thread when running in Async or Auto mode.
        let shared_writer: Arc<Mutex<Box<dyn Write + Send>>> = Arc::new(Mutex::new(output_writer));

        // Spawn a background writer thread when mode is Async or Auto.
        let (async_sender, async_writer_thread) = match &config.emission_mode {
            EmissionMode::Async { channel_capacity }
            | EmissionMode::Auto {
                channel_capacity, ..
            } => {
                let capacity = *channel_capacity;
                let (tx, rx) = sync_channel::<RawBlock>(capacity);
                let cursor_path = config.cursor_path.clone();
                let thread_writer = Arc::clone(&shared_writer);
                let handle = std::thread::spawn(move || {
                    background_writer_loop(rx, thread_writer, cursor_path);
                });
                (Some(tx), Some(handle))
            }
            EmissionMode::Blocking => (None, None),
        };

        Self {
            // Global state
            output_writer: shared_writer,
            init_sent: Arc::new(AtomicBool::new(false)),
            config,
            chain_config: None,
            detached: false,

            // Async emission state
            async_sender,
            async_writer_thread,

            // Block state
            block: None,
            block_base_fee: None,
            block_ordinal: Ordinal::default(),
            block_finality: FinalityStatus::default(),
            block_rules: Rules::default(),
            block_is_genesis: false,
            block_time: None,

            // Transaction state
            transaction: None,
            transaction_log_index: 0,
            transaction_state_reader: None,
            in_system_call: false,
            transaction_keccak_preimages: keccak_filter::RecordedPreimages::default(),
            transaction_call_input_bytes: 0,
            transaction_return_data_bytes: 0,
            transaction_call_input_truncation_logged: false,
            transaction_return_data_truncation_logged: false,
            transaction_account_abstraction_trx_output: None,

            // Flash block state
            flash_block_index: None,
            flash_block_is_final: false,
            snapshot_for_next_flash_block: None,
            flashblock_tx_index_offset: 0,
            flashblock_cumulative_gas_offset: 0,
            flashblock_log_block_index_offset: 0,

            // Call state
            call_stack: CallStack::new(),
            open_calls: OpenCallStack::new(),
            deferred_call_state: DeferredCallState::new(),
            latest_call_enter_suicided: false,
            latest_call_enter_suicided_depth: 0,
        }
    }

    /// Returns a tracer that completes transaction traces on behalf of this one and never prints.
    ///
    /// It shares this tracer's configuration and chain configuration, so this tracer must have
    /// received `on_blockchain_init` and the detached tracer must not. Drive it with
    /// `on_block_start` (the same `BlockEvent` as this tracer) and then, for each transaction,
    /// the transaction events followed by [`Self::on_tx_end_detached`], whose result goes to this
    /// tracer's [`Self::attach_transaction`]. Several detached tracers can trace the transactions
    /// of one block at the same time, each on its own thread, as long as the traces are attached
    /// in block order.
    ///
    /// A detached tracer only has a place for transactions. System calls, block-level balance and
    /// code changes and `on_block_end` belong to the block tracer; a detached tracer that receives
    /// one logs a warning and drops it.
    pub fn detached(&self) -> Self {
        self.ensure_blockchain_init();
        let config = Config {
            emission_mode: EmissionMode::Blocking,
            cursor_path: None,
            ..self.config.clone()
        };
        let mut tracer = Self::new_with_writer(config, Box::new(std::io::sink()));
        tracer.chain_config = self.chain_config.clone();
        tracer.detached = true;
        tracer
    }

    /// Logs that a block-level event reached a detached tracer, which drops it (see
    /// [`Self::detached`]).
    fn warn_if_detached(&self, event: &str) {
        if self.detached {
            tracing::warn!(
                event,
                "detached tracer received a block-level event, dropping it: only the block tracer can record it"
            );
        }
    }

    /// Resets the block state only (not transaction or call state)
    fn reset_block(&mut self) {
        self.block = None;
        self.block_base_fee = None;
        self.block_ordinal.reset();
        self.block_finality.reset();
        self.block_rules = Rules::default();
        self.block_is_genesis = false;
        self.block_time = None;
        // Set to None to signal "not currently in a flash block" for the next block.
        // snapshotForNextFlashBlock is intentionally NOT reset: it persists until
        // the next flash block iteration picks it up or a new block number discards it
        // (handled in handleFlashBlockStart).
        self.flash_block_index = None;
        self.flash_block_is_final = false;
        // Cumulative-across-block adjustments are per-block: clear them whenever
        // the in-progress block is torn down. They'll be recomputed from
        // `block.transaction_traces` inside `restore_flash_block_snapshot` on a
        // flash-block continuation, and stay at 0 for the first iteration of a
        // block (and for regular non-flash blocks).
        self.flashblock_tx_index_offset = 0;
        self.flashblock_cumulative_gas_offset = 0;
        self.flashblock_log_block_index_offset = 0;
    }

    /// Resets the transaction state and call state in one shot
    fn reset_transaction(&mut self) {
        self.transaction = None;
        self.transaction_log_index = 0;
        self.transaction_state_reader = None;
        self.in_system_call = false;
        self.transaction_keccak_preimages.clear();
        self.transaction_call_input_bytes = 0;
        self.transaction_return_data_bytes = 0;
        self.transaction_call_input_truncation_logged = false;
        self.transaction_return_data_truncation_logged = false;
        self.transaction_account_abstraction_trx_output = None;

        self.call_stack.reset();
        self.open_calls.reset();
        self.latest_call_enter_suicided = false;
        self.deferred_call_state.reset();
    }

    // ============================================================================
    // Lifecycle Hooks
    // ============================================================================

    /// OnBlockchainInit is called once when the blockchain is initialized
    pub fn on_blockchain_init(
        &mut self,
        node_name: &str,
        node_version: &str,
        chain_config: ChainConfig,
    ) {
        if self
            .init_sent
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            crate::printer::print_to_firehose(
                &mut *self.output_writer.lock().unwrap(),
                "FIRE INIT",
                PROTOCOL_VERSION,
                node_name,
                node_version,
            );
        } else {
            self.panic_invalid_state("OnBlockchainInit was called more than once");
        }

        firehose_info!("tracer initialized (chain_id={})", chain_config.chain_id);
        self.chain_config = Some(chain_config);
    }

    /// OnGenesisBlock is called for the genesis block
    pub fn on_genesis_block(&mut self, event: BlockEvent, alloc: crate::types::GenesisAlloc) {
        if self.config.ignore_genesis_block {
            return;
        }

        firehose_info!(
            "genesis block (number={} hash={:?})",
            event.block.number,
            event.block.hash
        );
        self.ensure_blockchain_init();

        // Keep a reference to block root before moving event
        let block_root = event.block.root;

        // Going to be reset in OnBlockEnd
        self.block_is_genesis = true;

        // Start block
        self.on_block_start(event);

        // Create a synthetic transaction to hold all genesis changes
        // This matches the native tracer behavior (creating a synthetic empty transaction)
        let zero_addr = Address::ZERO;
        let zero_hash = B256::ZERO;

        let tx_event = TxEvent {
            tx_type: TxType::Legacy,
            hash: zero_hash,
            from: zero_addr,
            to: Some(zero_addr),
            input: Default::default(),
            value: U256::ZERO,
            gas: 0,
            gas_price: U256::ZERO,
            nonce: 0,
            index: 0,
            v: None,
            r: B256::ZERO,
            s: B256::ZERO,
            max_fee_per_gas: None,
            max_priority_fee_per_gas: None,
            access_list: Vec::new(),
            blob_gas_fee_cap: None,
            blob_hashes: Vec::new(),
            set_code_authorizations: Vec::new(),
            account_abstraction_trx_input: None,
            morph_trx_input: None,
            morph_l1_message_trx_input: None,
        };

        self.on_tx_start(tx_event, None);

        // Create a synthetic call to hold the changes
        // The CALL from zero address to zero address represents the genesis allocation
        self.on_call_enter(0, 0xf1, zero_addr, zero_addr, &[], 0, U256::ZERO);

        // Process genesis allocation in deterministic order (sorted by address)
        let mut sorted_addrs: Vec<_> = alloc.keys().copied().collect();
        sorted_addrs.sort_by(|a, b| a.as_slice().cmp(b.as_slice()));

        for addr in sorted_addrs {
            if let Some(account) = alloc.get(&addr) {
                // Balance change (if non-zero)
                if let Some(balance) = &account.balance {
                    if !balance.is_zero() {
                        self.on_balance_change(
                            addr,
                            U256::ZERO,
                            *balance,
                            crate::pb::sf::ethereum::r#type::v2::balance_change::Reason::GenesisBalance,
                        );
                    }
                }

                // Code change (if code exists)
                if let Some(code) = &account.code {
                    if !code.is_empty() {
                        let code_hash = utils::hash_bytes(code);
                        self.on_code_change(addr, B256::ZERO, code_hash, &[], code);
                    }
                }

                // Nonce change (if non-zero)
                if account.nonce > 0 {
                    self.on_nonce_change(addr, 0, account.nonce);
                }

                // Storage changes (sorted by key for determinism)
                let mut sorted_keys: Vec<_> = account.storage.keys().copied().collect();
                sorted_keys.sort_by(|a, b| a.as_slice().cmp(b.as_slice()));

                for key in sorted_keys {
                    if let Some(value) = account.storage.get(&key) {
                        self.on_storage_change(addr, key, B256::ZERO, *value);
                    }
                }
            }
        }

        // End the synthetic call (output=empty, gasUsed=0, err=None, reverted=false)
        self.on_call_exit(0, &[], 0, None, false);

        // End the synthetic transaction with a successful receipt
        let receipt = ReceiptData {
            transaction_index: 0,
            gas_used: 0,
            status: 1, // Success
            logs: Vec::new(),
            logs_bloom: [0u8; 256],
            cumulative_gas_used: 0,
            blob_gas_used: 0,
            blob_gas_price: None,
            state_root: Some(block_root.0.to_vec().into()),
            morph_trx_output: None,
        };

        self.on_tx_end(Some(&receipt), None);

        // End the block
        self.on_block_end(None);
    }

    /// OnBlockStart is called at the beginning of block processing
    pub fn on_block_start(&mut self, event: BlockEvent) {
        self.ensure_blockchain_init();

        // Defensive cleanup: if the previous block's on_block_end was never called
        // (e.g., an executor error returned early without cleanup), reset leftover
        // state so this block can start cleanly instead of panicking downstream.
        if self.block.is_some() {
            self.reset_block();
            self.reset_transaction();
        }

        let block_data = &event.block;
        let block_number = block_data.number;

        // Compute block rules for this block (block-scoped fork flags)
        self.block_rules = self.chain_config.as_ref().unwrap().rules(
            block_data.number,
            block_data.is_merge(),
            block_data.time,
        );

        // Handle flash block sequencing (validation + state setup)
        if let Some(fb) = &event.flash_block {
            self.handle_flash_block_start(fb, block_number);
        }

        firehose_info!(
            "block start (number={} hash={:?} flash_block={} has_snapshot={})",
            block_data.number,
            block_data.hash,
            self.is_flash_block(),
            self.snapshot_for_next_flash_block.is_some()
        );

        self.block_time = self.config.fire_block_time.map(|f| f(block_data));

        // Create protobuf block
        self.block = Some(Block {
            hash: block_data.hash.0.to_vec(),
            number: block_data.number,
            header: Some(self.new_block_header_from_block_data(&event.block)),
            ver: 5, // Protocol version 5
            size: block_data.size,
            ..Default::default()
        });

        // Add uncles
        let uncle_headers: Vec<_> = block_data
            .uncles
            .iter()
            .map(|uncle| self.new_block_header_from_uncle_data(uncle))
            .collect();

        if let Some(block) = &mut self.block {
            block.uncles.extend(uncle_headers);
        }

        // Set base fee
        if let Some(base_fee) = block_data.base_fee {
            self.block_base_fee = Some(base_fee);
        }

        // Populate EIP-4895 withdrawals into the block.
        if let Some(block) = &mut self.block {
            block.withdrawals = block_data
                .withdrawals
                .iter()
                .map(|w| Withdrawal {
                    index: w.index,
                    validator_index: w.validator_index,
                    address: w.address.0.to_vec(),
                    amount: w.amount,
                })
                .collect();
        }

        // Populate finality status
        if let Some(finalized) = event.finalized {
            self.block_finality
                .set_last_finalized_block(finalized.number);
        }

        // Restore state from flash block snapshot when starting a flash block iteration
        if self.is_flash_block() {
            self.restore_flash_block_snapshot();
        }
    }

    /// OnBlockEnd is called at the end of block processing
    pub fn on_block_end(&mut self, err: Option<&dyn std::error::Error>) {
        firehose_info!("block ending (err={:?})", err);
        self.warn_if_detached("on_block_end");

        if err.is_none() {
            // Validate state: Must be in block and not in transaction
            self.ensure_in_block_and_not_in_trx();

            // Capture per-block output context BEFORE resetBlock clears flash state.
            let printed_flash_block_index = crate::printer::compute_printed_flash_block_index(
                self.flash_block_index.as_ref(),
                self.flash_block_is_final,
            );
            let block_number = self.block.as_ref().map_or(0, |b| b.number);
            let lib_num = crate::printer::compute_lib_num(block_number, &self.block_finality);

            // Decide which emission path to use.
            let use_async = match &self.config.emission_mode {
                EmissionMode::Blocking => false,
                EmissionMode::Async { .. } => true,
                EmissionMode::Auto { live_threshold, .. } => {
                    // Use Async for historical blocks; Blocking for live tip.
                    self.block
                        .as_ref()
                        .map(|b| !is_live_block(b, *live_threshold))
                        .unwrap_or(false)
                }
            };

            // Flush block to firehose
            if let Some(block) = self.block.take() {
                if use_async {
                    let raw = RawBlock {
                        block_num: block.number,
                        block,
                        lib_num,
                        printed_flash_block_index,
                        block_time: self.block_time,
                    };
                    self.async_sender
                        .as_ref()
                        .expect("async_sender must be set when use_async=true")
                        .send(raw)
                        .expect("background writer thread has died");
                } else {
                    let mut writer = self.output_writer.lock().unwrap();
                    crate::printer::print_block_to_firehose(
                        &mut *writer,
                        block,
                        lib_num,
                        printed_flash_block_index,
                        self.block_time,
                    );
                    drop(writer);
                    // Update cursor file on the blocking path.
                    if let Some(path) = &self.config.cursor_path {
                        update_cursor_file(path, block_number);
                    }
                }
            }
        } else {
            // An error occurred, could have happened in transaction/call context
            // We must not check if in trx/call, only check in block
            self.ensure_in_block();

            // Discard any flash block snapshot for the failed block to avoid using
            // a corrupted partial state in the next iteration.
            if self.is_flash_block() {
                self.snapshot_for_next_flash_block = None;
            }
        }

        self.reset_block();
        self.reset_transaction();

        firehose_info!("block end");
    }

    /// Overrides the in-progress block's hash and state_root, and marks the current
    /// flashblock as the final partial for its block (`+1000` printed sentinel).
    ///
    /// Intended for the flashblock tracing path where the canonical block hash is only
    /// known **after** the EVM has executed all of the block's transactions and the
    /// post-execution state root has been computed — typically because the wire-level
    /// `diff.state_root` carried by the flashblock payload is null/zero and the sealed
    /// hash that would have come from `on_block_start` is therefore wrong.
    ///
    /// Call order:
    /// 1. `on_block_start` (populates the in-progress block with a placeholder hash).
    /// 2. EVM execution (inspector populates tx traces, balance/code changes, etc.).
    /// 3. `set_final_flash_block(recomputed_hash, recomputed_state_root)` — mutates the
    ///    in-progress block's `hash`, `header.hash`, and `header.state_root` in place
    ///    and flips `flash_block_is_final` so the next `on_block_end` flush prints
    ///    `idx + 1000` as the FIRE BLOCK index.
    /// 4. `on_block_end(None)` — flushes the block to firehose with the updated hash
    ///    and is_final-marked printed index.
    ///
    /// Mirrors `eth/tracers/firehose.go::SetFinalFlashBlock` in
    /// `streamingfast/go-ethereum`. A no-op when there is no in-progress block.
    pub fn set_final_flash_block(&mut self, block_hash: B256, state_root: B256) {
        self.flash_block_is_final = true;
        if let Some(block) = self.block.as_mut() {
            block.hash = block_hash.0.to_vec();
            if let Some(header) = block.header.as_mut() {
                header.hash = block_hash.0.to_vec();
                header.state_root = state_root.0.to_vec();
            }
        }
    }

    /// OnSkippedBlock is called for blocks that are skipped
    pub fn on_skipped_block(&mut self, event: BlockEvent) {
        // Validate we're not in a transaction (skipped blocks should never have transactions)
        if self.transaction.is_some() {
            self.panic_invalid_state(
                "OnSkippedBlock called while in transaction state - skipped blocks must have 0 transactions",
            );
        }

        // Trace the block as normal, the Firehose system will discard it if needed
        self.on_block_start(event);
        self.on_block_end(None);
    }

    /// OnClose is called when the tracer is being shut down
    pub fn on_close(&mut self) {
        // No concurrent flush queue in this version, nothing to clean up
    }

    /// Returns the block number last confirmed written to stdout, read from the
    /// cursor file if `cursor_path` is set.  Returns `None` if no cursor exists yet.
    pub fn last_confirmed_block(&self) -> Option<u64> {
        read_cursor_file(self.config.cursor_path.as_deref()?)
    }

    /// Returns a handle that, when dropped or `drain()`-ed, waits for the
    /// background writer to flush all pending blocks.
    /// Returns `None` when mode is `Blocking` (no background thread).
    ///
    /// After calling this method the tracer can no longer send blocks via the
    /// async path (the caller is responsible for not emitting further blocks
    /// after taking the handle).  The `Tracer::Drop` impl is a no-op for the
    /// writer thread once the handle has been taken.
    pub fn shutdown_handle(&mut self) -> Option<ShutdownHandle> {
        // Move the sender and thread handle out of self so that dropping the
        // ShutdownHandle is the sole event that signals EOF to the writer thread.
        let sender = self.async_sender.take()?;
        let thread = self.async_writer_thread.take();
        Some(ShutdownHandle { sender, thread })
    }

    /// Drain the background writer thread (blocking until it exits).
    /// Called internally by `Drop`.
    fn drain_writer_thread(&mut self) {
        // Drop our sender first so the writer thread sees EOF.
        drop(self.async_sender.take());
        if let Some(t) = self.async_writer_thread.take() {
            t.join().ok();
        }
    }

    // ============================================================================
    // Transaction Lifecycle Hooks
    // ============================================================================

    /// OnTxStart is called at the beginning of transaction execution
    pub fn on_tx_start(
        &mut self,
        event: TxEvent,
        state_reader: Option<Box<dyn StateReader + Send>>,
    ) {
        firehose_info!("trx start (hash={:?} type={})", event.hash, event.tx_type);

        // Validate state: Must be in block, not in transaction, not in call
        self.ensure_in_block_and_not_in_trx_and_not_in_call();

        // Store state reader for this transaction
        self.transaction_state_reader = state_reader;

        // Convert transaction type to protobuf enum
        use crate::pb::sf::ethereum::r#type::v2::transaction_trace::Type;
        let tx_type = match event.tx_type {
            TxType::Legacy => Type::TrxTypeLegacy as i32,
            TxType::AccessList => Type::TrxTypeAccessList as i32,
            TxType::DynamicFee => Type::TrxTypeDynamicFee as i32,
            TxType::Blob => Type::TrxTypeBlob as i32,
            TxType::SetCode => Type::TrxTypeSetCode as i32,
            TxType::AccountAbstraction => Type::TrxTypeAccountAbstraction as i32,
            TxType::OptimismPostExec => Type::TrxTypeOptimismPostExec as i32,
            TxType::OptimismDeposit => Type::TrxTypeOptimismDeposit as i32,
            TxType::Morph => Type::TrxTypeMorph as i32,
            TxType::MorphL1Message => Type::TrxTypeMorphL1Message as i32,
        };

        // Convert access list to protobuf format
        let access_list = event
            .access_list
            .iter()
            .map(|tuple| crate::pb::sf::ethereum::r#type::v2::AccessTuple {
                address: tuple.address.0.to_vec(),
                storage_keys: tuple
                    .storage_keys
                    .iter()
                    .map(|key| key.0.to_vec())
                    .collect(),
            })
            .collect();

        // Convert set code authorizations to protobuf format
        let set_code_authorizations = event
            .set_code_authorizations
            .iter()
            .map(|auth| {
                // Trim leading zeros from chain_id (matches Go's big.Int.Bytes() behavior)
                let chain_id_u256 = U256::from_be_bytes(auth.chain_id.0);
                let chain_id_bytes = chain_id_u256.to_be_bytes_trimmed_vec();

                // Recover authority (signer address) from signature
                let authority = crate::eip7702::recover_authority(
                    auth.chain_id,
                    auth.address,
                    auth.nonce,
                    auth.v,
                    auth.r,
                    auth.s,
                )
                .map(|addr| addr.0.to_vec());

                crate::pb::sf::ethereum::r#type::v2::SetCodeAuthorization {
                    chain_id: chain_id_bytes,
                    address: auth.address.0.to_vec(),
                    nonce: auth.nonce,
                    v: auth.v,
                    r: utils::normalize_signature_point(&auth.r.0).unwrap_or_default(),
                    s: utils::normalize_signature_point(&auth.s.0).unwrap_or_default(),
                    authority,
                    ..Default::default() // discarded will be set during validation
                }
            })
            .collect();

        // Convert blob hashes to protobuf format
        let blob_hashes = event
            .blob_hashes
            .iter()
            .map(|hash| hash.0.to_vec())
            .collect();

        // Compute effective gas price based on transaction type
        let effective_gas_price = compute_effective_gas_price(&event, self.block_base_fee);

        // Detect genesis synthetic transaction (hash=0, from=0, to=Some(0))
        // Genesis transactions have nil gas_price and value in protobuf (matching Golang)
        let is_genesis = self.block_is_genesis
            && event.hash == B256::ZERO
            && event.from == Address::ZERO
            && event.to == Some(Address::ZERO);

        // Create transaction trace (will be filled in as execution proceeds)
        let trx = TransactionTrace {
            begin_ordinal: self.block_ordinal.next(),
            r#type: tx_type,
            hash: event.hash.0.to_vec(),
            from: event.from.0.to_vec(),
            to: event.to.map(|a| a.0.to_vec()).unwrap_or_default(),
            nonce: event.nonce,
            gas_limit: event.gas,
            // Match streamingfast/go-ethereum (release/optimism-1.x-fh3.0) firehose.go:
            // a zero effective gas price is encoded as nil (omitted) rather than the
            // explicit "00" big-int. This is the OP deposit-tx case
            // (tx.gas_price()=None and max_fee_per_gas=None → effective price collapses to 0).
            gas_price: if is_genesis {
                None
            } else {
                utils::u256_to_protobuf(effective_gas_price)
            },
            value: if is_genesis {
                None
            } else {
                utils::u256_to_protobuf(event.value)
            },
            input: event.input.to_vec(),
            v: event.v.map(|v| v.to_vec()).unwrap_or_default(),
            r: utils::normalize_signature_point(&event.r.0).unwrap_or_default(),
            s: utils::normalize_signature_point(&event.s.0).unwrap_or_default(),
            max_fee_per_gas: event.max_fee_per_gas.and_then(utils::u256_to_protobuf),
            max_priority_fee_per_gas: event
                .max_priority_fee_per_gas
                .and_then(utils::u256_to_protobuf),
            access_list,
            blob_gas: if event.blob_hashes.is_empty() {
                None
            } else {
                Some(131072_u64 * event.blob_hashes.len() as u64)
            },
            blob_gas_fee_cap: event.blob_gas_fee_cap.and_then(utils::u256_to_protobuf),
            blob_hashes,
            set_code_authorizations,
            morph_trx_input: event.morph_trx_input,
            morph_l1_message_trx_input: event.morph_l1_message_trx_input,
            account_abstraction_trx_input: event.account_abstraction_trx_input,
            index: event.index,
            ..Default::default()
        };

        self.transaction = Some(trx);
    }

    /// OnTxEnd is called at the end of transaction execution
    pub fn on_tx_end(
        &mut self,
        receipt: Option<&ReceiptData>,
        err: Option<&dyn std::error::Error>,
    ) {
        let completed_trx = self.on_tx_end_detached(receipt, err);
        if let Some(block) = &mut self.block {
            block.transaction_traces.push(completed_trx);
        }
    }

    /// Ends the transaction like [`Self::on_tx_end`] but returns the completed trace instead of
    /// appending it to the block.
    ///
    /// This is how a tracer made by [`Self::detached`] hands its transactions over: the trace
    /// keeps the ordinals of this tracer and the values of `receipt`, which the detached tracer's
    /// integration gives relative to the transaction (index 0, `cumulative_gas_used` equal to the
    /// transaction's own gas, log `block_index` counted from 0), and
    /// [`Self::attach_transaction`] rebases them into the block.
    pub fn on_tx_end_detached(
        &mut self,
        receipt: Option<&ReceiptData>,
        err: Option<&dyn std::error::Error>,
    ) -> TransactionTrace {
        firehose_info!("trx ending (err={:?})", err);

        // Validate state: Must be in block and in transaction
        self.ensure_in_block_and_in_trx();

        self.flush_open_calls(0);

        let Some(trx) = self.transaction.take() else {
            self.panic_invalid_state("caller expected to be in transaction state but we were not");
        };
        let completed_trx = self.complete_transaction(trx, receipt, err);

        self.reset_transaction();

        firehose_info!("trx end");
        completed_trx
    }

    /// Appends a transaction trace completed by a detached tracer (see [`Self::detached`] and
    /// [`Self::on_tx_end_detached`]) to the block as the transaction at `placement`.
    ///
    /// Every ordinal of the trace is shifted so the trace follows the last ordinal of this block,
    /// and the block's ordinal counter continues after it. The transaction index, the receipt's
    /// `cumulative_gas_used` and the `block_index` of every committed log (in the calls and in
    /// the receipt) take the values of `placement`. During a flashblock continuation these get
    /// the same offsets `on_tx_end` applies to the receipt's values, so the integration supplies
    /// the values of its own executor on both paths. Logs of state-reverted calls keep the zero
    /// `block_index` the completion gave them.
    ///
    /// The traces must be attached in block order: `placement` must name the transaction after
    /// the last one in the block, with a cumulative gas no lower than its and the block's
    /// committed log count as its first log index, or this panics. Must be called between
    /// transactions: not inside a transaction, a call or a system call.
    pub fn attach_transaction(
        &mut self,
        mut trx: TransactionTrace,
        placement: TransactionPlacement,
    ) {
        firehose_info!(
            "attaching detached trx (index={} cumulative_gas_used={} log_index_start={})",
            placement.index,
            placement.cumulative_gas_used,
            placement.log_index_start
        );

        self.ensure_in_block_and_not_in_trx_and_not_in_call();

        let index = placement
            .index
            .saturating_add(self.flashblock_tx_index_offset);
        let cumulative_gas_used = placement
            .cumulative_gas_used
            .saturating_add(self.flashblock_cumulative_gas_offset);
        let log_index_start = placement
            .log_index_start
            .saturating_add(self.flashblock_log_block_index_offset);
        self.ensure_next_transaction_placement(index, cumulative_gas_used, log_index_start);

        let shift = (self.block_ordinal.peek() + 1).wrapping_sub(trx.begin_ordinal);
        rebase_ordinals(&mut trx, shift);
        self.block_ordinal.restore(trx.end_ordinal);

        trx.index = index;
        if let Some(receipt) = &mut trx.receipt {
            receipt.cumulative_gas_used = cumulative_gas_used;
            for log in &mut receipt.logs {
                log.block_index = log.block_index.saturating_add(log_index_start);
            }
        }
        for call in trx.calls.iter_mut().filter(|call| !call.state_reverted) {
            for log in &mut call.logs {
                log.block_index = log.block_index.saturating_add(log_index_start);
            }
        }

        if let Some(block) = &mut self.block {
            block.transaction_traces.push(trx);
        }
    }

    /// Panics unless a transaction at `index` with these block-cumulative values is the next
    /// transaction of the block, see [`Self::attach_transaction`].
    fn ensure_next_transaction_placement(
        &self,
        index: u32,
        cumulative_gas_used: u64,
        log_index_start: u32,
    ) {
        let Some(block) = &self.block else {
            return;
        };
        let traces = &block.transaction_traces;
        if index as usize != traces.len() {
            self.panic_invalid_state(format!(
                "detached transaction attached out of block order: placement index is {index} but the block has {} transactions",
                traces.len()
            ));
        }
        let last_cumulative_gas_used = traces
            .iter()
            .rev()
            .find_map(|trx| trx.receipt.as_ref())
            .map(|receipt| receipt.cumulative_gas_used)
            .unwrap_or(0);
        if cumulative_gas_used < last_cumulative_gas_used {
            self.panic_invalid_state(format!(
                "detached transaction attached out of block order: placement cumulative gas is {cumulative_gas_used} but the block's last transaction has {last_cumulative_gas_used}"
            ));
        }
        let committed_logs: u32 = traces
            .iter()
            .filter_map(|trx| trx.receipt.as_ref())
            .map(|receipt| receipt.logs.len() as u32)
            .sum();
        if log_index_start != committed_logs {
            self.panic_invalid_state(format!(
                "detached transaction attached out of block order: placement first log index is {log_index_start} but the block has {committed_logs} committed logs"
            ));
        }
    }

    /// Complete transaction processing (matching Golang completeTransaction)
    fn complete_transaction(
        &mut self,
        mut trx: TransactionTrace,
        receipt: Option<&ReceiptData>,
        _err: Option<&dyn std::error::Error>,
    ) -> TransactionTrace {
        firehose_info!("completing transaction (call_count={})", trx.calls.len());

        if trx.calls.is_empty() {
            // Bad block or misconfigured - terminate immediately
            trx.end_ordinal = self.block_ordinal.next();
            return trx;
        }

        // Step 1: Sort calls by index (MUST happen first)
        trx.calls.sort_by(|a, b| a.index.cmp(&b.index));

        // An account abstraction transaction can fail in one phase and keep the state of the
        // phases that committed before it, so its root call is never failed (see
        // `link_account_abstraction_phase_calls`).
        let is_account_abstraction =
            trx.r#type == transaction_trace::Type::TrxTypeAccountAbstraction as i32;

        // A MorphTx paying with an ERC-20 fee token wraps its fee deduction, main call, and fee
        // refund under a synthetic root call (`calls[0]`) that is never reverted, pointing
        // `MorphTrxOutput.main_call_index` at the depth-1 main call.
        let main_call_pos = (trx.r#type == transaction_trace::Type::TrxTypeMorph as i32)
            .then(|| {
                receipt
                    .and_then(|r| r.morph_trx_output.as_ref())
                    .map(|o| o.main_call_index)
                    .filter(|&idx| idx > 0)
            })
            .flatten()
            .and_then(|idx| trx.calls.iter().position(|c| c.index == idx))
            .unwrap_or(0);
        let has_wrapped_morph_root = main_call_pos > 0;

        // Step 2: Get main call revert state (root call unless wrapped by Morph token-fee layout)
        let main_call_reverted = trx
            .calls
            .get(main_call_pos)
            .map(|c| c.status_reverted)
            .unwrap_or(false);

        // Step 3: Move any remaining deferred state to root call
        if !self.deferred_call_state.is_empty() {
            if let Some(root_call) = trx.calls.first_mut() {
                if let Err(e) = self
                    .deferred_call_state
                    .maybe_populate_call_and_reset("root", root_call)
                {
                    panic!("failed to populate deferred state on tx end: {}", e);
                }
                // Re-order: the merge appends deferred changes after the call's own.
                if self.config.chain_client.has_unordered_state_changes() {
                    Self::order_unordered_state_changes(root_call);
                }
            }
        }

        // Step 3.4: Drop the keccak preimages that explain no storage change. Every storage
        // change of the transaction is attached to its calls once deferred state is moved.
        keccak_filter::attach_storage_slot_preimages(
            &mut trx.calls,
            &mut self.transaction_keccak_preimages,
        );

        // Step 3.5: Discard SetCode authorizations that don't have corresponding nonce changes
        // (matching native tracer's discardUncommittedSetCodeAuthorization)
        // This MUST happen BEFORE deferred state is populated, since we need to check
        // the initial deferred state that was already transferred into the root call
        Self::discard_uncommitted_set_code_authorizations(&mut trx);

        // Step 4: Populate receipt data (BEFORE state reverted)
        if let Some(receipt) = receipt {
            // `flashblock_tx_index_offset` is the count of transactions that
            // already landed in `block.transaction_traces` (via
            // `restore_flash_block_snapshot`) from prior flash-block iterations
            // of this block. For regular (non-flash) blocks and the first
            // iteration of a flash-block sequence the offset is 0, so this
            // matches what `receipt.transaction_index` already is.
            trx.index = receipt
                .transaction_index
                .saturating_add(self.flashblock_tx_index_offset);
            trx.gas_used = receipt.gas_used;
            let mut trx_receipt = self.new_receipt_from_data(receipt, trx.r#type);
            if is_account_abstraction {
                trx_receipt.account_abstraction_trx_output =
                    self.transaction_account_abstraction_trx_output.clone();
            }
            trx.receipt = Some(trx_receipt);

            // Set transaction status based on receipt
            if receipt.status == 1 {
                trx.status =
                    crate::pb::sf::ethereum::r#type::v2::TransactionTraceStatus::Succeeded as i32;
            } else {
                trx.status =
                    crate::pb::sf::ethereum::r#type::v2::TransactionTraceStatus::Failed as i32;
            }
        }

        // Step 4.5: Reth-specific reconciliation — revm's inspector `call_end` hook
        // may report the main call as successful even when the transaction actually
        // failed (e.g., out-of-gas). In Geth, `OnExit` receives the EVM-level error
        // directly, but revm determines failure at the executor level. When the receipt
        // says failure but the main call wasn't marked as failed, reconcile here.
        if self.config.chain_client == config::ChainClient::Reth && !is_account_abstraction {
            if let Some(receipt) = receipt {
                if receipt.status != 1 {
                    if let Some(main_call) = trx.calls.get_mut(main_call_pos) {
                        if !main_call.status_failed {
                            main_call.status_failed = true;
                            main_call.failure_reason = "out of gas".to_string();
                        }
                    }
                }
            }
        }

        // Step 5: Check if main call reverted (overrides receipt status)
        if main_call_reverted && !self.block_rules.is_optimism && !is_account_abstraction {
            trx.status =
                crate::pb::sf::ethereum::r#type::v2::TransactionTraceStatus::Reverted as i32;
        }

        // Step 6: Copy main call's return data (and deployed CREATE address when wrapped) to transaction
        if let Some(main_call) = trx.calls.get(main_call_pos) {
            trx.return_data = main_call.return_data.clone();
            if has_wrapped_morph_root
                && main_call.call_type
                    == crate::pb::sf::ethereum::r#type::v2::CallType::Create as i32
                && trx.to.is_empty()
            {
                trx.to = main_call.address.clone();
            }
        }

        // Step 7: Populate StateReverted for all calls
        if is_account_abstraction || has_wrapped_morph_root {
            if let Some(root_call) = trx.calls.first_mut() {
                root_call.status_failed = false;
                root_call.status_reverted = false;
                root_call.failure_reason.clear();
            }
        }
        Self::populate_state_reverted(&mut trx);
        if is_account_abstraction {
            self.link_account_abstraction_phase_calls(&mut trx);
        }

        // Step 8: Remove BlockIndex from logs in reverted calls
        Self::remove_log_block_index_on_state_reverted_calls(&mut trx);

        // Step 9: Assign ordinals and indexes to receipt logs from call logs
        Self::assign_ordinal_and_index_to_receipt_logs(&mut trx);

        // Step 10: Set end ordinal
        trx.end_ordinal = self.block_ordinal.next();

        trx
    }

    /// Assign ordinal and index from call logs to receipt logs
    /// (matching Golang assignOrdinalAndIndexToReceiptLogs)
    fn assign_ordinal_and_index_to_receipt_logs(trx: &mut TransactionTrace) {
        // Collect all logs from non-reverted calls
        let mut call_logs: Vec<&crate::pb::sf::ethereum::r#type::v2::Log> = Vec::new();
        for call in &trx.calls {
            if call.state_reverted {
                continue;
            }
            call_logs.extend(call.logs.iter());
        }

        // Sort call logs by ordinal to ensure correct ordering
        call_logs.sort_by(|a, b| a.ordinal.cmp(&b.ordinal));

        // Get receipt logs (mutable)
        let receipt_logs = if let Some(receipt) = &mut trx.receipt {
            &mut receipt.logs
        } else {
            return; // No receipt, nothing to do
        };

        // Hotfix escape hatch: when FIREHOSE_TRACER_IGNORE_LOG_MISMATCH is set, log
        // instead of panicking on log inconsistencies and skip ordinal assignment.
        let ignore_mismatch = std::env::var_os("FIREHOSE_TRACER_IGNORE_LOG_MISMATCH").is_some();

        // Validate counts match
        if call_logs.len() != receipt_logs.len() {
            if ignore_mismatch {
                tracing::warn!(
                    call_logs = call_logs.len(),
                    receipt_logs = receipt_logs.len(),
                    "mismatch between call logs and receipt logs, ignoring (FIREHOSE_TRACER_IGNORE_LOG_MISMATCH set)"
                );
                return;
            }
            panic!(
                "mismatch between call logs and receipt logs: transaction has {} call logs but {} receipt logs",
                call_logs.len(),
                receipt_logs.len()
            );
        }

        // Copy ordinal and index from call logs to receipt logs
        for (i, call_log) in call_logs.iter().enumerate() {
            let receipt_log = &mut receipt_logs[i];

            // Validate BlockIndex matches
            if call_log.block_index != receipt_log.block_index {
                if ignore_mismatch {
                    tracing::warn!(
                        index = i,
                        call_log_block_index = call_log.block_index,
                        receipt_log_block_index = receipt_log.block_index,
                        "mismatch between call log and receipt log BlockIndex, ignoring (FIREHOSE_TRACER_IGNORE_LOG_MISMATCH set)"
                    );
                    return;
                }
                panic!(
                    "mismatch between call log and receipt log BlockIndex at index {}: call log has {} but receipt log has {}",
                    i, call_log.block_index, receipt_log.block_index
                );
            }

            // Assign ordinal and index
            receipt_log.ordinal = call_log.ordinal;
            receipt_log.index = call_log.index;
        }
    }

    /// Populate StateReverted field on all calls based on parent state and status
    /// (matching Golang populateStateReverted)
    fn populate_state_reverted(trx: &mut TransactionTrace) {
        // Match native tracer logic: StateReverted is set if parent is reverted OR call failed
        // Calls are ordered by index, so we see parents before children
        for i in 0..trx.calls.len() {
            let parent_reverted = if trx.calls[i].parent_index > 0 {
                let parent_idx = (trx.calls[i].parent_index - 1) as usize;
                trx.calls[parent_idx].state_reverted
            } else {
                false
            };

            let status_failed = trx.calls[i].status_failed;
            trx.calls[i].state_reverted = parent_reverted || status_failed;
        }
    }

    /// Links each signed call of an account abstraction transaction to the call that executed it
    /// (`AccountAbstractionCallInput.call_index`) and reverts the calls of the phase that failed.
    ///
    /// The executed calls are the children of the root call, in index order. Every call of a
    /// committed phase executed. The phase that failed, phase `committed_phases`, executed its
    /// leading calls up to the one that reverted, or none when the protocol refused to dispatch
    /// it, and no later phase executed. That phase is rolled back after its calls returned, so
    /// those calls and everything below them are marked `state_reverted` here, even the ones
    /// that succeeded.
    ///
    /// Must run after `populate_state_reverted`, which recomputes the flag from call statuses.
    fn link_account_abstraction_phase_calls(&self, trx: &mut TransactionTrace) {
        let Some(committed_phases) = self
            .transaction_account_abstraction_trx_output
            .as_ref()
            .map(|output| output.committed_phases)
        else {
            self.panic_invalid_state(
                "account abstraction transaction completed without its receipt output, \
                 set_account_abstraction_trx_output must be called before on_tx_end",
            );
        };
        let root_index = trx.calls[0].index;
        let mut executed = trx
            .calls
            .iter()
            .filter(|call| call.parent_index == root_index)
            .map(|call| call.index)
            .collect::<Vec<_>>()
            .into_iter();

        let Some(input) = trx.account_abstraction_trx_input.as_mut() else {
            self.panic_invalid_state(
                "account abstraction transaction has no account_abstraction_trx_input",
            );
        };
        if committed_phases > input.call_phases.len() as u64 {
            self.panic_invalid_state(format!(
                "account abstraction transaction committed {} phases out of {}",
                committed_phases,
                input.call_phases.len()
            ));
        }

        let mut reverted = std::collections::HashSet::new();
        for (phase_index, phase) in input.call_phases.iter_mut().enumerate() {
            let phase_index = phase_index as u64;
            if phase_index > committed_phases {
                break;
            }
            for call in &mut phase.calls {
                match executed.next() {
                    Some(index) => {
                        call.call_index = index;
                        if phase_index == committed_phases {
                            reverted.insert(index);
                        }
                    }
                    None if phase_index == committed_phases => break,
                    None => self.panic_invalid_state(format!(
                        "committed phase {} of account abstraction transaction has a call \
                         that did not execute",
                        phase_index
                    )),
                }
            }
        }
        if executed.next().is_some() {
            self.panic_invalid_state(
                "account abstraction transaction executed more calls than its phases list",
            );
        }

        // Calls are sorted by index, so a parent is seen before its children.
        for call in &mut trx.calls {
            if reverted.contains(&call.index) || reverted.contains(&call.parent_index) {
                call.state_reverted = true;
                reverted.insert(call.index);
            }
        }
    }

    /// Remove BlockIndex from logs in reverted calls
    /// (matching Golang removeLogBlockIndexOnStateRevertedCalls)
    /// Logs in reverted calls should have BlockIndex set to 0 since they don't make it into the final state
    fn remove_log_block_index_on_state_reverted_calls(trx: &mut TransactionTrace) {
        for call in &mut trx.calls {
            if call.state_reverted {
                for log in &mut call.logs {
                    log.block_index = 0;
                }
            }
        }
    }

    /// Discard SetCode authorizations that don't have corresponding nonce changes
    /// (matching Golang discardUncommittedSetCodeAuthorizations)
    ///
    /// Per EIP-7702, when an authorization is applied, the authorizer's nonce is incremented.
    /// If we don't see this nonce change, it means the authorization was not actually applied
    /// (e.g., wrong nonce, already used, validation failed in EVM, etc.)
    fn discard_uncommitted_set_code_authorizations(trx: &mut TransactionTrace) {
        if trx.set_code_authorizations.is_empty() {
            return;
        }

        // Get root call (first call in sorted list)
        let root_call = match trx.calls.first() {
            Some(call) => call,
            None => return, // No calls, nothing to do
        };

        // Build a set to track which nonce changes we've used
        // (each nonce change can only match one authorization)
        use std::collections::HashSet;
        let mut used_nonce_change_indices: HashSet<usize> = HashSet::new();

        // Helper closure to find a matching nonce change for an authorization
        let find_nonce_change = |authority: &[u8], nonce: u64, used: &mut HashSet<usize>| -> bool {
            for (i, change) in root_call.nonce_changes.iter().enumerate() {
                if change.old_value == nonce
                    && change.new_value == nonce + 1
                    && change.address == authority
                    && !used.contains(&i)
                {
                    used.insert(i);
                    return true;
                }
            }
            false
        };

        // Check each authorization for a matching nonce change
        for auth in &mut trx.set_code_authorizations {
            // Check if authority is present
            let authority_bytes = match &auth.authority {
                Some(bytes) if !bytes.is_empty() => bytes.as_slice(),
                _ => {
                    // No authority (signature recovery failed) - mark as discarded
                    auth.discarded = true;
                    continue;
                }
            };

            // Look for nonce change matching this authorization
            if !find_nonce_change(authority_bytes, auth.nonce, &mut used_nonce_change_indices) {
                // No matching nonce change found - authorization was not applied
                firehose_debug!(
                    "discarded SetCode authorization: no matching nonce change (authority={} nonce={})",
                    hex::encode(authority_bytes),
                    auth.nonce
                );
                auth.discarded = true;
            }
        }
    }

    /// Create receipt from receipt data (matching Golang newReceiptFromData)
    fn new_receipt_from_data(
        &self,
        receipt: &ReceiptData,
        tx_type: i32,
    ) -> crate::pb::sf::ethereum::r#type::v2::TransactionReceipt {
        use crate::pb::sf::ethereum::r#type::v2::{Log, TransactionReceipt};

        let mut r = TransactionReceipt {
            // `flashblock_cumulative_gas_offset` carries the cumulative_gas_used
            // of the *last* transaction restored from prior flash-block
            // iterations. Adding the EVM's per-iteration value yields the
            // canonical cumulative-across-block total. 0 for regular blocks
            // and the first iteration of a flash-block sequence.
            cumulative_gas_used: receipt
                .cumulative_gas_used
                .saturating_add(self.flashblock_cumulative_gas_offset),
            logs_bloom: receipt.logs_bloom.to_vec(),
            state_root: receipt
                .state_root
                .as_ref()
                .map(|b| b.to_vec())
                .unwrap_or_default(),
            logs: Vec::new(),
            blob_gas_used: None,
            blob_gas_price: None,
            morph_trx_output: receipt.morph_trx_output.clone(),
            account_abstraction_trx_output: None,
        };

        // Add EIP-4844 blob fields for blob transactions (type 3)
        use crate::pb::sf::ethereum::r#type::v2::transaction_trace::Type;
        if tx_type == Type::TrxTypeBlob as i32 {
            r.blob_gas_used = Some(receipt.blob_gas_used);
            r.blob_gas_price = receipt
                .blob_gas_price
                .and_then(crate::utils::u256_to_protobuf);
        }

        // Add logs from receipt
        for log in &receipt.logs {
            let pb_log = Log {
                address: log.address.0.to_vec(),
                topics: log.topics.iter().map(|t| t.0.to_vec()).collect(),
                data: log.data.to_vec(),
                index: 0, // Will be assigned later
                // Match the offset applied to call-side logs in `on_log` so
                // the receipt's logs carry cumulative-across-block
                // block_index values consistent with the call-side ones.
                // The `assign_ordinal_and_index_to_receipt_logs` validator
                // panics if call_log.block_index != receipt_log.block_index.
                block_index: log
                    .block_index
                    .saturating_add(self.flashblock_log_block_index_offset),
                ordinal: 0, // Will be assigned later
            };
            r.logs.push(pb_log);
        }

        r
    }

    // ============================================================================
    // Call Lifecycle Hooks
    // ============================================================================

    /// on_call records a complete call frame in one shot. The enter is processed
    /// immediately; the exit is deferred until the next call at the same or
    /// shallower depth arrives, or until flush_open_calls is called explicitly
    pub fn on_call(
        &mut self,
        depth: i32,
        opcode: u8,
        from: Address,
        to: Address,
        input: &[u8],
        gas: u64,
        value: U256,
        output: Vec<u8>,
        gas_used: u64,
        err: Option<super::types::StringError>,
        is_last: bool,
    ) {
        // Close any open calls at depth >= incoming depth before opening the new one
        let mut open_calls = std::mem::take(&mut self.open_calls);
        open_calls.flush_at_or_below(depth, self);
        self.open_calls = open_calls;

        if opcode == Opcode::SelfDestruct as u8 {
            // SELFDESTRUCT is atomic: enter as CALL, emit the opcode, exit immediately
            self.on_call_enter(depth, Opcode::Call as u8, from, to, input, gas, value);
            self.on_opcode(
                0,
                Opcode::SelfDestruct as u8,
                gas,
                gas_used,
                &[],
                depth,
                None,
            );
            let failed = err.is_some();
            self.on_call_exit(
                depth,
                &output,
                gas_used,
                err.as_ref().map(|e| e as &dyn std::error::Error),
                failed,
            );
        } else {
            self.on_call_enter(depth, opcode, from, to, input, gas, value);

            // Successful CREATE: emit code change
            let is_create = opcode == Opcode::Create as u8 || opcode == Opcode::Create2 as u8;
            if is_create && err.is_none() && !output.is_empty() {
                let empty_hash = utils::hash_bytes(&[]);
                let new_hash = utils::hash_bytes(&output);
                self.on_code_change(to, empty_hash, new_hash, &[], &output);
            }

            self.open_calls.push(OpenCall {
                depth,
                output,
                gas_used,
                error: err,
            });
        }

        if is_last {
            self.flush_open_calls(0);
        }
    }

    pub fn flush_open_calls(&mut self, min_depth: i32) {
        let mut open_calls = std::mem::take(&mut self.open_calls);
        open_calls.flush(min_depth, self);
        self.open_calls = open_calls;
    }

    /// OnCallEnter is called when entering a call
    pub fn on_call_enter(
        &mut self,
        depth: i32,
        typ: u8,
        from: Address,
        to: Address,
        input: &[u8],
        gas: u64,
        value: U256,
    ) {
        firehose_debug!(
            "call enter (depth={} type={} from={:?} to={:?})",
            depth,
            typ,
            from,
            to
        );

        // Handle SELFDESTRUCT specially
        if typ == Opcode::SelfDestruct as u8 {
            // SELFDESTRUCT opcode
            self.latest_call_enter_suicided = true;
            self.latest_call_enter_suicided_depth = depth;
            firehose_debug!("SELFDESTRUCT opcode: set latestCallEnterSuicided flag");
            return;
        }

        // Internal calls past the transaction's input limit record only their selector, see
        // call_data_limit. The root call is never truncated.
        let recorded_input = if self.call_stack.has_active_call() {
            let recorded = if self.transaction_call_input_bytes
                > call_data_limit::MAX_CALL_INPUT_BYTES_PER_TX
            {
                self.truncated_call_input(input)
            } else {
                input
            };
            self.transaction_call_input_bytes += input.len();
            recorded
        } else {
            input
        };

        // Create call (will be pushed to stack)
        let mut call = Call {
            begin_ordinal: self.block_ordinal.next(),
            call_type: self.opcode_to_call_type(typ),
            caller: from.0.to_vec(),
            address: to.0.to_vec(),
            value: utils::u256_to_protobuf(value),
            gas_limit: gas,
            input: recorded_input.to_vec(),
            input_truncated: recorded_input.len() < input.len(),
            ..Default::default()
        };

        // Move deferred state to this call if it's the first call
        if depth == 0 {
            if let Err(e) = self
                .deferred_call_state
                .maybe_populate_call_and_reset("enter", &mut call)
            {
                panic!("failed to populate deferred state on call enter: {}", e);
            }

            // For root CREATE/CREATE2, patch the transaction's "to" with the deployed address if it hasn't been set yet
            let is_create =
                call.call_type == crate::pb::sf::ethereum::r#type::v2::CallType::Create as i32;
            if is_create {
                if let Some(trx) = self.transaction.as_mut() {
                    if trx.to.is_empty() {
                        trx.to = to.0.to_vec();
                    }
                }
            }
        }

        // EIP-7702: Detect delegation designators in account code (Prague fork)
        // Check if account code contains delegation bytecode (0xef0100 + address)
        if self.block_rules.is_prague
            && !self.in_system_call
            && !self.block_is_genesis
            && call.call_type != crate::pb::sf::ethereum::r#type::v2::CallType::Create as i32
        {
            // Get code from state reader if available
            if let Some(state_reader) = &self.transaction_state_reader {
                let code: alloy_primitives::Bytes = state_reader.get_code(to);
                if !code.is_empty() {
                    // ParseDelegation returns (address, true) if valid delegation
                    if let Some(target) = Self::parse_delegation(&code) {
                        firehose_debug!(
                            "call resolved delegation (from={:?}, delegates_to={:?})",
                            from,
                            target
                        );
                        call.address_delegates_to = Some(target.0.to_vec());
                    }
                }
            }
        }

        self.call_stack.push(call);
    }

    /// The recorded part of an internal call input once the transaction's earlier internal calls
    /// have passed more than [`call_data_limit::MAX_CALL_INPUT_BYTES_PER_TX`] of input. Logs the
    /// first time per transaction.
    #[cold]
    #[inline(never)]
    fn truncated_call_input<'i>(&mut self, input: &'i [u8]) -> &'i [u8] {
        if !self.transaction_call_input_truncation_logged {
            self.transaction_call_input_truncation_logged = true;
            tracing::warn!(
                block = self.block.as_ref().map_or(0, |b| b.number),
                transaction = %self.current_transaction_hash(),
                limit = call_data_limit::MAX_CALL_INPUT_BYTES_PER_TX,
                "internal calls passed more input than the per-transaction limit, recording only the selector of later call inputs"
            );
        }
        call_data_limit::four_bytes(input)
    }

    /// The recorded part of an internal call's return data once the transaction's earlier internal
    /// calls have returned more than [`call_data_limit::MAX_RETURN_DATA_BYTES_PER_TX`]: nothing.
    /// Logs the first time per transaction.
    #[cold]
    #[inline(never)]
    fn truncated_return_data<'o>(&mut self, output: &'o [u8]) -> &'o [u8] {
        if !self.transaction_return_data_truncation_logged {
            self.transaction_return_data_truncation_logged = true;
            tracing::warn!(
                block = self.block.as_ref().map_or(0, |b| b.number),
                transaction = %self.current_transaction_hash(),
                limit = call_data_limit::MAX_RETURN_DATA_BYTES_PER_TX,
                "internal calls returned more data than the per-transaction limit, leaving out the return data of later calls"
            );
        }
        &output[..0]
    }

    /// Hex hash of the transaction being traced, empty for a system call.
    fn current_transaction_hash(&self) -> String {
        self.transaction
            .as_ref()
            .map_or_else(String::new, |trx| hex::encode(&trx.hash))
    }

    /// parse_delegation tries to parse a delegation designator from bytecode
    /// EIP-7702: Delegation format is 0xef0100 + 20-byte address (23 bytes total)
    fn parse_delegation(code: &[u8]) -> Option<Address> {
        const DELEGATION_PREFIX: [u8; 3] = [0xef, 0x01, 0x00];

        if code.len() != 23 || !code.starts_with(&DELEGATION_PREFIX) {
            return None;
        }

        // Extract address bytes (last 20 bytes)
        let addr_bytes = &code[DELEGATION_PREFIX.len()..];
        Some(Address::from_slice(addr_bytes))
    }

    /// OnCallExit is called when exiting a call
    pub fn on_call_exit(
        &mut self,
        depth: i32,
        output: &[u8],
        gas_used: u64,
        err: Option<&dyn std::error::Error>,
        reverted: bool,
    ) {
        // Handle SELFDESTRUCT exit
        if self.latest_call_enter_suicided {
            firehose_debug!("skipping OnCallExit for SELFDESTRUCT opcode");
            self.latest_call_enter_suicided = false;
            return;
        }

        // Ensure we're in a valid state
        self.ensure_in_block_and_in_trx_and_in_call();

        // Pop call from stack
        if let Some(mut call) = self.call_stack.pop() {
            firehose_debug!(
                "call exit (depth={} gas_used={} err={:?})",
                depth,
                gas_used,
                err
            );

            call.gas_consumed = gas_used;

            // For CREATE calls, don't set return data (matching Golang tracer line ~1437)
            // CREATE calls receive the contract code as output but it's NOT stored in ReturnData
            if call.call_type != crate::pb::sf::ethereum::r#type::v2::CallType::Create as i32 {
                // Internal calls past the transaction's return data limit record none, see
                // call_data_limit. The root call is never truncated.
                let recorded_output = if call.depth > 0 {
                    let recorded = if self.transaction_return_data_bytes
                        > call_data_limit::MAX_RETURN_DATA_BYTES_PER_TX
                    {
                        self.truncated_return_data(output)
                    } else {
                        output
                    };
                    self.transaction_return_data_bytes += output.len();
                    recorded
                } else {
                    output
                };
                call.return_data = recorded_output.to_vec();
                call.return_data_truncated = recorded_output.len() < output.len();
            }

            // Handle errors
            if reverted {
                let failure_reason = if let Some(e) = err {
                    e.to_string()
                } else {
                    String::new()
                };

                call.failure_reason = failure_reason;
                call.status_failed = true;

                // Match native tracer logic: We also treat ErrInsufficientBalance and
                // ErrDepth as reverted in Firehose model because they do not cost any gas.
                call.status_reverted = if let Some(e) = err {
                    utils::error_is_string(e, utils::TEXT_EXECUTION_REVERTED_ERR)
                        || utils::error_is_string(e, utils::TEXT_INSUFFICIENT_BALANCE_TRANSFER_ERR)
                        || utils::error_is_string(e, utils::TEXT_MAX_CALL_DEPTH_ERR)
                } else {
                    false
                };
            }

            call.end_ordinal = self.block_ordinal.next();

            if self.config.chain_client.has_unordered_state_changes() {
                Self::order_unordered_state_changes(&mut call);
            }

            // Append to transaction calls
            if let Some(trx) = &mut self.transaction {
                trx.calls.push(call);
            }
        }
    }

    // ============================================================================
    // State Change Hooks
    // ============================================================================

    /// OnBalanceChange is called when an account balance changes
    pub fn on_balance_change(
        &mut self,
        addr: Address,
        old_balance: U256,
        new_balance: U256,
        reason: crate::pb::sf::ethereum::r#type::v2::balance_change::Reason,
    ) {
        firehose_trace!(
            "balance changed (address={:?} old_balance={} new_balance={} reason={:?})",
            addr,
            old_balance,
            new_balance,
            reason
        );

        // Ignore unspecified reasons
        if reason == crate::pb::sf::ethereum::r#type::v2::balance_change::Reason::Unknown {
            return;
        }

        // Skip no-op changes where old and new balances are equal
        if old_balance == new_balance {
            return;
        }

        self.ensure_in_block_or_trx();

        let change = crate::pb::sf::ethereum::r#type::v2::BalanceChange {
            ordinal: self.block_ordinal.next(),
            address: addr.0.to_vec(),
            old_value: utils::u256_to_protobuf(old_balance),
            new_value: utils::u256_to_protobuf(new_balance),
            reason: reason.into(),
        };

        // In transaction context - attach to call or defer
        if self.transaction.is_some() {
            if let Some(active_call) = self.call_stack.peek_mut() {
                active_call.balance_changes.push(change);
            } else {
                self.deferred_call_state.add_balance_change(change);
            }
        } else {
            // Block-level balance change
            self.warn_if_detached("on_balance_change");
            if let Some(block) = &mut self.block {
                block.balance_changes.push(change);
            }
        }
    }

    /// OnNonceChange is called when an account nonce changes
    pub fn on_nonce_change(&mut self, addr: Address, old_nonce: u64, new_nonce: u64) {
        firehose_debug!(
            "nonce changed (address={:?} prev_nonce={} new_nonce={})",
            addr,
            old_nonce,
            new_nonce
        );

        if old_nonce == new_nonce {
            return;
        }

        self.ensure_in_block_and_in_trx();

        let change = crate::pb::sf::ethereum::r#type::v2::NonceChange {
            address: addr.0.to_vec(),
            old_value: old_nonce,
            new_value: new_nonce,
            ordinal: self.block_ordinal.next(),
        };

        if let Some(active_call) = self.call_stack.peek_mut() {
            active_call.nonce_changes.push(change);
        } else {
            self.deferred_call_state.add_nonce_change(change);
        }
    }

    /// OnCodeChange is called when contract code changes
    pub fn on_code_change(
        &mut self,
        addr: Address,
        prev_code_hash: B256,
        new_code_hash: B256,
        old_code: &[u8],
        new_code: &[u8],
    ) {
        firehose_debug!(
            "code changed (address={:?} prev_hash={:?} new_hash={:?})",
            addr,
            prev_code_hash,
            new_code_hash
        );

        if prev_code_hash == new_code_hash {
            return;
        }

        self.ensure_in_block_or_trx();

        let change = crate::pb::sf::ethereum::r#type::v2::CodeChange {
            address: addr.0.to_vec(),
            old_hash: prev_code_hash.0.to_vec(),
            old_code: old_code.to_vec(),
            new_hash: new_code_hash.0.to_vec(),
            new_code: new_code.to_vec(),
            ordinal: self.block_ordinal.next(),
        };

        // In transaction context - attach to call or defer
        if self.transaction.is_some() {
            if let Some(active_call) = self.call_stack.peek_mut() {
                // Ignore code changes from suicide if there was previous code
                if active_call.suicide && !old_code.is_empty() && new_code.is_empty() {
                    firehose_debug!("ignoring code change due to suicide");
                    return;
                }
                active_call.code_changes.push(change);
            } else {
                self.deferred_call_state.add_code_change(change);
            }
        } else {
            // Block-level code change
            self.warn_if_detached("on_code_change");
            if let Some(block) = &mut self.block {
                block.code_changes.push(change);
            }
        }
    }

    /// OnStorageChange is called when contract storage changes
    /// Give a call's unordered state changes a stable order.
    ///
    /// Collections whose order is meaningful (logs, gas changes, EIP-7702 paired nonce/code)
    /// are left alone.
    fn order_unordered_state_changes(call: &mut crate::pb::sf::ethereum::r#type::v2::Call) {
        sort_keeping_ordinals(
            &mut call.storage_changes,
            |c| c.ordinal,
            |c, o| c.ordinal = o,
            |a, b| a.address.cmp(&b.address).then_with(|| a.key.cmp(&b.key)),
        );
    }

    pub fn on_storage_change(
        &mut self,
        addr: Address,
        slot: B256,
        old_value: B256,
        new_value: B256,
    ) {
        firehose_trace!("storage changed (address={:?} key={:?})", addr, slot);

        if old_value == new_value {
            return;
        }

        self.ensure_in_block_and_in_trx();

        let change = crate::pb::sf::ethereum::r#type::v2::StorageChange {
            address: addr.0.to_vec(),
            key: slot.0.to_vec(),
            old_value: old_value.0.to_vec(),
            new_value: new_value.0.to_vec(),
            ordinal: self.block_ordinal.next(),
        };

        if let Some(active_call) = self.call_stack.peek_mut() {
            active_call.storage_changes.push(change);
        } else {
            self.deferred_call_state.add_storage_change(change);
        }
    }

    // ============================================================================
    // Other Hooks
    // ============================================================================

    /// OnLog is called when a log event is emitted
    pub fn on_log(&mut self, addr: Address, topics: &[B256], data: &[u8], block_index: u32) {
        firehose_trace!(
            "log emitted (address={:?} topics={} data_len={})",
            addr,
            topics.len(),
            data.len()
        );

        self.ensure_in_block_and_in_trx();

        let pb_log = crate::pb::sf::ethereum::r#type::v2::Log {
            address: addr.0.to_vec(),
            data: data.to_vec(),
            index: self.transaction_log_index,
            // `flashblock_log_block_index_offset` is the cumulative log count
            // from prior flash-block iterations of this block (restored in
            // `restore_flash_block_snapshot`). The EVM's per-iteration
            // `block_index` is offset here so call-side logs match the
            // similarly-offset receipt-side logs constructed in
            // `new_receipt_from_data` — the
            // `assign_ordinal_and_index_to_receipt_logs` validation panics if
            // the two diverge. 0 for non-flash blocks and the first iteration
            // of a flash-block sequence.
            block_index: block_index.saturating_add(self.flashblock_log_block_index_offset),
            ordinal: self.block_ordinal.next(),
            topics: topics.iter().map(|t| t.0.to_vec()).collect(),
        };
        self.transaction_log_index += 1;

        if let Some(active_call) = self.call_stack.peek_mut() {
            active_call.logs.push(pb_log);
        } else {
            self.deferred_call_state.add_logs(pb_log);
        }
    }

    /// OnOpcode is called for each opcode executed
    pub fn on_opcode(
        &mut self,
        _pc: u64,
        op: u8,
        gas: u64,
        cost: u64,
        _data: &[u8],
        _depth: i32,
        err: Option<&dyn std::error::Error>,
    ) {
        firehose_trace_full!(
            "on opcode (op={} gas={} cost={} err={})",
            OpCodeView(op),
            gas,
            cost,
            err.map(|e| e.to_string())
                .unwrap_or_else(|| "<nil>".to_string())
        );

        if self.call_stack.peek().is_none() {
            return;
        }

        // Set ExecutedCode to true
        if let Some(active_call) = self.call_stack.peek_mut() {
            active_call.executed_code = true;
        }

        // The rest of the logic expects that a call succeeded
        if err.is_some() {
            return;
        }

        // Mark SELFDESTRUCT opcode
        if op == Opcode::SelfDestruct as u8 {
            self.mark_active_call_suicide();
        }
    }

    pub fn mark_active_call_suicide(&mut self) {
        if let Some(active_call) = self.call_stack.peek_mut() {
            active_call.suicide = true;
        }
    }

    /// OnOpcodeFault is called when an opcode execution fails
    pub fn on_opcode_fault(
        &mut self,
        _pc: u64,
        op: u8,
        gas: u64,
        cost: u64,
        _depth: i32,
        err: &dyn std::error::Error,
    ) {
        firehose_debug!(
            "on opcode fault (op={} gas={} cost={} err={})",
            OpCodeView(op),
            gas,
            cost,
            err
        );

        if let Some(active_call) = self.call_stack.peek_mut() {
            // Even faulted opcodes count as executed code
            active_call.executed_code = true;
        }
    }

    /// OnKeccakPreimage is called when a keccak256 preimage is available
    pub fn on_keccak_preimage(&mut self, hash: B256, preimage: &[u8]) {
        self.ensure_in_block_and_in_trx_and_in_call();

        if preimage.len() > keccak_filter::MAX_PREIMAGE_SIZE {
            return;
        }

        if let Some(call) = self.call_stack.peek() {
            self.transaction_keccak_preimages
                .push(call.index, hash, preimage);

            firehose_trace!(
                "keccak preimage (hash={:?} preimage_len={})",
                hash,
                preimage.len()
            );
        }
    }

    // ============================================================================
    // System Call Hooks
    // ============================================================================

    /// OnSystemCallStart is called when a system call starts (chain-specific)
    pub fn on_system_call_start(&mut self) {
        firehose_info!("system call start");
        self.ensure_in_block_and_not_in_trx();
        self.warn_if_detached("on_system_call_start");

        self.in_system_call = true;
        self.transaction = Some(TransactionTrace::default());
    }

    /// OnSystemCallEnd is called when a system call ends (chain-specific)
    pub fn on_system_call_end(&mut self) {
        firehose_info!("system call end");
        self.ensure_in_block_and_in_trx();
        self.ensure_in_system_call();

        // Move any calls created during system call to block's system calls list
        if let (Some(block), Some(trx)) = (&mut self.block, &mut self.transaction) {
            keccak_filter::attach_storage_slot_preimages(
                &mut trx.calls,
                &mut self.transaction_keccak_preimages,
            );
            block.system_calls.append(&mut trx.calls);
        }

        self.reset_transaction();
    }

    // ============================================================================
    // Flash Block Methods
    // ============================================================================

    /// Validates and sets up state for a new flash block iteration.
    /// It validates that the index strictly advances within the same block number and
    /// discards stale snapshots when the block number changes.
    fn handle_flash_block_start(&mut self, fb: &FlashBlockData, block_number: u64) {
        // If there is an existing snapshot, validate or discard it
        if let Some(snap) = &self.snapshot_for_next_flash_block {
            if snap.block.number == block_number {
                // Same block number: flash block index must strictly advance
                if fb.idx <= snap.flash_index {
                    self.panic_invalid_state(format!(
                        "flash block index must be strictly greater than previous: block={} last_idx={} new_idx={}",
                        block_number, snap.flash_index, fb.idx
                    ));
                }
            } else {
                // Different block number: discard stale snapshot
                self.snapshot_for_next_flash_block = None;
            }
        }

        // Store the current flash block index (Some signals "is flash block")
        self.flash_block_index = Some(fb.idx);
        self.flash_block_is_final = fb.is_final;
    }

    /// Restores block state from the snapshot taken in the previous flash block iteration.
    /// Slice contents (tx traces, system calls, balance changes, code changes) and the
    /// ordinal are all restored to their snapshot-point values.
    /// This is a no-op when no snapshot exists (first flash block iteration).
    fn restore_flash_block_snapshot(&mut self) {
        let snap = match &self.snapshot_for_next_flash_block {
            Some(s) => s,
            None => return,
        };

        if let Some(block) = &mut self.block {
            // Restore transaction traces
            block.transaction_traces.extend(
                snap.block.transaction_traces[..snap.tx_traces_len]
                    .iter()
                    .cloned(),
            );

            // Restore system calls
            if snap.system_calls_len > 0 {
                block.system_calls.extend(
                    snap.block.system_calls[..snap.system_calls_len]
                        .iter()
                        .cloned(),
                );
            }

            // Restore balance changes
            if snap.balance_changes_len > 0 {
                block.balance_changes.extend(
                    snap.block.balance_changes[..snap.balance_changes_len]
                        .iter()
                        .cloned(),
                );
            }

            // Restore code changes
            if snap.code_changes_len > 0 {
                block.code_changes.extend(
                    snap.block.code_changes[..snap.code_changes_len]
                        .iter()
                        .cloned(),
                );
            }

            // Compute the cumulative-across-block offsets from the restored
            // traces. The EVM running for this flash-block iteration produces
            // per-iteration tx indices / cumulative gas / log block_index
            // values; we add these offsets in `complete_transaction`,
            // `new_receipt_from_data`, and `on_log` so the FIRE BLOCK
            // protobuf carries values cumulative across the whole block.
            self.flashblock_tx_index_offset = block.transaction_traces.len() as u32;
            self.flashblock_cumulative_gas_offset = block
                .transaction_traces
                .last()
                .and_then(|t| t.receipt.as_ref())
                .map(|r| r.cumulative_gas_used)
                .unwrap_or(0);
            self.flashblock_log_block_index_offset = block
                .transaction_traces
                .iter()
                .filter_map(|t| t.receipt.as_ref())
                .map(|r| r.logs.len() as u32)
                .sum();
        }

        self.block_ordinal.restore(snap.ordinal);
    }

    /// Captures the current state of the flash block at a specific point in processing
    /// (typically after regular transactions but before termination system calls).
    /// The snapshot records the lengths of all slices that may grow during the rest of
    /// block processing.
    ///
    /// When the next flash block iteration starts via on_block_start with a FlashBlock event,
    /// this snapshot is used to restore the block to the captured state, so that the next
    /// iteration inherits exactly the transactions and state changes up to the snapshot point.
    ///
    /// This method has no effect if the current block is not a flash block.
    pub fn snapshot_flash_block_for_next_iteration(&mut self) {
        if !self.is_flash_block() {
            return;
        }

        let block = match self.block.as_ref() {
            Some(block) => block,
            None => self.panic_invalid_state("must be in block state to snapshot flash block"),
        };

        self.snapshot_for_next_flash_block = Some(FlashBlockSnapshot {
            block: block.clone(),
            tx_traces_len: block.transaction_traces.len(),
            system_calls_len: block.system_calls.len(),
            balance_changes_len: block.balance_changes.len(),
            code_changes_len: block.code_changes.len(),
            ordinal: self.block_ordinal.peek(),
            flash_index: self.flash_block_index.unwrap(),
        });

        firehose_info!(
            "flash block snapshot created (number={} tx_count={} system_calls={} balance_changes={} code_changes={} flash_index={} ordinal={})",
            block.number,
            block.transaction_traces.len(),
            block.system_calls.len(),
            block.balance_changes.len(),
            block.code_changes.len(),
            self.flash_block_index.unwrap(),
            self.block_ordinal.peek(),
        );
    }

    /// Returns true if the current block is a flash block iteration.
    pub fn is_flash_block(&self) -> bool {
        self.flash_block_index.is_some()
    }

    /// Returns the flash block index of the last flash block processed.
    /// Returns 0 when not currently in a flash block (check is_flash_block() first).
    pub fn get_flash_block_index(&self) -> u64 {
        self.flash_block_index.unwrap_or(0)
    }

    /// Returns true if there is a flash block snapshot pending for the next iteration.
    pub fn has_flash_block_snapshot(&self) -> bool {
        self.snapshot_for_next_flash_block.is_some()
    }

    // ============================================================================
    // Helper Methods
    // ============================================================================

    fn new_block_header_from_block_data(
        &self,
        block: &crate::types::BlockData,
    ) -> crate::pb::sf::ethereum::r#type::v2::BlockHeader {
        crate::pb::sf::ethereum::r#type::v2::BlockHeader {
            parent_hash: block.parent_hash.0.to_vec(),
            uncle_hash: block.uncle_hash.0.to_vec(),
            coinbase: block.coinbase.0.to_vec(),
            state_root: block.root.0.to_vec(),
            transactions_root: block.tx_hash.0.to_vec(),
            receipt_root: block.receipt_hash.0.to_vec(),
            logs_bloom: block.bloom.as_slice().to_vec(),
            difficulty: utils::u256_to_protobuf_always(block.difficulty),
            number: block.number,
            gas_limit: block.gas_limit,
            gas_used: block.gas_used,
            timestamp: Some(prost_types::Timestamp {
                seconds: block.time as i64,
                nanos: 0,
            }),
            extra_data: block.extra.to_vec(),
            mix_hash: block.mix_digest.0.to_vec(),
            nonce: block.nonce,
            hash: block.hash.0.to_vec(),
            base_fee_per_gas: block.base_fee.and_then(utils::u256_to_protobuf),
            // EIP-4895: Shanghai withdrawals root
            withdrawals_root: block
                .withdrawals_root
                .map(|root| root.0.to_vec())
                .unwrap_or_default(),
            // EIP-4844: Cancun blob gas tracking
            blob_gas_used: block.blob_gas_used,
            excess_blob_gas: block.excess_blob_gas,
            // EIP-4788: Cancun parent beacon block root
            parent_beacon_root: block.parent_beacon_root.map(|root| root.0.to_vec()),
            // EIP-7685: Prague execution requests hash
            requests_hash: block.requests_hash.map(|hash| hash.0.to_vec()),
            // Polygon-specific: Transaction dependency metadata
            tx_dependency: block.tx_dependency.as_ref().map(|deps| {
                crate::pb::sf::ethereum::r#type::v2::Uint64NestedArray {
                    val: deps
                        .iter()
                        .map(|inner| crate::pb::sf::ethereum::r#type::v2::Uint64Array {
                            val: inner.clone(),
                        })
                        .collect(),
                }
            }),
            // EIP-7843: Amsterdam slot number
            slot_number: block.slot_number,
            // EIP-7928: Amsterdam block access list
            block_access_list_hash: block.block_access_list_hash.map(|hash| hash.0.to_vec()),
            block_access_list_rlp: block.block_access_list_rlp.clone(),
            // Morph-specific: Next L1 message queue index
            morph_next_l1_msg_index: block.morph_next_l1_msg_index,
            ..Default::default()
        }
    }

    fn new_block_header_from_uncle_data(
        &self,
        uncle: &crate::types::UncleData,
    ) -> crate::pb::sf::ethereum::r#type::v2::BlockHeader {
        crate::pb::sf::ethereum::r#type::v2::BlockHeader {
            parent_hash: uncle.parent_hash.0.to_vec(),
            uncle_hash: uncle.uncle_hash.0.to_vec(),
            coinbase: uncle.coinbase.0.to_vec(),
            state_root: uncle.root.0.to_vec(),
            transactions_root: uncle.tx_hash.0.to_vec(),
            receipt_root: uncle.receipt_hash.0.to_vec(),
            logs_bloom: uncle.bloom.as_slice().to_vec(),
            difficulty: utils::u256_to_protobuf_always(uncle.difficulty),
            number: uncle.number,
            gas_limit: uncle.gas_limit,
            gas_used: uncle.gas_used,
            timestamp: Some(prost_types::Timestamp {
                seconds: uncle.time as i64,
                nanos: 0,
            }),
            extra_data: uncle.extra.to_vec(),
            mix_hash: uncle.mix_digest.0.to_vec(),
            nonce: uncle.nonce,
            hash: uncle.hash.0.to_vec(),
            base_fee_per_gas: uncle.base_fee.and_then(utils::u256_to_protobuf),
            ..Default::default()
        }
    }

    // ============================================================================
    // State Validation Methods
    // ============================================================================

    /// Common sink for every invalid-state / broken-invariant panic in the tracer.
    ///
    /// On top of the caller-supplied `message`, it appends the position we were at
    /// when the invariant broke — the block (number + hash), the transaction (hash +
    /// index) and the active call (index) — plus a snapshot of the boolean state
    /// flags. This turns an opaque "expected to be in block state" into something
    /// that pinpoints the offending block/trx/call, which is the whole point.
    ///
    /// `#[track_caller]` is the Rust equivalent of the Go port's `callerSkip`
    /// argument: it makes [`std::panic::Location::caller`] (and the panic location
    /// itself) point at the `panic_invalid_state` call site rather than at this
    /// method, so the reported `caller=` is the guard that actually failed.
    ///
    /// Mirrors `panicInvalidState` from `streamingfast/evm-firehose-tracer-go`.
    #[track_caller]
    fn panic_invalid_state(&self, message: impl std::fmt::Display) -> ! {
        let caller = std::panic::Location::caller();

        let mut context = String::new();
        if let Some(block) = &self.block {
            context.push_str(&format!(
                " at block #{} ({})",
                block.number,
                hex::encode(&block.hash)
            ));
        }
        if let Some(transaction) = &self.transaction {
            context.push_str(&format!(
                " in transaction {} (index {})",
                hex::encode(&transaction.hash),
                transaction.index
            ));
        }
        if let Some(call) = self.call_stack.peek() {
            context.push_str(&format!(" in call (index {})", call.index));
        }

        panic!(
            "{message}{context} (caller={caller}, init={}, in_block={}, in_transaction={}, in_call={}, in_system_call={})",
            self.chain_config.is_some(),
            self.block.is_some(),
            self.transaction.is_some(),
            self.call_stack.has_active_call(),
            self.in_system_call,
        );
    }

    fn ensure_blockchain_init(&self) {
        if self.chain_config.is_none() {
            self.panic_invalid_state(
                "the OnBlockchainInit hook should have been called at this point",
            );
        }
    }

    /// Converts an EVM opcode to a protobuf CallType enum value
    fn opcode_to_call_type(&self, opcode: u8) -> i32 {
        use crate::pb::sf::ethereum::r#type::v2::CallType;

        match opcode.try_into() {
            Ok(Opcode::Create) => CallType::Create as i32,
            Ok(Opcode::Create2) => CallType::Create as i32, // CREATE2 maps to CREATE
            Ok(Opcode::Call) => CallType::Call as i32,
            Ok(Opcode::CallCode) => CallType::Callcode as i32,
            Ok(Opcode::DelegateCall) => CallType::Delegate as i32,
            Ok(Opcode::StaticCall) => CallType::Static as i32,
            _ => CallType::Unspecified as i32, // Unknown
        }
    }

    pub fn ensure_in_block(&self) {
        if self.block.is_none() {
            self.panic_invalid_state("caller expected to be in block state but we were not");
        }
    }

    fn ensure_in_block_and_in_trx(&self) {
        self.ensure_in_block();
        if self.transaction.is_none() {
            self.panic_invalid_state("caller expected to be in transaction state but we were not");
        }
    }

    fn ensure_in_block_and_not_in_trx(&self) {
        self.ensure_in_block();
        if self.transaction.is_some() {
            self.panic_invalid_state("caller expected to not be in transaction state but we were");
        }
    }

    fn ensure_in_block_and_not_in_trx_and_not_in_call(&self) {
        self.ensure_in_block();
        if self.transaction.is_some() {
            self.panic_invalid_state("caller expected to not be in transaction state but we were");
        }
        if self.call_stack.has_active_call() {
            self.panic_invalid_state("caller expected to not be in call state but we were");
        }
    }

    fn ensure_in_block_or_trx(&self) {
        if self.transaction.is_none() && self.block.is_none() {
            self.panic_invalid_state(
                "caller expected to be in either block or transaction state but we were not",
            );
        }
    }

    fn ensure_in_block_and_in_trx_and_in_call(&self) {
        if self.transaction.is_none() || self.block.is_none() {
            self.panic_invalid_state(
                "caller expected to be in block and in transaction but we were not",
            );
        }
        if !self.call_stack.has_active_call() {
            self.panic_invalid_state("caller expected to be in call state but we were not");
        }
    }

    fn ensure_in_system_call(&self) {
        if !self.in_system_call {
            self.panic_invalid_state("caller expected to be in system call state but we were not");
        }
    }

    pub fn is_in_transaction(&self) -> bool {
        self.transaction.is_some()
    }

    pub fn is_in_call(&self) -> bool {
        self.call_stack.has_active_call()
    }

    /// Override the `address_delegates_to` field on the current active call.
    ///
    /// Called from the inspector after `on_call_enter` when the EVM state reveals
    /// a delegation that the pre-block state reader may have missed (e.g. a delegation
    /// established by an earlier transaction in the same block).
    pub fn set_current_call_address_delegates_to(&mut self, address: Address) {
        if let Some(active_call) = self.call_stack.peek_mut() {
            active_call.address_delegates_to = Some(address.0.to_vec());
        }
    }

    pub fn is_in_system_call(&self) -> bool {
        self.in_system_call
    }

    pub fn is_in_block(&self) -> bool {
        self.block.is_some()
    }

    /// Generic mutable access to the block currently being buffered, for patching fields
    /// that are only known after the caller has done work `Tracer` isn't aware of (e.g.
    /// post-execution header fields). Returns `None` if no block is currently buffered
    /// (before `on_block_start` or after `on_block_end`).
    pub fn block_mut(&mut self) -> Option<&mut Block> {
        self.block.as_mut()
    }

    /// Returns the 1-based `Call.index` of the call currently at the top of the active call stack,
    /// or `None` when no call is open.
    pub fn active_call_index(&self) -> Option<u32> {
        self.call_stack.peek().map(|call| call.index)
    }

    /// Discards completed calls of the current transaction with `Call.index >= from_call_index`
    /// and rewinds the call-index counter so subsequent calls stay contiguous.
    ///
    /// Used when a protocol post-execution frame (such as a Morph Call-Mode fee refund) fails and
    /// is swallowed by the protocol without taking effect: the failed frame and its subcalls must
    /// not appear in `TransactionTrace.calls`. Panics if an active call on the stack has
    /// `index >= from_call_index`.
    pub fn discard_completed_calls_from(&mut self, from_call_index: u32) {
        assert!(
            from_call_index > 0,
            "discard_completed_calls_from requires a 1-based call index"
        );
        if let Some(active) = self.call_stack.peek() {
            assert!(
                active.index < from_call_index,
                "cannot discard active call #{} (from_call_index={from_call_index})",
                active.index
            );
        }
        if let Some(trx) = &mut self.transaction {
            trx.calls.retain(|call| call.index < from_call_index);
        }
        self.transaction_keccak_preimages
            .discard_from(from_call_index);
        self.call_stack.rewind_index_to(from_call_index - 1);
    }

    /// Records the receipt values of the current account abstraction transaction
    /// (`TxType::AccountAbstraction`), which only the caller's execution knows. Must be called
    /// before `on_tx_end`: completing the transaction reads `committed_phases` to link each signed
    /// call to the call that executed it and to revert the calls of the phase that failed.
    pub fn set_account_abstraction_trx_output(&mut self, output: AccountAbstractionTrxOutput) {
        self.ensure_in_block_and_in_trx();
        self.transaction_account_abstraction_trx_output = Some(output);
    }

    #[deprecated(note = "use `block_mut` instead")]
    pub fn set_block_hash(&mut self, hash: alloy_primitives::B256) {
        if let Some(block) = &mut self.block {
            block.hash = hash.0.to_vec();
            if let Some(header) = &mut block.header {
                header.hash = hash.0.to_vec();
            }
        }
    }

    #[deprecated(note = "use `block_mut` instead")]
    pub fn set_block_header_end_data(
        &mut self,
        state_root: alloy_primitives::B256,
        receipts_root: alloy_primitives::B256,
        logs_bloom: alloy_primitives::Bloom,
        gas_used: u64,
    ) {
        if let Some(block) = &mut self.block {
            if let Some(header) = &mut block.header {
                header.state_root = state_root.0.to_vec();
                header.receipt_root = receipts_root.0.to_vec();
                header.logs_bloom = logs_bloom.0.to_vec();
                header.gas_used = gas_used;
            }
        }
    }
}

impl Drop for Tracer {
    fn drop(&mut self) {
        self.drain_writer_thread();
    }
}

/// Computes the effective gas price for a transaction based on its type and block base fee.
/// Follows the same logic as go-ethereum's gasPrice function:
/// - For legacy/access list transactions (types 0, 1): use gas_price
/// - For EIP-1559 transactions (types 2, 3, 4: dynamic fee, blob, set code):
///   - If base_fee is None: use max_fee_per_gas (or fallback to gas_price)
///   - If base_fee is Some: use min(max_priority_fee_per_gas + base_fee, max_fee_per_gas)
// Transaction type constants (from Ethereum specification)
use crate::types::TxType;

use crate::types::Opcode;

fn compute_effective_gas_price(event: &TxEvent, base_fee: Option<U256>) -> U256 {
    match event.tx_type {
        TxType::Legacy | TxType::AccessList => {
            // Legacy, AccessList
            event.gas_price
        }
        _ => {
            // DynamicFee, Blob, SetCode (EIP-1559 transactions)
            if base_fee.is_none() {
                // If baseFee is nil, use MaxFeePerGas
                event.max_fee_per_gas.unwrap_or(event.gas_price)
            } else {
                let base_fee = base_fee.unwrap();
                // Compute: min(MaxPriorityFeePerGas + baseFee, MaxFeePerGas)
                if let (Some(max_priority), Some(max_fee)) =
                    (event.max_priority_fee_per_gas, event.max_fee_per_gas)
                {
                    let effective_price = max_priority.saturating_add(base_fee);
                    if effective_price > max_fee {
                        max_fee
                    } else {
                        effective_price
                    }
                } else {
                    // Fallback to GasPrice if EIP-1559 fields are not set
                    event.gas_price
                }
            }
        }
    }
}

/// Returns `true` when the block is recent enough to be considered live,
/// i.e. its age is within `live_threshold` of the current wall-clock time.
///
/// Live blocks use the `Blocking` emission path for lower latency.
/// Historical (older) blocks use the `Async` path during catch-up sync.
pub(crate) fn is_live_block(block: &Block, live_threshold: std::time::Duration) -> bool {
    let block_timestamp_secs = block
        .header
        .as_ref()
        .and_then(|h| h.timestamp.as_ref())
        .map(|ts| ts.seconds as u64)
        .unwrap_or(0);

    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    now_secs.saturating_sub(block_timestamp_secs) <= live_threshold.as_secs()
}

/// Adds `shift` (wrapping) to every ordinal of `trx`: its own, those of its calls and of every
/// change, log and gas change they hold, and those of the receipt logs. The deprecated
/// `Call.account_creations` is never written, so it is not rebased.
fn rebase_ordinals(trx: &mut TransactionTrace, shift: u64) {
    // 0 means "never assigned" (real ordinals start at 1) and must not be shifted. Receipt logs
    // mismatch like this usually panic unless FIREHOSE_TRACER_IGNORE_LOG_MISMATCH is set. This
    // is the only case where you would get a 0 value
    let rebase = |ordinal: &mut u64| {
        if *ordinal != 0 {
            *ordinal = ordinal.wrapping_add(shift);
        }
    };
    rebase(&mut trx.begin_ordinal);
    rebase(&mut trx.end_ordinal);
    for call in &mut trx.calls {
        rebase(&mut call.begin_ordinal);
        rebase(&mut call.end_ordinal);
        call.logs
            .iter_mut()
            .for_each(|log| rebase(&mut log.ordinal));
        call.storage_changes
            .iter_mut()
            .for_each(|change| rebase(&mut change.ordinal));
        call.balance_changes
            .iter_mut()
            .for_each(|change| rebase(&mut change.ordinal));
        call.nonce_changes
            .iter_mut()
            .for_each(|change| rebase(&mut change.ordinal));
        call.code_changes
            .iter_mut()
            .for_each(|change| rebase(&mut change.ordinal));
        call.gas_changes
            .iter_mut()
            .for_each(|change| rebase(&mut change.ordinal));
    }
    if let Some(receipt) = &mut trx.receipt {
        receipt
            .logs
            .iter_mut()
            .for_each(|log| rebase(&mut log.ordinal));
    }
}

/// Sort `items` by `cmp`, redistributing their ordinals so the block's global sequence holds.
fn sort_keeping_ordinals<T>(
    items: &mut [T],
    get_ordinal: impl Fn(&T) -> u64,
    set_ordinal: impl Fn(&mut T, u64),
    cmp: impl Fn(&T, &T) -> std::cmp::Ordering,
) {
    if items.len() < 2 {
        return;
    }
    let mut ordinals: Vec<u64> = items.iter().map(&get_ordinal).collect();
    ordinals.sort_unstable();
    items.sort_by(|a, b| cmp(a, b));
    for (item, ordinal) in items.iter_mut().zip(ordinals) {
        set_ordinal(item, ordinal);
    }
}

#[cfg(test)]
mod rebase_ordinals_tests {
    use super::rebase_ordinals;
    use crate::pb::sf::ethereum::r#type::v2::{Call, Log, TransactionReceipt, TransactionTrace};

    fn log(ordinal: u64) -> Log {
        Log {
            ordinal,
            ..Default::default()
        }
    }

    #[test]
    fn shifts_every_assigned_ordinal_and_leaves_unassigned_ones_at_zero() {
        let mut trx = TransactionTrace {
            begin_ordinal: 1,
            end_ordinal: 5,
            calls: vec![Call {
                begin_ordinal: 2,
                end_ordinal: 4,
                logs: vec![log(3)],
                ..Default::default()
            }],
            receipt: Some(TransactionReceipt {
                logs: vec![log(3), log(0)],
                ..Default::default()
            }),
            ..Default::default()
        };

        rebase_ordinals(&mut trx, 10);

        assert_eq!((trx.begin_ordinal, trx.end_ordinal), (11, 15));
        assert_eq!(
            (trx.calls[0].begin_ordinal, trx.calls[0].end_ordinal),
            (12, 14)
        );
        assert_eq!(trx.calls[0].logs[0].ordinal, 13);
        let receipt_logs = &trx.receipt.as_ref().unwrap().logs;
        assert_eq!(receipt_logs[0].ordinal, 13);
        assert_eq!(receipt_logs[1].ordinal, 0);
    }
}

#[cfg(test)]
mod sort_storage_changes_tests {
    use super::Tracer;
    use crate::pb::sf::ethereum::r#type::v2::{Call, StorageChange};

    fn change(address: u8, key: u8, ordinal: u64) -> StorageChange {
        StorageChange {
            address: vec![address; 20],
            key: vec![key; 32],
            old_value: vec![0u8; 32],
            new_value: vec![key; 32],
            ordinal,
        }
    }

    #[test]
    fn sorts_by_address_then_key_and_keeps_ordinals_ascending() {
        let mut call = Call {
            storage_changes: vec![
                change(0xBB, 0x02, 10),
                change(0xAA, 0x02, 11),
                change(0xBB, 0x01, 12),
                change(0xAA, 0x01, 13),
            ],
            ..Default::default()
        };

        Tracer::order_unordered_state_changes(&mut call);

        let order: Vec<(u8, u8)> = call
            .storage_changes
            .iter()
            .map(|c| (c.address[0], c.key[0]))
            .collect();
        assert_eq!(
            order,
            vec![(0xAA, 0x01), (0xAA, 0x02), (0xBB, 0x01), (0xBB, 0x02)]
        );

        // Each change keeps its own value, and ordinals ascend with array position.
        for c in &call.storage_changes {
            assert_eq!(c.new_value[0], c.key[0], "value must follow its key");
        }
        let ordinals: Vec<u64> = call.storage_changes.iter().map(|c| c.ordinal).collect();
        assert_eq!(ordinals, vec![10, 11, 12, 13]);
    }

    #[test]
    fn leaves_fewer_than_two_changes_untouched() {
        let mut call = Call {
            storage_changes: vec![change(0xBB, 0x02, 7)],
            ..Default::default()
        };
        Tracer::order_unordered_state_changes(&mut call);
        assert_eq!(call.storage_changes[0].ordinal, 7);
    }
}
