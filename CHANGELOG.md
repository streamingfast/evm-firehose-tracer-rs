# Change log

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/), and this
project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## Unreleased

### Added

* Wrapped-root transactions, used by the Morph token-fee `MorphTx` layout: when the integration sets `ReceiptData.wrapped_main_call_index`, `calls[0]` is a synthetic, never-reverted wrapper around `[FeeDeduct?, Main, FeeRefund?]`. The transaction status, return data and CREATE `to` come from that main call, and the fee calls keep `state_reverted = false` when it reverts. The tracer no longer depends on the Morph transaction type for this; without the field (or for an index matching no call) the single-root layout is unchanged. The Morph integration must set it alongside `MorphTrxOutput.main_call_index`. The test invariants check the main call against `MorphTrxOutput` (status, existence, direct child of the root).
* `Tracer::active_call_index` returns the index of the call on top of the call stack, and `Tracer::discard_completed_calls_from` drops completed calls (and their keccak preimages) from an index and rewinds the call counter, for protocol frames such as a failed Call-mode fee refund that the protocol swallows.

## v5.8.0

### Added

* Optimism post-exec transactions (type `0x7d`, activated by the OP Stack Lagoon upgrade), traced as `TRX_TYPE_OPTIMISM_POST_EXEC` with `TxType::OptimismPostExec`. The `sf.ethereum.type.v2` bindings are regenerated from streamingfast/firehose-ethereum#279 (BSR commit `4ce6b914ddfa40f99ae63c9e0d53656a`, pinned in `proto/buf.yaml`).
* Detached transaction tracing, for integrations that execute the transactions of a block in parallel (reth's EIP-7928 block access list path):
  * `Tracer::detached` returns a tracer that shares this tracer's configuration, never prints, and traces transactions on its own thread: `on_block_start` with the block's event, then the transaction events, then `Tracer::on_tx_end_detached`, which completes the transaction like `on_tx_end` and returns the `TransactionTrace` instead of appending it to the block.
  * `Tracer::attach_transaction` appends such a trace to the block tracer's block at a `TransactionPlacement` (transaction index, block-cumulative gas, block-wide index of its first log, offset during a flashblock continuation as `on_tx_end` offsets a receipt): every ordinal is shifted to follow the block's last ordinal, and the receipt takes the block-cumulative values. The integration gives the detached tracer transaction-relative receipt values and attaches the traces in block order, which `attach_transaction` checks.
* Morph chain support: `TxType::Morph` (`300`, MorphTx `0x7f` on chain) and `TxType::MorphL1Message` (`301`, `0x7e` on chain), `BlockData.morph_next_l1_msg_index`, `TxEvent.morph_trx_input` / `morph_l1_message_trx_input` and `ReceiptData.morph_trx_output`, copied to the block header, transaction and receipt of the Firehose block (serial and detached paths).
* Regenerated the `sf.ethereum.type.v2` bindings from the merged firehose-ethereum#295 (BSR commit `fc29df06a18745e586426cfa2c45520c`, pinned in `proto/buf.yaml`), which adds `fee_deduction_call_index`, `main_call_index` and `fee_refund_call_index` to `MorphTrxOutput`. The integration fills them.

### Changed

* `TxType` is now `#[repr(u16)]` so Morph types, whose on-chain bytes collide with other networks, can use their protobuf enum values. `TryFrom<u8>` is kept for the byte-sized types, so existing callers compile unchanged; `TxType::X as u8` still works for them.
* The test invariants exempt the root call's code changes from its ordinal range, like its nonce changes: EIP-7702 delegation code changes are recorded before the root call begins.
* `Config` is `Clone`.
* The KECCAK256 preimages of a transaction are recorded in one buffer instead of one allocation each, and the storage-slot filter that runs when the transaction completes looks them up in a sorted list instead of hashing every one of them into a map. On a block of 200 calls hashing 1000 words each, completing the transactions took 15% of the traced execution time before and 6% after. The output is unchanged.

## v5.7.0

### Added

* Account abstraction transactions (type `0x79`, EIP-8130 / EIP-8430 draft), traced as `TRX_TYPE_ACCOUNT_ABSTRACTION`:
  * `TxType::AccountAbstraction` and `TxEvent.account_abstraction_trx_input`, copied to `TransactionTrace.account_abstraction_trx_input`.
  * `Tracer::set_account_abstraction_trx_output`, which records the transaction's `committed_phases` on its receipt. The integration must call it before `on_tx_end`.
  * When the transaction completes, each signed call's `AccountAbstractionCallInput.call_index` is set to the child of the root call that executed it, and the calls of the phase that failed, with everything below them, are marked `state_reverted`, including the ones that succeeded before the phase was rolled back. The root call is never failed, and the transaction status follows the receipt.
  * The test invariants accept a failed account abstraction transaction whose root call did not fail.
* Regenerated `sf.ethereum.type.v2` bindings from streamingfast/firehose-ethereum#262, which also renames `morph_receipt_config` to `morph_trx_output` (and `MorphTxConfig` / `MorphL1MessageConfig` to `MorphTrxInput` / `MorphL1MessageTrxInput`).
* Regenerated the bindings with the Keystore account changes of EIP-8130 (`create` and `config_change` in `AccountAbstractionAccountChange`) and `AccountAbstractionTrxInput.sender_auth`, from streamingfast/firehose-ethereum#264 (BSR commit `33eaa324c4fc46a68cf9593d289278fe`, pinned in `proto/buf.yaml`). The integration fills them.

### Changed

* The transaction type mapping is exhaustive: a `TxType` without a block model value no longer compiles, instead of being recorded as `TRX_TYPE_LEGACY`.

## v5.6.0

### Added

* `Config::fire_block_time` (and `Config::with_fire_block_time`): a function that computes, as a `SystemTime`, the block time written in the `<timestamp_unix_nano>` field of each FIRE BLOCK line, for chains whose header carries a finer block time than whole seconds (BSC stores the millisecond remainder in `mix_digest`). The protobuf block header's `timestamp` is unchanged. Unset, the line keeps using the header time.

### Changed

* `printer::print_block_to_firehose` takes a `block_time: Option<SystemTime>` argument that overrides the header time on the FIRE BLOCK line; pass `None` for the previous behavior.

## v5.5.0

### Added

* Limits on the call input and return data a block records, so a block stays under the ~2 GiB Firehose message limit (`call_data_limit`):
  * When the internal calls that started before a call in the same transaction have passed more than 50 MiB of input, the call records only its 4-byte selector and sets `Call.input_truncated`. When the internal calls that ended before it have returned more than 25 MiB, it records no return data and sets `Call.return_data_truncated`. The root call is never truncated.
  * When a block would still encode to more than 1 GiB, both limits are halved and applied again to every transaction and system call until it fits.
  * Regenerated `sf.ethereum.type.v2` bindings for the two new `Call` fields, from streamingfast/firehose-ethereum `develop` (BSR commit `0f16be88cb264a45a541cb4a7cb71390`, pinned in `proto/buf.yaml` until a firehose-ethereum release has them).

### Changed

* `Call.keccak_preimages` now keeps only the entries that explain a storage change key of the transaction or system call (directly, at an array or struct offset, or through up to 16 levels of nested hashing); the rest are dropped before the block is encoded. Preimages over 256 bytes are no longer recorded.

## v5.4.4

### Added

* `Tracer::block_mut` — generic mutable access to the block currently being buffered, for patching fields only known after the caller has done work `Tracer` isn't aware of (e.g. `BlockHeader.block_access_list_rlp`, which reth only has post-execution). Returns `None` before `on_block_start` or after `on_block_end`.

### Deprecated

* `Tracer::set_block_hash` and `Tracer::set_block_header_end_data` in favor of `Tracer::block_mut`, which replaces the growing set of narrow single-field setters with one generic accessor. Both still work; they will be removed in a future major version.

## v5.4.3

### Added

* Regenerated `sf.ethereum.type.v2` bindings to add the Morph-specific fields: `TransactionTrace.Type` gained `TRX_TYPE_MORPH` and `TRX_TYPE_MORPH_L1_MESSAGE`, plus `TransactionTrace.morph_tx_config` (`MorphTxConfig`), `TransactionTrace.morph_l1_message_config` (`MorphL1MessageConfig`), `TransactionReceipt.morph_receipt_config` (`MorphReceiptConfig`), and `BlockHeader.morph_next_l1_msg_index`. All fields are optional and unset on non-Morph chains; this is bindings only, the tracer does not populate them yet.
* `BlockHeader.block_access_list_hash` and `BlockHeader.block_access_list_rlp` for EIP-7928 (Amsterdam block access lists): the former is the hash the block header commits to, the latter the RLP-encoded full access list, unset on pre-Amsterdam blocks. `block_access_list_rlp` is experimental/measurement-only and may be dropped later if too costly. The tracer now populates both from `BlockData`.

## v5.4.2

### Fixed

* `firehose-tracer-prestate` builds against alloy-genesis 2.3 and later again. The synthetic genesis listed every `Genesis` field explicitly, so the `slot_number` field added in alloy-genesis 2.3 broke compilation for consumers on alloy 2.3+, such as Base 1.3's prestate tool. Fields it does not set now come from `Genesis::default()`, which compiles on alloy 2.0 as well; `slot_number` is left unset.

## v5.4.1

### Changed

* Lower `alloy-rpc-client` and `alloy-transport-http` from `2.3` to `2.0` so reth 2.3 / Base 1.2 forks can stay on Alloy 2.0.5. Cargo was unifying the previous `2.3` floor to latest 2.x, which broke `reth-engine-local` (`EthPayloadAttributes` gained `target_gas_limit` in alloy-rpc-types-engine 2.3+).

## v5.4.0

### Added

* `firehose-tracer-prestate` — a new published crate holding the chain-agnostic replay-prestate generator, extracted from the Base fork so every EVM reth fork we maintain (base, op-reth, world-chain, reth, bnb, …) reuses one implementation instead of porting its own. It is the Rust port of `streamingfast/go-ethereum`'s `eth/tracers/internal/tracetest/firehose/generate-prestate`.
  * `PrestateGenerator::generate(tx_hash)` turns a mined transaction into a self-contained `prestate.json` (`{ genesis, context, input }`) read from an archive RPC, replayable through the Firehose tracer with no node, no Docker and no network.
  * `ProductionReference::fetch` reads the same block back from StreamingFast's production Firehose over `sf.firehose.v2.Fetch/Block` and writes the projected transaction as a case's *initial* golden, so the first run of that case's test is a direct comparison against production. A one-time validation per case: afterwards the golden is an ordinary `GOLDEN_UPDATE=1` golden and no test needs credentials. `FirehoseAuth` resolves the bearer token from `SF_JWT`, else exchanges `SF_API_KEY` at `https://auth.streamingfast.io/v1/auth/issue`. The endpoint is passed as `--firehose-endpoint` / `FIREHOSE_ENDPOINT`, since it is a property of a network rather than of a chain.
  * `PrestateChain` is the seam a chain implements: its transaction envelope type (`Transaction`), its genesis `config` (`genesis_config`), the state a node reads *outside* the EVM journal and which `prestateTracer` therefore never reports (`seeded_accounts`), and its `chain_id`. The first two fail *silently* when wrong — a dropped fork timestamp replays a post-Isthmus transaction under pre-Canyon rules, and an unseeded OP Stack `L1Block` predeploy replays with a zero L1 fee — so the crate docs spell out both, including the round-trip hardfork assertion consumers should carry.
  * `SeededAccount` state is read at the *traced* block rather than its parent (those slots are written by the L1-info deposit at index 0 of that same block) and never overrides what the tracer reported.
  * `ArchiveClient` implements `ArchiveSource`, the trait the generator reads through, so the whole `generate` path is testable offline from recorded responses.
  * `RpcTransaction<E>` supplies the chain-agnostic RPC fields (`blockHash`, `blockNumber`, `transactionIndex`) around a chain's envelope, so a consumer names its envelope type and needs no wrapper type of its own.
  * With the default `cli` feature, `PrestateCommand` is a ready-made `clap` subcommand pair (`generate`, `reference`) a chain embeds in its own parser, adding only its network selection.
  * The `sf.firehose.v2` transport types it fetches blocks with are generated rather than hand-declared, so the field numbers and the `SingleBlockRequest.reference` oneof come from the schema. They live in `firehose_tracer::pb::sf::firehose::v2`, alongside the block types.
* `firehose_tracer_test::ProductionReplay` — the projection policy shared by a prestate replay and the production block its golden was seeded from. It drops only the block-wide *positional* fields a single-transaction replay cannot reproduce (`ordinal`, `begin_ordinal`, `end_ordinal`, `TransactionTrace.index`, `Log.block_index`, `cumulative_gas_used`) and keeps everything else, gas accounting and absolute balance/nonce/storage values included — which is what makes a production block usable as a case's initial golden. Also re-exported from `firehose-tracer-prestate`.

### Changed

* Protobuf generation now runs over the new local `proto` module (`buf generate --include-imports proto`) instead of a BSR module directly, so one `buf generate` produces one `pb.rs` covering both the block schema (`buf.build/streamingfast/firehose-ethereum`) and the transport schema (`buf.build/streamingfast/firehose`) — passing them as two inputs would have the second run overwrite the first's module tree. `proto/buf.lock` pins both, and `scripts/generate-protobuf.sh` now builds `descriptor.binpb` from that same module, so the generated types and the descriptor can no longer resolve to different schema versions. `firehose-tracer/src/pb` gained `sf.firehose.v2.rs` and `descriptor.binpb` grew accordingly. See `AGENTS.md`.
* `firehose-tracer-prestate` needs `cmake` at build time (`rustls` → `aws-lc-rs` → `aws-lc-sys`); it does not need `libclang`. CI's `ubuntu-24.04` runner has `cmake` preinstalled. See `AGENTS.md`.
* Publishing now covers three crates and must keep their order: `cargo publish -p firehose-tracer -p firehose-tracer-test -p firehose-tracer-prestate`.
* The workspace version moved to `5.4.0` ahead of the release. `firehose-tracer-prestate` uses types added to `firehose-tracer` in this cycle, so leaving the workspace at the already-published `5.3.0` made CI's `cargo publish --dry-run` resolve `firehose-tracer` from crates.io — the old content — and fail. The pre-release script re-sets the version at release time as before.

## v5.3.0

### Added

* `firehose-tracer-test` now ships a shared tracing-regression framework, so each chain embedding the tracer (Base, Optimism, Unichain, base-reth) stops re-implementing one. Nothing in `firehose-tracer` changed.
  * `FirehoseCapture` — reads back the `FIRE BLOCK` lines a running node's tracer wrote to an `InMemoryBuffer`: `block(number)`, `blocks()`, `traced_block_numbers()` and an async `wait_for_block(number, timeout)` for tests whose traced node lags the sequencer. Installing the process-wide tracer stays with each chain's reth binding; hand the buffer it returns to `FirehoseCapture::new`.
  * `BlockInvariants` — content-independent property assertions over an emitted block (ordinal uniqueness and nesting, call-tree shape, receipt/call log agreement, no no-op state changes, dense log `block_index`, status consistency). A violation is always a tracing bug, so these never need a golden regenerated. `InvariantConfig` carries the expected block version and the root-call nonce carve-out.
  * `BlockProjection` + `SymbolTable` + `VolatilePolicy` — a readable JSON projection of a block or a single transaction, used as a golden. The walk is driven by the protobuf descriptor rather than a hand-written field mapping, so a field added upstream shows up on the next regeneration instead of being silently invisible. `bytes` render as `0x…` hex or as a `@alias`, enums render as their protobuf value names, `BigInt` collapses to minimal hex, and unset fields are omitted.
  * `VolatilePolicy::none()` (the default, right for deterministic prestate tests) and `VolatilePolicy::live_node()`, which drops hashes, timestamps, gas and absolute ordinals and turns balance/nonce changes into signed deltas. Storage changes keep their values under both.
  * `Golden` + `BlockDiff` — golden comparison with `GOLDEN_UPDATE=1` regeneration. `is_json_equal` / `is_text_equal` do no diffing themselves; they return a `BlockDiff::{Equal, NotEqual { message, golden, new }}` carrying both sides verbatim, so the caller asserts on it (`BlockDiff::assert_equal`, `pretty_assertions`, …) and gets the test framework's own value diff.
* `try_parse_firehose_block_entries` — a non-panicking counterpart to `parse_firehose_block_entries`, for output read while the node writing it is still running. The panicking versions are unchanged.
* `firehose-tracer-test/descriptor.binpb` — the protobuf descriptor set backing the projection. Regenerate it whenever the generated types are regenerated; see `AGENTS.md`.
* `firehose-tracer-test` is now published to crates.io alongside `firehose-tracer`, at the same workspace version, so chains embedding the tracer can pull the regression framework as a `dev-dependency` instead of vendoring it. Publish both together (`cargo publish -p firehose-tracer -p firehose-tracer-test`) since the test crate requires the matching `firehose-tracer` version to already be on the registry; CI now runs `cargo publish --dry-run` for both.

### Changed

* `firehose-tracer-test` gained `prost-reflect` and `tokio` dependencies. It still depends on `firehose-tracer` only among workspace crates and needs no native system libraries.

## v5.2.2

### Changed

* Log-count / BlockIndex mismatches in `assign_ordinal_and_index_to_receipt_logs` can now be downgraded from a panic to a warning by setting the `FIREHOSE_TRACER_IGNORE_LOG_MISMATCH` env var; when set, the tracer logs the mismatch and skips ordinal/index assignment for that transaction instead of crashing.
* Invalid-state panics in the tracer now route through a common `panic_invalid_state` sink that enriches the message with the active block (number + hash), transaction (hash + index) and call (index), plus a snapshot of the state flags (`init`, `in_block`, `in_transaction`, `in_call`, `in_system_call`) and the failing guard's `caller=` location — making "expected to be in block state" failures pinpoint the offending block/trx/call.

## v5.2.1

* Flashblocks: offset tx index / cumulative gas / log block_index (without this, they always restart at 0 between partial blocks)
* Bump alloy-eips/consensus/genesis to 2.0 (to make them compatible with base 1.0.0 and reth 2.2.0

## v5.2.0

### Added

* `Tracer::set_final_flash_block(block_hash, state_root)` — overrides the in-progress block's hash and `state_root` and marks the current flashblock as the final partial (prints `idx + 1000` sentinel on the next `on_block_end` flush). Mirrors `SetFinalFlashBlock` from `streamingfast/go-ethereum`.

## v5.1.1

### Changed

* Base64 encoding switched from `rbase64` to `base64-simd`, delivering ~2.5–2.8× faster encoding at small/medium block sizes and ~1.9× faster at large block sizes (~500 KB serialised protobuf).

## v5.1.0

### Added

* `EmissionMode` enum controls how encoded blocks are written to stdout: `Blocking` (default, inline on calling thread), `Async { channel_capacity }` (dedicated background writer thread with backpressure), and `Auto { channel_capacity, live_threshold }` (switches between async during catch-up sync and blocking at the live tip based on block age).
* `Config::with_emission_mode(EmissionMode)` builder method to configure the emission strategy.
* `Config::with_cursor_path(PathBuf)` builder method and `cursor_path` field: when set, the writer atomically updates a cursor file (write to `<path>.tmp` then rename) after each successful stdout flush so callers can detect gaps after unclean shutdowns. Format: a single decimal block number followed by `\n`.
* `ShutdownHandle` returned by the tracer when async emission is active, allowing callers to drain the background writer and wait for a clean shutdown.

### Changed

* Base64 encoding switched from the `base64` crate to `rbase64` for SIMD-accelerated encoding and decoding.

## v5.0.0

### Added

* `OpCodeView` opcode logging: `on_opcode` and `on_opcode_fault` now emit trace-full-level log lines (enabled via `FIREHOSE_ETHEREUM_TRACER_LOG_LEVEL=trace_full`) including the opcode name, gas, cost, and error. All standard EVM opcodes (including Cancun additions) resolve to their human-readable name (e.g. `CALL`, `SSTORE`); unknown opcodes fall back to `0x??` hex.
* `FlashBlockData` struct and `BlockEvent.flash_block` field to support Optimism/Katana flash block iterations. `FlashBlockData.is_final` marks the final iteration; when set, the emitted `FIRE BLOCK` line encodes the flash block index as `idx + 1000`.
* Flash block snapshot/restore support: `snapshot_flash_block_for_next_iteration()`, `restore_flash_block_snapshot()`, and related methods allow incremental block building across multiple flash block iterations.
* EIP-7843 (Amsterdam): `BlockData.slot_number` field and `BlockHeader.slot_number` propagation.

### Changed

* Trace/debug log calls in `on_nonce_change`, `on_code_change`, and `on_storage_change` are now emitted before early-return guards so they fire even for no-op (equal old/new value) invocations.
* `on_balance_change`, `on_nonce_change`, `on_code_change`, and `on_storage_change` now skip recording when old and new values are equal, avoiding no-op state changes in the block model.
* `FIRE BLOCK` output line now includes a flash block index slot and a computed `lib_num`. New format: `FIRE BLOCK <block_num> <flash_block_idx> <block_hash> <prev_num> <prev_hash> <lib_num> <timestamp_unix_nano> <payload_base64>`. `flash_block_idx` is `0` for non-flash blocks. `lib_num` is derived from finality (falling back to `max(block_num-200, 0)` when no finality is known, capped to no more than 200 blocks behind `block_num`).
* Protocol version bumped from `3.0` to `3.1`.

* `ChainConfig` is now deferred to `on_blockchain_init` instead of being required at `Tracer::new` construction time, aligning with the Go implementation. `Tracer::new` and `Tracer::new_with_writer` no longer accept a `chain_config` argument; pass it as the third argument to `on_blockchain_init` instead.
* `ChainConfig` has been removed from `Config`; it is now passed directly to `on_blockchain_init`.
* `Config::new` no longer takes a `chain_config` argument.
* Block withdrawals are now always recorded. The `Config.skip_withdrawals` flag has been removed; consumers that previously relied on it to suppress withdrawals should handle filtering on their side if needed.

### Removed

* Gas changes tracking (`on_gas_change`, per-opcode gas recording) is no longer supported. The `gas_changes` field on calls will always be empty. Consumers that relied on this data must migrate to alternative gas accounting.
* Remove `Config.skip_withdrawals` flag (see above).

## v4.0.4

### Fixed

* SetCode authorization `r` and `s` signature fields now serialize as empty string (`""`) when zero, matching production behavior of the native tracer.

## v4.0.3

### Added

* Add `Tracer::get_config() -> &Config` getter to expose the tracer's runtime configuration.
* Add `Config::log_key_values() -> Vec<(String, String)>` returning a flat key-value list (keys prefixed with `config_`, values as human-readable strings) suitable for structured logging.

## v4.0.2

### Added

* Add optional `config_func: impl FnOnce(&mut Config)` parameter to `on_blockchain_init` allowing callers to tweak `Config` fields based on chain-specific knowledge available at init time (e.g. setting `skip_withdrawals` based on chain ID).

## v4.0.1

### Added

* Add `Config.skip_withdrawals` flag to suppress recording of `block.withdrawals` entries (e.g. Ethereum Mainnet which does not record withdrawals in the block model).

### Removed

* Remove gas changes tracking: `on_gas_change` hook, per-opcode gas recording, and all `GasChange` fields from the block model. This produces [Ethereum Mainnet Block version 5](https://docs.substreams.dev/reference-material/chain-support/ethereum-data-model#version-5).
* Remove all backward compatibility code that was present for prior block model versions.

## v4.0.0

### Added

* First release of the Rust EVM Firehose Tracer, aligned with the Golang version `v4.0.0` and [Ethereum Mainnet Block version 4](https://docs.substreams.dev/reference-material/chain-support/ethereum-data-model#version-4) for the Ethereum Block `sf.ethereum.type.v2.Block` protobuf model.
