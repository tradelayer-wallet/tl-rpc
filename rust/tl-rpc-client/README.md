# TradeLayer RPC Rust transport (RUST-06)

This additive Rust crate retains the original TypeScript client unchanged while
introducing HTTP/JSON-RPC support: a read-only set (`ReadCall`) and three node
calls for a non-custodial wallet (`NodeCall`). No production endpoint is configured.

## Architecture

The closed ReadCall enum exposes six safe read operations. Request serialization
uses the pinned legacy {id,method,params} format; it has no jsonrpc="2.0" field.
Only exact numeric response IDs are accepted. Body JSON errors, duplicate envelope
keys, contradictory result/error fields and oversized replies fail closed.
An explicit JSON null result remains valid; an RPC fault with result:null is valid.

HttpTransport requires explicit credentials. HTTPS validates certificate chains
with system/bundled trust and optionally an additional PEM CA. Plain HTTP is allowed
only for loopback hostnames/IPs. URL credentials, query strings and fragments are
rejected. Redirects and environment proxies are disabled to avoid forwarding
Basic credentials. No certificate-verification bypass is offered.

The Tokio/reqwest transport uses a cancellable whole-exchange deadline and checks advertised body
size and reads through a cap+1 streaming reader (1 MiB default, 16 MiB absolute
configurable maximum). Unsupported content encodings are not enabled. HTTP 401,
other HTTP failures, JSON-RPC error codes, and malformed bodies are distinguished.
There are no automatic retries. Errors and Debug output never contain credentials.
Only the configured endpoint is contacted. The HTTP hostname localhost is pinned to 127.0.0.1.

For the legacy bestBlock workflow, best_block_height first calls
getbestblockhash, then getblock, accepting genesis height zero.

## Node calls (state-changing or expensive)

`NodeCall` adds three calls through `Request::new_node` and `Client::call_node`.
They share the id sequence, response validation, size limits and error mapping of
`Client::call`; invalid input is `Error::InvalidRequest` and never reaches the transport.

| Call | Wire | Accepted input |
|---|---|---|
| `ScanTxOutSet(Vec<String>)` | `scantxoutset "start" [descriptors]` | 1..=`MAX_SCAN_DESCRIPTORS` (64) descriptors, each 1..=`MAX_DESCRIPTOR_LEN` (512) printable ASCII bytes (0x20..=0x7e) |
| `SendRawTransaction(String)` | `sendrawtransaction "<hex>"` | even-length hex (either case), 2..=`MAX_RAW_TX_HEX_LEN` (800000) characters |
| `EstimateSmartFee(u16)` | `estimatesmartfee <n>` | 1..=1008 |

These calls are not read-only. `sendrawtransaction` broadcasts a transaction to the
network and cannot be undone. `scantxoutset` walks the whole UTXO set: it is slow on
mainnet and Core runs one scan at a time (a second concurrent scan fails with RPC
error -8). Callers must gate
both, for example behind explicit user confirmation, a single in-flight scan and a
timeout in `Limits` sized for the scan. The crate neither signs nor builds
transactions, and no retry is attempted: a timed-out `sendrawtransaction` may still
have reached the node. Node error codes pass through unchanged (-26 policy reject,
-25 missing inputs, -22 decode failure, -8 scan in progress). The default 1 MiB
response cap can be too small for a scan with many unspents; raise it through
`Limits::new` (maximum 16 MiB).

## Verification

Toolchain Rust 1.90.0. Node, Python 3 and OpenSSL are needed for fixture tests.

    cd rust/tl-rpc-client
    cargo test --locked --offline
    node scripts/verify-wire.cjs
    python3 scripts/test-tls.py
    cargo clippy --locked --offline --all-targets -- -D warnings
    cargo fmt --all -- --check

The golden-wire script runs the request-object expression from the upstream
TypeScript source pinned to blob 94649945b9603395f115de23541dea25a9f88949.
It compares ten exact request serializations. Keep this baseline until the
existing TypeScript hardening PR #2 is reviewed and intentionally rebased.

Integration tests use ephemeral localhost HTTP and HTTPS fixtures. They exercise
authentication headers, UTF-8 byte lengths, HTTP 401/500/503 and redirects,
RPC fault preservation, duplicate/ambiguous keys, ID matching, nested depth,
streaming cap, stalled headers/body, truncated responses and the two-step
height-zero call. TLS fixtures generate a disposable localhost CA via OpenSSL.

## Boundaries

This is application transport, separate from patrickdugan/TradeLayer-Rust's
consensus/ledger/replay crate. TLS, serde and reqwest dependencies are pinned
through Cargo.lock. HTTPS trust still relies on appropriate CA management and
the caller's endpoint selection. Only synthetic credentials and local mock
servers are exercised in CI. Signing, key migration, production deployment
and extension integration require separate review. The frontend and npm
package still use the existing TypeScript implementation until cutover.

Follow-up security review should cover DNS/loopback resolution assumptions,
TLS trust-store policy, transport resource bounds under adversarial long-lived
streams, request and response schema compatibility across Litecoin/Bitcoin
node versions, and the broader set of TradeLayer-specific read methods.

## Port coverage and Lean verification

The legacy TypeScript surface is `RpcClient.call(method, ...args)` and
`Complex.bestBlock()` (`src/main/rpc-client.ts`, `src/main/complex.ts`).
`bestBlock` is ported as `best_block_height`. The arbitrary-method `call` is
deliberately not ported: only the closed `ReadCall` set can reach the wire
(repaired defect: the legacy client forwards any method, including wallet and
broadcast RPCs, with default credentials `root`/`passsword`).

`lean/` (Lean 4 v4.34.1, core only, no Mathlib) models four pieces of
`src/lib.rs` and proves:

| Theorem | Models | Statement |
|---|---|---|
| `unescape_escape`, `escape_injective` | `quote` | the JSON string escaping is decodable and injective, so distinct parameters never serialize identically |
| `escape_no_control` | `quote` | the escaped body has no raw control character |
| `escape1_quote_only_escaped` | `quote` | a quote appears only as the escape `\"`, so a parameter cannot close the literal |
| `classify_ok` | `Client::call` checks | a value is returned only for a size-bounded 2xx response echoing the request id with a result |
| `unauthorized_first`, `oversize_first`, `rpc_error_preserved` | same | check order and fault preservation |
| `issue_in_range`, `exhausted_forever`, `run_strictly_increasing` | `Request::new` + `next_id` | ids are in 1..2^53-1, never wrap, and strictly increase per client |

| `scan_count_bounded`, `scan_descriptor_bounded` | `NodeCall::ScanTxOutSet` | an accepted scan has 1..=64 descriptors, each 1..=512 printable ASCII code points |
| `conf_target_range` | `NodeCall::EstimateSmartFee` | accepted exactly when 1 <= n <= 1008 |
| `raw_tx_hex_shape` | `NodeCall::SendRawTransaction` | an accepted transaction is even-length, 2..=800000, all hex digits |
| `escape_printable_len` | `quote` on descriptors | escaping a printable descriptor at most doubles its length |
| `encode_some_valid`, `encode_invalid_rejected`, `encode_bad_id_rejected`, `method_names_distinct` | `Request::new_node` | a request exists only for an in-range id and a valid call, and equals the `{id,method,params}` frame with the method fixed by the call |

`lean/TlRpcClient/NodeCall.lean` mirrors the `node_call_golden_request_bytes`,
`descriptor_*`, `raw_tx_hex_bounds`, `conf_target_bounds` and `node_request_id_bounds`
vectors with `decide`. It abstracts `format!` to list concatenation and renders ids and
targets with `Nat.repr`.

Characters are modelled as code points (`Nat`) and JSON decoding by the adapter is
abstracted to `Outcome`. `decide` examples replay the unit-test vectors
(`zero_height_is_valid`, `missing_id_is_rejected`, `unauthorized_precedes_body_shape`,
`rpc_error_code_is_preserved`, `id_exhaustion_never_wraps`, ...). Run:

    cd lean && lake build && lake env lean AxiomCheck.lean

Axioms reported: only `propext`, `Quot.sound`, `Classical.choice`. The CI `lean`
job in `.github/workflows/rust-rpc.yml` repeats this; it has not run (not pushed).

## Native-node integration

`tests/regtest_node.rs` (ignored by default) drives every `ReadCall`, the
`best_block_height` helper, RPC error-code preservation (`-5` unknown block, `-8`
height beyond tip) and HTTP 401 handling against a real node. Run on 2026-10-30
against Bitcoin Core 31.1 in a throwaway regtest datadir (synthetic credentials,
`-listen=0`, 5 mined blocks), Rust 1.90.0 MSVC on Windows: 2 passed. Command:

    TL_RPC_NODE_URL=http://127.0.0.1:18999 TL_RPC_NODE_USER=<u> TL_RPC_NODE_PASS=<p> \
    TL_RPC_NODE_ADDRESS=<regtest address> cargo test --locked --test regtest_node -- --ignored

`node_calls_against_a_regtest_node` covers `NodeCall`: `scantxoutset` over
`addr(<address>)` returns success with a numeric `total_amount`, `estimatesmartfee`
returns an object with `feerate` or `errors`, and an undecodable `sendrawtransaction`
hex returns RPC code -22. Run on 2026-11-02 against Bitcoin Core 31.1 (throwaway
regtest datadir, synthetic credentials, `-listen=0`, 101 mined blocks), Rust 1.90.0
MSVC on Windows: 3 passed (both existing tests and the new one). The success paths of
`sendrawtransaction` (accepted broadcast) are not exercised by this test.

Not run against Litecoin Core or a TradeLayer-enabled node (none available locally).
