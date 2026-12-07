# Aevum PQC Invoice Escrow

Post-quantum verifiable stablecoin (`tUSD8`) invoice escrow and EIP-3009 gasless settlement prototype targeting **QDay Aevum Testnet** (Chain ID `44005`, Shanghai EVM), built for **DoraHacks Aevum Builder Challenge #1 — Track: Invoice Payments**.

- **Live Web Console (GitHub Pages)**: [https://alphonshhhomenicmtu.github.io/aevum-pqc-escrow/](https://alphonshhhomenicmtu.github.io/aevum-pqc-escrow/)
- **Architecture & Security Deck (PDF)**: [https://alphonshhhomenicmtu.github.io/aevum-pqc-escrow/aevum-pqc-deck.pdf](https://alphonshhhomenicmtu.github.io/aevum-pqc-escrow/aevum-pqc-deck.pdf) ([`docs/aevum-pqc-deck.pdf`](docs/aevum-pqc-deck.pdf))
- **Demo Video (YouTube, 1080p)**: [https://www.youtube.com/watch?v=nkpk0sRM6qs](https://www.youtube.com/watch?v=nkpk0sRM6qs)
- **Demo Video (Google Drive Mirror)**: [https://drive.google.com/file/d/1t5ARAbQjU2kRelXB5-MEDg-ze2rieTbt/view?usp=sharing](https://drive.google.com/file/d/1t5ARAbQjU2kRelXB5-MEDg-ze2rieTbt/view?usp=sharing)

---

## System Architecture

```mermaid
flowchart LR
    M["Merchant / PQC Signer"] -->|"1. Issue Invoice + 256-bit Lamport Keygen\n(pqcPubKeyHash = sha256(pk0 || pk1))"| P["Payer Wallet"]
    P -->|"2a. Standard fund() OR\n2b. Gasless EIP-3009 receiveWithAuthorization\n(8-word nonce binds chainid, escrow, invoiceId, payer, merchant, amount, expiresAt, pqcPubKeyHash)"| E["PqcInvoiceEscrow.sol\n(Shanghai EVM · solc 0.8.28)"]
    T["tUSD8 Stablecoin\n0x4565...3483 (Chain 44005)"] <-->|"Escrow Custody & Settlement"| E
    M -->|"3a. releaseWithLamportProof()\nVerifies 256 SHA-256 preimages over\nsha256(abi.encode(invoiceId, amount, payer, merchant, chainid, escrow))"| E
    M -->|"3b. Merchant-only release(invoiceId, pqcSigDigest)\n(msg.sender == merchant; unverified ECDSA baseline)"| E
    P -->|"3c. refundExpired(invoiceId)\n(Allowed only when block.timestamp >= expiresAt)"| E
```

### Core Modules

- `contracts/src/PqcInvoiceEscrow.sol`: Shanghai-compatible (`evm_version = "shanghai"`, pinned `solc 0.8.28`) `tUSD8` (`0x456569838f1d43009A91ebA4263147Afd7233483`) escrow supporting standard `fund`, gasless EIP-3009 `fundWithAuthorization`, on-chain 256-bit Lamport-SHA256 proof verification (`releaseWithLamportProof`), and `refundExpired`.
  - **8-Word EIP-3009 Nonce Binding**: `authorizationNonce = keccak256(abi.encode(block.chainid, address(this), invoiceId, payer, merchant, amount, expiresAt, pqcPubKeyHash))`. Any relayer attempt to alter merchant, expiry, pubkey hash, payer, amount, or chain ID fails `receiveWithAuthorization` signature verification (`InvalidSigner`), and EIP-2 malleable signature replay reverts `InvoiceAlreadyExists`.
  - **Canonical Lamport Invoice Commitment & One-Time Key Guard**: `releaseWithLamportProof` recomputes `sha256(abi.encode(invoiceId, inv.amount, inv.payer, inv.merchant, block.chainid, address(this)))` on-chain, checks `lamportKeyConsumed` before hashing the 16 KB public key, and verifies all 256 SHA-256 preimages via fixed scratch-space calls to EVM precompile `0x02`.
  - **Reentrancy & SafeERC20 Hardening**: Every state-mutating entry point is protected by `nonReentrant` (`ReentrantCall`), and all ERC-20 transfers use low-level SafeERC20 helpers verifying non-empty contract code and return values (handling both standard bool-returning and void-returning tokens while rejecting `false` or EOA targets).
  - **Merchant-Only Escape Hatch**: `release(invoiceId, pqcSigDigest)` is a separate merchant-only baseline (`msg.sender == merchant`, non-zero digest, no Lamport verification). It emits `InvoiceReleasedWithoutProof` and leaves `releasedWithLamportProof[invoiceId] == false` so indexers can separate unverified ECDSA releases from verified Lamport proofs. A production PQC-only deployment should remove `release()` so a compromised merchant ECDSA key cannot skip Lamport verification.
- `pqc_verifier/`: Zero-dependency Python 3.11+ Lamport-SHA256 keygen, one-time signer guard (`LamportKeyReuseError`), verifier, and canonical ABI commitment/nonce builder matching Solidity word-for-word.
- `web/`: Local interactive console (`docs/index.html`, `docs/app.js`, and `docs/styles.css` match `web/` byte-for-byte). In-browser WebCrypto Lamport-SHA256 keygen and verification are real; EIP-3009 fund, release, and refund buttons drive a deterministic local state machine mirroring `PqcInvoiceEscrow.sol` revert checks without broadcasting transactions. Includes the 4-scenario Adversarial Quantum Breaker Lab and a direct topbar link to the architecture deck PDF.
- `scripts/deploy_aevum.sh`: Turnkey QDay Chain `44005` Foundry deploy script requiring `PRIVATE_KEY` via env var and an explicit `--dry-run` or `--broadcast` flag (refusing unknown flags or missing mode with exit code `2`).

---

## QDay Aevum Testnet Configuration & Environment Variables

| Parameter / Env Var | Value / Description |
|---|---|
| **Network** | QDay Aevum Testnet (`evm_version = "shanghai"`, `solc 0.8.28`) |
| **Chain ID** | `44005` (`0xabe5`) |
| **`RPC_URL`** | `https://rpc-test.qday.info` (default in `scripts/deploy_aevum.sh`; HTTPS POST JSON-RPC) |
| **Explorer** | `https://explorer-test.qday.info` |
| **Verified `tUSD8` Contract** | `0x456569838f1d43009A91ebA4263147Afd7233483` (`6` decimals, EIP-3009 `receiveWithAuthorization`) |
| **`PRIVATE_KEY`** | Deployer EOA private key (env var only; required at runtime by `scripts/deploy_aevum.sh`; never committed) |
| **`FORGE_BIN`** | Optional path override for `forge` (defaults to `forge` on `PATH`) |

---

## 60-Second Judge Verification Commands

### 1. Run Foundry Unit, Fuzz & Stateful Invariant Suite (Offline, Shanghai EVM)

```bash
cd contracts
forge test --offline -vv --gas-report
# Expected: 24 passed, 0 failed
# - 21 unit/adversarial tests (reentrancy, SafeERC20 void/false/EOA, EIP-2 malleability, exact expiry boundary, one-time key reuse)
# - 2 stateless fuzz suites (256 runs each: precompile Lamport equivalence + any 1-bit flip rejection, nonce domain separation)
# - 1 stateful handler invariant suite (256 runs, 8,192 calls, 0 reverts)
```

### 2. Run Python PQC Verifier & Browser Parity Suite

```bash
uv run --with pytest pytest -q
# Expected: 45 passed (pytest.ini configures pythonpath; Python 3.11+ required)

node --test tests/web/escrow_sim.test.mjs
# Expected: 7 passed (browser escrow simulator mirrors every PqcInvoiceEscrow revert)
```

### 3. Dry-Run QDay Chain `44005` Deployment (No Broadcast)

```bash
PRIVATE_KEY=0x<THROWAWAY_TESTNET_KEY> RPC_URL=https://rpc-test.qday.info ./scripts/deploy_aevum.sh --dry-run
# Simulates DeployPqcInvoiceEscrow against live Chain 44005 RPC (no transaction broadcast)
```

---

## Measured Gas & Security Verification Summary

### Gas Profile (`forge test --offline --gas-report`, `solc 0.8.28`, `via_ir = true`, `optimizer_runs = 200`)

| Function | Min Gas | Avg Gas | Max Gas | Notes |
|---|---:|---:|---:|---|
| Deployment (`PqcInvoiceEscrow`) | — | 1,054,437 | — | 4,732 runtime bytes |
| `fund()` | 27,993 | 106,799 | 206,418 | Standard ERC-20 `approve` + `transferFrom` |
| `fundWithAuthorization()` | 30,656 | 212,078 | 229,499 | Gasless EIP-3009 with 8-word nonce binding |
| `releaseWithLamportProof()` | 427,694 | 663,174 | 803,040 | Full 256-bit SHA-256 Lamport verification (`0x02` scratch-space precompile) |
| `verifyLamportProof()` | 2,953 | 98,497 | 166,095 | Pure proof verification helper |
| `release()` | 29,639 | 35,233 | 103,007 | Merchant-only ECDSA baseline (unverified) |
| `refundExpired()` | 29,234 | 42,473 | 72,204 | Permissionless refund once `block.timestamp >= expiresAt` |

### Automated Checks

- **Foundry (`evm_version = "shanghai"`)**: `24/24` passing (`21` unit/adversarial + `2` fuzz suites at 256 runs each + `1` stateful invariant suite at 256 runs / 8,192 calls / 0 reverts).
- **Python PQC Verifier**: `45/45` passing (`uv run --with pytest pytest -q`), including one-time key reuse protection, keypair integrity checks, uppercase `0X`/`0x` normalization, `uint256` amount and `uint64` expiry bounds, deploy-script flag safety, and byte-exact `web/` vs `docs/` parity.
- **Browser Simulator**: `7/7` passing (`node --test tests/web/escrow_sim.test.mjs`); Headless Chrome verified `0` console/page errors and `0px` horizontal overflow at both `1440x900` desktop and `390x844` mobile.
- **Static Analysis & Secret Scan**: Slither `0` High / `0` Medium (`--fail-medium` exit `0`), Aderyn `0` High, Gitleaks `0` secrets across git history and working tree.

---

## Known Constraints & Roadmap

- **Pre-Broadcast Prototype Status**: `tUSD8` (`0x4565...3483`) and QDay RPC (`44005`) are live and verified, while `PqcInvoiceEscrow` itself has not yet been broadcast on Chain `44005`. The GitHub Pages console performs real in-browser WebCrypto Lamport keygen/verification and local escrow state transitions without sending on-chain transactions.
- **One-Time Lamport Key Discipline**: Each Lamport-SHA256 keypair signs one canonical invoice commitment (`16 KB` public key hash committed as `bytes32`). Reusing a key across two invoices compromises security, so the contract marks settled keys in `lamportKeyConsumed` (`LamportKeyAlreadyUsed`) and `sign_message` refuses to sign a second distinct message with one key.
- **Roadmap**:
  1. Broadcast `PqcInvoiceEscrow` on QDay Aevum Testnet (`44005`) via `scripts/deploy_aevum.sh --broadcast` and wire live wallet/relayer signing into `web/app.js`.
  2. Upgrade from single-use Lamport keys to Merkle-authenticated XMSS trees so merchants can issue many invoices from one root commitment.
  3. Ship a drop-in TypeScript/Python merchant PQC checkout SDK ahead of QDay Mainnet launch.

---

## Screenshots

- [Overview](docs/screenshots/01-overview.png)
- [Lamport-SHA256 Keygen & Verify](docs/screenshots/02-lamport-keygen-verify.png)
- [EIP-3009 Gasless Escrow Flow](docs/screenshots/03-eip3009-escrow-flow.png)
- [Adversarial Quantum Breaker Lab](docs/screenshots/04-quantum-breaker-lab.png)

## License

Apache-2.0
