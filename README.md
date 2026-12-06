# Aevum PQC Invoice Escrow

Post-Quantum verifiable stablecoin (`tUSD8`) invoice escrow & EIP-3009 gasless settlement prototype targeting **QDay Aevum Testnet** (Chain ID `44005`, Shanghai EVM), built for **DoraHacks Aevum Builder Challenge #1 — Track: Invoice Payments (`4725`)**.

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
    M -->|"3b. Merchant-only release(invoiceId, pqcSigDigest)\n(msg.sender == merchant; no Lamport check)"| E
    P -->|"3c. refundExpired(invoiceId)\n(Allowed only when block.timestamp >= expiresAt)"| E
```

### Core Modules

- `contracts/src/PqcInvoiceEscrow.sol`: Shanghai-compatible (`evm_version = "shanghai"`) `tUSD8` (`0x456569838f1d43009A91ebA4263147Afd7233483`) escrow supporting standard `fund`, gasless EIP-3009 `fundWithAuthorization`, on-chain 256-bit Lamport-SHA256 proof verification (`releaseWithLamportProof`), and `refundExpired`.
  - **8-Word EIP-3009 Nonce Binding**: `authorizationNonce = keccak256(abi.encode(block.chainid, address(this), invoiceId, payer, merchant, amount, expiresAt, pqcPubKeyHash))`. Any relayer attempt to alter merchant, expiry, pubkey hash, payer, amount, or chain ID fails `receiveWithAuthorization` signature verification (`InvalidSigner`).
  - **Canonical Lamport Invoice Commitment**: `releaseWithLamportProof` recomputes `sha256(abi.encode(invoiceId, inv.amount, inv.payer, inv.merchant, block.chainid, address(this)))` on-chain and verifies all 256 SHA-256 preimages against the invoice's stored `pqcPubKeyHash`.
  - **Merchant-Only Escape Hatch**: `release(invoiceId, pqcSigDigest)` is a separate merchant-only path: the caller must be the stored merchant (`NotMerchant` otherwise), the digest must be non-zero (`ZeroCommitment` otherwise), and it does not verify a Lamport proof. It exists as an ECDSA baseline so gas and flow can be compared against `releaseWithLamportProof`, and it can only pay the stored merchant. In this prototype both paths are live. A production PQC-only deployment should remove `release()` so that a broken merchant ECDSA key cannot skip Lamport verification; until then, use `releaseWithLamportProof` whenever post-quantum proof verification must be enforced on-chain.
- `pqc_verifier/`: Zero-dependency Python 3.11+ hash-based Post-Quantum One-Time Signature (Lamport-SHA256) keygen, signing, verification, and canonical ABI commitment/nonce builder matching Solidity word-for-word.
- `web/`: Local interactive console. In-browser WebCrypto Lamport-SHA256 keygen and verification are real. EIP-3009 fund, release, and refund buttons step a deterministic local state machine (using the exact same 8-word nonce and invoice commitment encoding) and do not broadcast `PqcInvoiceEscrow`. Includes the 4-scenario Adversarial Quantum Breaker Lab. `docs/index.html`, `docs/app.js`, and `docs/styles.css` match `web/` byte-for-byte; GitHub Pages serves the `gh-pages` branch.
- `scripts/deploy_aevum.sh`: Turnkey QDay Chain `44005` Foundry deploy script (`PRIVATE_KEY` & `RPC_URL` via env vars, `--dry-run` verified against live RPC).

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
| **`FORGE_BIN`** | Optional path override for `forge` (defaults to `forge` on `PATH`, e.g., `~/.foundry/bin/forge`) |

---

## Quick Start & Step-by-Step Verification

### 1. Run Foundry Unit & Stateful Invariant Suite (Offline, Shanghai EVM)

```bash
cd contracts
forge test --offline -vv
# Expected: 18 passed, 0 failed (17 unit/adversarial tests + 1 stateful invariant suite: 256 runs, 8,192 calls, 0 reverts)
```

### 2. Run Python PQC Verifier Adversarial Suite

```bash
PYTHONPATH=. uv run --with pytest pytest -q
# Expected: 40 passed (Python 3.11+ required for @dataclass(slots=True); Node 20+ runs the browser parity checks)
node --test tests/web/escrow_sim.test.mjs
# Expected: 6 passed (browser escrow simulator mirrors every PqcInvoiceEscrow revert)
```

### 3. Dry-Run QDay Chain `44005` Deployment (No Broadcast)

```bash
PRIVATE_KEY=0x<THROWAWAY_TESTNET_KEY> RPC_URL=https://rpc-test.qday.info ./scripts/deploy_aevum.sh --dry-run
# Simulates DeployPqcInvoiceEscrow against live Chain 44005 RPC (~1,276,358 gas)
```

---

## Verification Summary

- **Foundry (`evm_version = "shanghai"`)**: `18/18` tests passing (`forge test --offline`: `17` unit & adversarial tests + `1` stateful handler invariant suite with `256` runs / `8,192` calls, `0` reverts, proving escrow accounting conservation, no double-settlement, timelock enforcement, future-only expiry at funding (`InvalidExpiry`), tampered Lamport proof rejection, unbound digest rejection, one-time Lamport key reuse rejection (`LamportKeyAlreadyUsed`), on-chain separation of verified Lamport releases from the ECDSA-only `release()` path (`releasedWithLamportProof`, `InvoiceReleasedWithoutProof`), and relayer substitution of merchant/expiry/pubkey hash/payer/amount reverting `InvalidSigner`)
- **Python PQC Verifier**: `40/40` adversarial tests passing (`pytest -q`, including the one-time signing guard `LamportKeyReuseError`, 256-bit minimum seeds, `uint64` expiry bounds), including static ABI cast-vector parity against Solidity and byte-for-byte invoice-id / commitment / nonce parity against the browser demo (`web/app.js`)
- **Slither**: `0` High / `0` Medium findings (`--fail-medium` exit `0`)
- **Gitleaks**: `0` secrets detected

---

## Known Constraints & Roadmap

- **Pre-Broadcast Prototype Status**: `tUSD8` (`0x4565...3483`) and QDay RPC (`44005`) are verified live, while `PqcInvoiceEscrow` itself has not yet been broadcast on Chain `44005`. The GitHub Pages console performs real in-browser WebCrypto Lamport keygen/verification and local escrow state transitions without sending on-chain transactions.
- **One-Time Lamport Key Discipline**: Each Lamport-SHA256 keypair signs a single canonical invoice commitment (`16 KB` public key hash committed as `bytes32`). Reusing a key across two invoices compromises security, so the escrow enforces it on-chain: once a key produces a Lamport proof it is marked in `lamportKeyConsumed`, a second proof or a new invoice committing to it reverts `LamportKeyAlreadyUsed`, and `sign_message` refuses to sign a second distinct message with one key.
- **Roadmap**:
  1. Broadcast `PqcInvoiceEscrow` on QDay Aevum Testnet (`44005`) via `scripts/deploy_aevum.sh` and wire live MetaMask/relayer broadcasting into `web/app.js`.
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
