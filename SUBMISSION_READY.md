# DoraHacks Aevum Builder Challenge #1 (QDay) - Submission Ready

## Portal Fields
- **Hackathon**: Aevum Builder Challenge #1 (QDay) (`https://dorahacks.io/hackathon/qday/detail`, ID `2442`)
- **Track**: `4725: Invoice Payments` (`$1,500 USDT` pool: `$800` / `$500` / `$200`; closes `2026-12-11 08:00 UTC` / `16:00 UTC+8`)
- **Project Name**: **Aevum PQC Invoice Escrow**
- **Tagline**: `tUSD8 invoice escrow on QDay testnet: Lamport-SHA256 check before release, plus an EIP-3009 gasless fund path.`
- **GitHub Repository**: `https://github.com/alphonshhhomenicmtu/aevum-pqc-escrow`
- **Live Demo (GitHub Pages)**: `https://alphonshhhomenicmtu.github.io/aevum-pqc-escrow/`
- **Architecture & Security Deck (PDF)**: `https://alphonshhhomenicmtu.github.io/aevum-pqc-escrow/aevum-pqc-deck.pdf` (`docs/aevum-pqc-deck.pdf`)
- **Demo Video (YouTube, Public)**: `https://www.youtube.com/watch?v=nkpk0sRM6qs`
- **Demo Video (Google Drive Mirror)**: `https://drive.google.com/file/d/1t5ARAbQjU2kRelXB5-MEDg-ze2rieTbt/view?usp=sharing`
- **Tech Stack**: `Solidity 0.8.28, Foundry, Shanghai EVM, Python, Lamport-SHA256, EIP-3009, tUSD8, QDay chain 44005`
- **Public EVM Payout Wallet (USDT Prize Recipient)**: `0xFDD8F1ed6F01b23f105Cf71fad44462E48C2fA09`
- **License**: Apache-2.0

## Security & Deployment Disclosures (Accurate Judge Framing)
- **8-Word EIP-3009 Nonce Binding**: `authorizationNonce = keccak256(abi.encode(block.chainid, address(this), invoiceId, payer, merchant, amount, expiresAt, pqcPubKeyHash))` prevents relayers from substituting merchant, expiry, pubkey hash, payer, or amount.
- **Canonical Lamport Invoice Commitment**: `releaseWithLamportProof` verifies 256 SHA-256 preimages over `sha256(abi.encode(invoiceId, amount, payer, merchant, block.chainid, address(this)))`. `release(invoiceId, pqcSigDigest)` is a separate merchant-only path (`NotMerchant` for non-merchant callers) that does not check a Lamport proof.
- **Pre-Broadcast Status**: `tUSD8` (`0x456569838f1d43009A91ebA4263147Afd7233483`) on QDay Chain `44005` is verified live, while `PqcInvoiceEscrow` has not yet been broadcast. The GitHub Pages console executes real in-browser WebCrypto Lamport keygen/verification while fund/release/refund buttons step a local state machine.

## Verification Summary
- **Foundry (`forge test --offline`, Shanghai EVM, `solc 0.8.28`)**: **24/24 passed** (`PqcInvoiceEscrow.t.sol` `21` unit/adversarial tests covering reentrancy, SafeERC20 void/false/EOA tokens, EIP-2 malleability, on-chain Lamport one-time key enforcement, future-only expiry, and verified-vs-ECDSA release separation + `2` stateless fuzz suites at `256` runs each + `PqcInvoiceEscrowInvariant.t.sol` stateful handler invariant suite: `256` runs / `8,192` calls, `0` reverts, `0` discards)
- **Python PQC Verifier (`uv run --with pytest pytest -q`)**: **45/45 passed** (`pytest.ini` configures `pythonpath = .`; covers adversarial PQC, `0X`/`0x` normalization, `uint256`/`uint64` bounds, deploy-script flag guard, Python-vs-browser byte parity, and `7/7` `node --test tests/web/escrow_sim.test.mjs` simulator checks)
- **Slither & Aderyn Static Analysis**: **0 High / 0 Medium** Slither (`--fail-medium` exit `0`), **0 High** Aderyn on `PqcInvoiceEscrow.sol`
- **Gitleaks Secret Scan**: **0** leaks found across git history and working tree
- **QDay Chain `44005` RPC & Dry-Run Deploy**:
  - RPC `https://rpc-test.qday.info` live (`eth_chainId = 0xabe5`)
  - `scripts/deploy_aevum.sh --dry-run` simulation passed (`PqcInvoiceEscrow`, `1,054,437` contract deploy gas / `1,370,752` script estimate; `releaseWithLamportProof()` `427,694-803,040` gas)
- **Live Web Console (`web/` / `docs/` / `gh-pages`)**: Headless Chrome verified `0` console/page errors and `0px` horizontal overflow at both `1440x900` desktop and `390x844` mobile
- **1080p Demo Video**: `97.81s`, `1920x1080`, `30fps`, `-14 LUFS` normalized English voiceover, YouTube oEmbed `HTTP 200`
