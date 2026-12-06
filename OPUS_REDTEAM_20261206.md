# Red-Team Audit Round 2: PqcInvoiceEscrow, pqc_verifier, web console (2026-12-06)

Scope: `contracts/src/PqcInvoiceEscrow.sol`, `pqc_verifier/lamport.py`, `web/app.js` (the GitHub Pages console).
Focus: the escrow state machine's time edges, how verified and unverified releases look on-chain, and whether Python, the browser, and the contract agree on every byte and every revert.

Every finding below was reproduced with a failing test before it was fixed.

Result after fixes: `forge test --offline` 18/18 (invariant suite 256 runs / 8,192 calls, 0 reverts), `pytest -q` 40/40, `node --test tests/web/escrow_sim.test.mjs` 6/6, Slither `--fail-medium` exit 0, gitleaks 0 leaks. A headless Chrome click-through of the console showed 0 page errors.

## Findings

### P1 (fixed): invoices could be funded already expired

`_createInvoice` did not check `expiresAt`. If a payer funds with `expiresAt <= block.timestamp`, `refundExpired` succeeds in the same block. The merchant sees a valid `InvoiceFunded` event and starts delivering, and the payer can then pull the funds back before the merchant's Lamport release lands, or front-run it. The gasless path had the same gap.

Fix: `fund` and `fundWithAuthorization` revert `InvalidExpiry()` unless `expiresAt > block.timestamp`.
Test: `test_RevertWhen_FundWithExpiryNotInFuture` covers a past expiry, `now`, `0`, and the gasless path. None of them move any tokens, and `now + 1` is accepted.

### P2 (fixed): ECDSA-only releases looked the same as verified PQC releases

`release()` stored the merchant's arbitrary `pqcSigDigest` and emitted the same `InvoiceReleased` event as `releaseWithLamportProof`. An indexer or dashboard reading either one would show an unverified value as a post-quantum proof.

Fix:
- `release()` now emits `InvoiceReleasedWithoutProof`. `InvoiceReleased` is only emitted after an on-chain Lamport verification.
- A new `releasedWithLamportProof(invoiceId)` getter is set only by the verified path.
- The ABI change is additive. Function selectors are unchanged.

Test: `test_ReleaseWithoutProofIsDistinguishableFromLamportRelease`. It also shows that the ECDSA path does not consume the Lamport key.

### P1 (fixed): Python and the browser mapped invoice ids to different bytes32 values

Both tools turn a human-readable invoice id into the `bytes32` that the contract signs over, and they disagreed:

| Input | Python (before) | Browser (before) |
|---|---|---|
| `0X` + 64 hex | parsed as bytes32 | keccak256 of the string |
| `0x` + 64 non-hex chars | `ValueError` | keccak256 of the string |
| `" inv-1 "` | keccak256 with the spaces | keccak256 after `trim()` |

A merchant who signs in one tool would get a Lamport proof that the other tool rejects. Both now use one rule: exactly `0x`/`0X` plus 64 hex digits is the bytes32 itself. Any other non-empty string is hashed with keccak256 exactly as given.
Tests: `tests/test_web_parity.py` runs `web/app.js` under Node and compares invoice ids, commitments, and EIP-3009 nonces with Python byte for byte. One of the vectors has a 2^128 amount and a `uint64` max expiry.

### P1 (fixed): the browser console did not enforce the one-time key rule

The local simulator kept one global status string. After a release you could click Fund again, and it would accept the same consumed Lamport key and release a second time. It also ignored `InvoiceAlreadyExists`. Refunds read `expiresAt` from the editable form field instead of the value stored at funding time. Scenario C added the nonce to the live state, so a later real Fund click reported `AuthorizationUsed` even though nothing had been funded. Its "replay blocked" check was also always true.

Fix: a pure simulator (`createEscrowSim`, `simFund`, `simRelease`, `simRefund`) runs the contract's checks in the contract's order: `ZeroAddress`, `ZeroAmount`, `ZeroCommitment`, `InvalidExpiry`, `LamportKeyAlreadyUsed`, `InvoiceAlreadyExists`, then the token's `AuthorizationUsed`. It stores invoices by bytes32 id and tracks consumed keys. The UI and the lab scenarios call it, and the labs run on a scratch copy.
Tests: `tests/web/escrow_sim.test.mjs`, 6 cases.

### P2 (fixed): the Python helpers accepted inputs the contract can never use

- `authorization_nonce` accepted `expires_at >= 2^64`, but the escrow takes `uint64 expiresAt`, so that nonce could never be submitted. It now raises an error, and so does the browser.
- `generate_lamport_keypair(seed=b"short")` derived all 512 secrets from a 5-byte seed, which is brute-forceable. Seeds must now be at least 32 bytes.

Tests: `test_authorization_nonce_rejects_expiry_outside_uint64`, `test_keygen_rejects_seeds_shorter_than_256_bits`.

## Reviewed, no change

- Lamport bit order, the `sha256(digest || preimages)` signature digest, and the `sha256(pk0_i || pk1_i ...)` public-key hash match across Solidity, Python, and JS.
- Arithmetic: there is none on amounts. Funds move only as the exact stored `amount`. The invariant suite checks conservation.
- Reentrancy: status is written before every external `transfer`, and the token is immutable.
- Key consumption cannot be griefed. Only a valid proof consumes a key, and the reverted-proof case leaves no state.

## Residual risks (unchanged)

1. **P2: invoice id squatting.** Anyone can front-run `fund` with the same `invoiceId` and 1 wei. No funds are lost, but the payer must use a new id. Merchants must check `amount` and `payer` from `getInvoice`, not only the status. Keying invoices by `(payer, invoiceId)` would fix this, but it changes the commitment format.
2. **P3: release and refund race at expiry.** Once `expiresAt` passes, both are valid. Merchants should settle before expiry.
3. **P3: unbounded expiry.** A payer can lock funds until `uint64` max if the merchant never settles. This is the payer's own choice.
