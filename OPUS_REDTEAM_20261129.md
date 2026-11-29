# Red-Team Audit: PqcInvoiceEscrow + pqc_verifier (2026-11-29)

Scope: `contracts/src/PqcInvoiceEscrow.sol`, `contracts/test/*`, `pqc_verifier/lamport.py`.
One bounded manual pass focused on Lamport one-time key discipline, EIP-3009 nonce/deadline/domain binding, and release paths.

Result after fixes: `forge test --offline` 16/16 (invariant suite 256 runs / 8,192 calls, 0 reverts), `pytest -q` 33/33.

## Findings

### P1 (fixed): Lamport one-time keys were not enforced on-chain

`_createInvoice` and `releaseWithLamportProof` accepted the same `pqcPubKeyHash` on any number of invoices. Each proof publishes 256 preimages in calldata. Two proofs over different digests reveal both preimages at every bit where the digests differ, and anyone who sees both can then assemble a valid signature for any digest that matches one of them at each bit. The README already said that reuse breaks security, but nothing enforced it, and the invariant handler itself signed every invoice with one key.

Fix:
- New `mapping(bytes32 => bool) public lamportKeyConsumed`, set when a proof verifies.
- `releaseWithLamportProof` reverts `LamportKeyAlreadyUsed` if the key has already produced a proof.
- `fund` / `fundWithAuthorization` revert `LamportKeyAlreadyUsed` if the committed key is already consumed. This cannot be used for griefing, because only a valid proof from the merchant consumes a key.
- An invoice stranded on a consumed key can still be refunded after expiry, or released by the merchant through the existing `release` escape hatch.

Tests:
- `test_RevertWhen_LamportKeyReusedAcrossInvoices`: two live invoices on one key. The first proof settles, the second valid proof reverts, a new invoice on the same key reverts, and the stranded invoice refunds after expiry.
- The invariant handler now derives a fresh key for each invoice. A new probe asserts that a consumed key can never be funded again. This also removed the 2,060 handler reverts that the new rule would otherwise cause.

### P1 (fixed): the off-chain signer allowed silent key reuse

`sign_message` would sign any number of different messages with one `LamportKeypair`.

Fix: a process-local guard keyed by `pub_key_hash`. Signing a second, different digest raises `LamportKeyReuseError`. Re-signing the same message is deterministic and reveals nothing new, so it is allowed. `verify_signature` now also rejects public-key or preimage elements that are not exactly 32 bytes, which matches the `bytes32[256]` Solidity ABI and removes `pk0 || pk1` framing ambiguity.

Tests: `test_one_time_key_refuses_second_distinct_message`, `test_non_32_byte_public_key_elements_rejected`.

Limitation: the guard only lasts for the current process. A production signer must persist consumed keys, or move to XMSS/SPHINCS+ (already on the roadmap).

## Reviewed, no change

- **EIP-3009 binding.** The nonce covers `chainid, escrow, invoiceId, payer, merchant, amount, expiresAt, pqcPubKeyHash`. The token checks `from`, `to == escrow`, `value`, and the time window under its own EIP-712 domain. `receiveWithAuthorization` requires `msg.sender == to`, so a front-runner cannot redirect funds. A different typehash stops the signature from being replayed through `transferWithAuthorization`. A relayer that front-runs with the exact same arguments produces the same invoice.
- **Lamport verification.** Bit order (MSB first) and the `sha256(messageDigest || preimages)` signature digest match the Python implementation. The message digest is recomputed on-chain from stored invoice fields, so a proof cannot be replayed across invoices, escrows, or chains.
- **Reentrancy and CEI.** Status is written before every external `transfer`, and the token is immutable.

## Residual risks (documented, not changed, to keep the ABI and demo stable)

1. **P2, design: `release()` bypasses PQC.** The merchant can settle with any non-zero `pqcSigDigest`, and the contract emits the same `InvoiceReleased` event as a verified release. Both paths are gated on the merchant's ECDSA `msg.sender`, so under a quantum threat model the Lamport proof does not currently protect funds that are paid out to an ECDSA address. Recommendation: add a per-invoice `requireLamport` flag chosen at funding time, and emit a distinct `InvoiceReleasedUnverified` event from `release()`.
2. **P2, griefing: invoice ID squatting.** Anyone can front-run `fund` or `fundWithAuthorization` with the same `invoiceId` and 1 wei, which makes the real transaction revert with `InvoiceAlreadyExists`. No funds are lost, but the payer must re-sign under a new ID. Recommendation: key invoices by `keccak256(payer, invoiceId)`.
3. **P3: release and refund race after expiry.** Both are valid once `expiresAt` has passed, so whichever transaction lands first wins. This is acceptable, but it should be documented for merchants.
