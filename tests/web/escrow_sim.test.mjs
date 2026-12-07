// Node test for the browser escrow simulator in web/app.js.
// Run: node --test tests/web/escrow_sim.test.mjs
// The simulator must reject exactly what PqcInvoiceEscrow.sol rejects, in the same order.
import assert from "node:assert/strict";
import test from "node:test";

import { createEscrowSim, simFund, simRefund, simRelease } from "../../web/app.js";

const NOW = 1_800_000_000n;
const KEY_A = "0x" + "a1".repeat(32);
const KEY_B = "0x" + "b2".repeat(32);

function terms(overrides = {}) {
  return {
    invoiceId: "inv-sim-001",
    amount: 5_000_000n,
    merchant: "0x" + "11".repeat(20),
    payer: "0x" + "aa".repeat(20),
    escrow: "0x" + "bb".repeat(20),
    chainId: 44005n,
    expiresAt: NOW + 3600n,
    ...overrides,
  };
}

const validProof = (pubKeyHash) => ({ pubKeyHash, proofValid: true });

test("a Lamport key that settled one invoice cannot fund or release another", () => {
  const sim = createEscrowSim();
  assert.equal(simFund(sim, terms({ invoiceId: "inv-a" }), KEY_A, NOW).ok, true);
  assert.equal(simFund(sim, terms({ invoiceId: "inv-b" }), KEY_A, NOW).ok, true);

  assert.equal(simRelease(sim, "inv-a", validProof(KEY_A)).ok, true);

  const second = simRelease(sim, "inv-b", validProof(KEY_A));
  assert.equal(second.ok, false);
  assert.equal(second.error, "LamportKeyAlreadyUsed");
  assert.equal(sim.invoices.get(second.key).status, "Funded");

  const refund = simFund(sim, terms({ invoiceId: "inv-c" }), KEY_A, NOW);
  assert.equal(refund.ok, false);
  assert.equal(refund.error, "LamportKeyAlreadyUsed");
});

test("funding the same invoice id twice reverts InvoiceAlreadyExists", () => {
  const sim = createEscrowSim();
  assert.equal(simFund(sim, terms(), KEY_A, NOW).ok, true);
  const again = simFund(sim, terms({ amount: 1n }), KEY_B, NOW);
  assert.equal(again.ok, false);
  assert.equal(again.error, "InvoiceAlreadyExists");
  assert.equal(sim.invoices.get(again.key).amount, 5_000_000n);
});

test("refund uses the expiry stored at funding, not later edits to the form", () => {
  const sim = createEscrowSim();
  const funded = simFund(sim, terms({ expiresAt: NOW + 3600n }), KEY_A, NOW);
  assert.equal(funded.ok, true);
  // The caller has no way to pass a different expiry: only the stored one counts.
  const early = simRefund(sim, "inv-sim-001", NOW + 10n);
  assert.equal(early.ok, false);
  assert.equal(early.error, "NotExpired");
  assert.equal(simRefund(sim, "inv-sim-001", NOW + 3600n).ok, true);
  assert.equal(simRefund(sim, "inv-sim-001", NOW + 3600n).error, "InvalidStatus");
});

test("an invoice must expire strictly in the future when it is funded", () => {
  const sim = createEscrowSim();
  assert.equal(simFund(sim, terms({ expiresAt: NOW }), KEY_A, NOW).error, "InvalidExpiry");
  assert.equal(simFund(sim, terms({ expiresAt: NOW - 1n }), KEY_A, NOW).error, "InvalidExpiry");
  assert.equal(simFund(sim, terms({ expiresAt: 1n << 64n }), KEY_A, NOW).error, "InvalidExpiry");
  assert.equal(simFund(sim, terms({ expiresAt: NOW + 1n }), KEY_A, NOW).ok, true);
});

test("release requires the committed key and a valid proof, and only once", () => {
  const sim = createEscrowSim();
  simFund(sim, terms(), KEY_A, NOW);
  assert.equal(simRelease(sim, "inv-sim-001", validProof(KEY_B)).error, "InvalidLamportPubKeyHash");
  assert.equal(
    simRelease(sim, "inv-sim-001", { pubKeyHash: KEY_A, proofValid: false }).error,
    "InvalidLamportProof",
  );
  assert.equal(sim.consumedKeys.has(KEY_A), false);
  assert.equal(simRelease(sim, "inv-sim-001", validProof(KEY_A)).ok, true);
  assert.equal(simRelease(sim, "inv-sim-001", validProof(KEY_A)).error, "InvalidStatus");
  assert.equal(simRefund(sim, "inv-sim-001", NOW + 99_999n).error, "InvalidStatus");
});

test("replaying a funded EIP-3009 authorization reverts InvoiceAlreadyExists before the token", () => {
  const sim = createEscrowSim();
  assert.equal(simFund(sim, terms(), KEY_A, NOW, { nonce: "0x01" }).ok, true);
  assert.equal(simFund(sim, terms(), KEY_A, NOW, { nonce: "0x01" }).error, "InvoiceAlreadyExists");
  // A fresh invoice id with a consumed nonce is caught by the token.
  assert.equal(
    simFund(sim, terms({ invoiceId: "inv-other" }), KEY_B, NOW, { nonce: "0x01" }).error,
    "AuthorizationUsed",
  );
});

test("uppercase 0X addresses match parity and 0X zero address reverts ZeroAddress", () => {
  const sim = createEscrowSim();
  assert.equal(
    simFund(sim, terms({ merchant: "0X" + "00".repeat(20) }), KEY_A, NOW).error,
    "ZeroAddress",
  );
  assert.equal(
    simFund(sim, terms({ payer: "0X" + "00".repeat(20) }), KEY_A, NOW).error,
    "ZeroAddress",
  );
  assert.equal(
    simFund(sim, terms({ merchant: "0X" + "AB".repeat(20), payer: "0X" + "CD".repeat(20) }), KEY_A, NOW).ok,
    true,
  );
});
