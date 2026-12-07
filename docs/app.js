const encoder = new TextEncoder();

const KECCAK_RC = [
  0x0000000000000001n,
  0x0000000000008082n,
  0x800000000000808an,
  0x8000000080008000n,
  0x000000000000808bn,
  0x0000000080000001n,
  0x8000000080008081n,
  0x8000000000008009n,
  0x000000000000008an,
  0x0000000000000088n,
  0x0000000080008009n,
  0x000000008000000an,
  0x000000008000808bn,
  0x800000000000008bn,
  0x8000000000008089n,
  0x8000000000008003n,
  0x8000000000008002n,
  0x8000000000000080n,
  0x000000000000800an,
  0x800000008000000an,
  0x8000000080008081n,
  0x8000000000008080n,
  0x0000000080000001n,
  0x8000000080008008n,
];
const KECCAK_ROT = [
  [0, 36, 3, 41, 18],
  [1, 44, 10, 45, 2],
  [62, 6, 43, 15, 61],
  [28, 55, 25, 21, 56],
  [27, 20, 39, 8, 14],
];
const MASK64 = (1n << 64n) - 1n;

function rotl64(value, shift) {
  const bits = BigInt(shift) & 63n;
  const x = value & MASK64;
  if (bits === 0n) return x;
  return ((x << bits) | (x >> (64n - bits))) & MASK64;
}

function keccakF(state) {
  for (const roundConst of KECCAK_RC) {
    const columns = [0n, 0n, 0n, 0n, 0n];
    for (let x = 0; x < 5; x++) {
      columns[x] =
        state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
    }
    for (let x = 0; x < 5; x++) {
      const mixed = columns[(x + 4) % 5] ^ rotl64(columns[(x + 1) % 5], 1);
      for (let y = 0; y < 5; y++) state[x + 5 * y] ^= mixed;
    }
    const rotated = new Array(25).fill(0n);
    for (let x = 0; x < 5; x++) {
      for (let y = 0; y < 5; y++) {
        rotated[y + 5 * ((2 * x + 3 * y) % 5)] = rotl64(state[x + 5 * y], KECCAK_ROT[x][y]);
      }
    }
    for (let y = 0; y < 5; y++) {
      for (let x = 0; x < 5; x++) {
        state[x + 5 * y] =
          (rotated[x + 5 * y] ^
            ((~rotated[((x + 1) % 5) + 5 * y]) & rotated[((x + 2) % 5) + 5 * y])) &
          MASK64;
      }
    }
    state[0] = (state[0] ^ roundConst) & MASK64;
  }
}

export function keccak256(bytes) {
  const rate = 136;
  const tmp = Array.from(bytes);
  tmp.push(0x01);
  while (tmp.length % rate !== rate - 1) tmp.push(0);
  tmp.push(0x80);
  const padded = Uint8Array.from(tmp);
  const len = padded.length;
  const state = new Array(25).fill(0n);
  for (let offset = 0; offset < len; offset += rate) {
    for (let lane = 0; lane < rate / 8; lane++) {
      let word = 0n;
      const base = offset + lane * 8;
      for (let b = 0; b < 8; b++) word |= BigInt(padded[base + b]) << BigInt(8 * b);
      state[lane] ^= word;
    }
    keccakF(state);
  }
  const out = new Uint8Array(32);
  for (let lane = 0; lane < 4; lane++) {
    let word = state[lane];
    for (let b = 0; b < 8; b++) {
      out[lane * 8 + b] = Number(word & 0xffn);
      word >>= 8n;
    }
  }
  return out;
}

function toHex(bytes) {
  return "0x" + Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function bytesEqual(left, right) {
  if (left.length !== right.length) return false;
  for (let i = 0; i < left.length; i++) {
    if (left[i] !== right[i]) return false;
  }
  return true;
}

async function sha256(bytes) {
  const buf = await crypto.subtle.digest("SHA-256", bytes);
  return new Uint8Array(buf);
}

function concatBytes(...arrays) {
  const total = arrays.reduce((acc, item) => acc + item.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const item of arrays) {
    out.set(item, offset);
    offset += item.length;
  }
  return out;
}

function hexToBytes(hex) {
  const body = hex.startsWith("0x") || hex.startsWith("0X") ? hex.slice(2) : hex;
  if (body.length % 2 !== 0 || /[^0-9a-fA-F]/.test(body)) throw new Error("invalid hex");
  const out = new Uint8Array(body.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = Number.parseInt(body.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function wordFromUint(value) {
  let v = BigInt(value);
  if (v < 0n || v >= 1n << 256n) throw new Error("uint out of range");
  const word = new Uint8Array(32);
  for (let i = 31; i >= 0; i--) {
    word[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return word;
}

function wordFromAddress(addr) {
  if (typeof addr !== "string" || !/^0[xX][0-9a-fA-F]{40}$/.test(addr)) {
    throw new Error("address must be 20 bytes");
  }
  const word = new Uint8Array(32);
  word.set(hexToBytes(addr), 12);
  return word;
}

// Must match pqc_verifier.invoice_id_to_bytes32: exactly 0x/0X + 64 hex digits is the
// bytes32 itself; any other non-empty string is keccak256(utf-8) as given, with no trimming.
export function invoiceIdWord(invoiceId) {
  const text = typeof invoiceId === "string" ? invoiceId : String(invoiceId ?? "");
  if (!text) throw new Error("invoice id is required");
  if (/^0[xX][0-9a-fA-F]{64}$/.test(text)) return hexToBytes(text);
  return keccak256(encoder.encode(text));
}

const UINT64_LIMIT = 1n << 64n;

export function encodeInvoiceCommitment(terms) {
  return concatBytes(
    invoiceIdWord(terms.invoiceId),
    wordFromUint(terms.amount),
    wordFromAddress(terms.payer),
    wordFromAddress(terms.merchant),
    wordFromUint(terms.chainId),
    wordFromAddress(terms.escrow),
  );
}

export function authorizationNonceBytes(terms) {
  if (BigInt(terms.expiresAt) >= UINT64_LIMIT) throw new Error("expiresAt must fit in uint64");
  return keccak256(
    concatBytes(
      wordFromUint(terms.chainId),
      wordFromAddress(terms.escrow),
      invoiceIdWord(terms.invoiceId),
      wordFromAddress(terms.payer),
      wordFromAddress(terms.merchant),
      wordFromUint(terms.amount),
      wordFromUint(terms.expiresAt),
      hexToBytes(terms.pubKeyHash),
    ),
  );
}

// ---------------------------------------------------------------------------
// Local escrow simulator. Mirrors PqcInvoiceEscrow.sol check-for-check and in the
// same order, so the demo never accepts a transition the contract would revert.
// ---------------------------------------------------------------------------

export function createEscrowSim() {
  return { invoices: new Map(), consumedKeys: new Set(), usedNonces: new Set() };
}

function invoiceKey(invoiceId) {
  return toHex(invoiceIdWord(invoiceId));
}

function fail(error, key) {
  return { ok: false, error, key };
}

/** fund / fundWithAuthorization. `opts.nonce` models the token's EIP-3009 nonce check. */
export function simFund(sim, terms, pubKeyHash, nowSec, opts = {}) {
  const key = invoiceKey(terms.invoiceId);
  const zero = "0x" + "00".repeat(32);
  const now = BigInt(nowSec);
  const expiresAt = BigInt(terms.expiresAt);
  wordFromAddress(terms.payer);
  wordFromAddress(terms.merchant);
  if (/^0[xX]0{40}$/.test(terms.payer) || /^0[xX]0{40}$/.test(terms.merchant)) return fail("ZeroAddress", key);
  if (BigInt(terms.amount) <= 0n) return fail("ZeroAmount", key);
  if (!pubKeyHash || pubKeyHash.toLowerCase() === zero) return fail("ZeroCommitment", key);
  if (expiresAt >= UINT64_LIMIT || expiresAt <= now) return fail("InvalidExpiry", key);
  if (sim.consumedKeys.has(pubKeyHash.toLowerCase())) return fail("LamportKeyAlreadyUsed", key);
  if (sim.invoices.has(key)) return fail("InvoiceAlreadyExists", key);
  if (opts.nonce !== undefined) {
    if (sim.usedNonces.has(opts.nonce)) return fail("AuthorizationUsed", key);
    sim.usedNonces.add(opts.nonce);
  }
  sim.invoices.set(key, {
    ...terms,
    amount: BigInt(terms.amount),
    expiresAt,
    pubKeyHash: pubKeyHash.toLowerCase(),
    status: "Funded",
    releasedWithLamportProof: false,
  });
  return { ok: true, key };
}

/** releaseWithLamportProof. `proof.proofValid` is the result of the Lamport verification. */
export function simRelease(sim, invoiceId, proof) {
  const key = invoiceKey(invoiceId);
  const inv = sim.invoices.get(key);
  if (!inv || inv.status !== "Funded") return fail("InvalidStatus", key);
  if (sim.consumedKeys.has(inv.pubKeyHash)) return fail("LamportKeyAlreadyUsed", key);
  const pubKeyHash = String(proof.pubKeyHash || "").toLowerCase();
  if (pubKeyHash !== inv.pubKeyHash) return fail("InvalidLamportPubKeyHash", key);
  if (!proof.proofValid) return fail("InvalidLamportProof", key);
  sim.consumedKeys.add(pubKeyHash);
  inv.status = "Released";
  inv.releasedWithLamportProof = true;
  return { ok: true, key };
}

/** refundExpired. Uses only the expiry stored at funding time. */
export function simRefund(sim, invoiceId, nowSec) {
  const key = invoiceKey(invoiceId);
  const inv = sim.invoices.get(key);
  if (!inv || inv.status !== "Funded") return fail("InvalidStatus", key);
  if (BigInt(nowSec) < inv.expiresAt) return fail("NotExpired", key);
  inv.status = "Refunded";
  return { ok: true, key };
}

const state = {
  keypair: null,
  signature: null,
  payload: null,
  terms: null,
  currentInvoiceId: null,
  sim: createEscrowSim(),
};

function nowSeconds() {
  return BigInt(Math.floor(Date.now() / 1000));
}

function currentStatus() {
  if (!state.currentInvoiceId) return "None";
  const inv = state.sim.invoices.get(invoiceKey(state.currentInvoiceId));
  return inv ? inv.status : "None";
}

function parseNonNegativeBigInt(raw, label) {
  const text = String(raw ?? "").trim();
  if (!/^\d+$/.test(text)) throw new Error(`${label} must be a non-negative integer`);
  return BigInt(text);
}

function readTerms() {
  const chainId = parseNonNegativeBigInt(document.getElementById("chain-id").value, "chainId");
  if (chainId <= 0n) throw new Error("chainId must be positive");
  return {
    invoiceId: document.getElementById("invoice-id").value.trim() || "inv-aevum-001",
    amount: parseNonNegativeBigInt(document.getElementById("amount").value, "amount"),
    merchant: document.getElementById("merchant").value.trim(),
    payer: document.getElementById("payer").value.trim(),
    escrow: document.getElementById("escrow").value.trim(),
    chainId,
    expiresAt: parseNonNegativeBigInt(document.getElementById("expires-at").value, "expiresAt"),
  };
}

async function generateAndSign() {
  const terms = readTerms();
  if (terms.amount <= 0n) throw new Error("amount must be positive");
  const seed = crypto.getRandomValues(new Uint8Array(32));
  const sk0 = [];
  const sk1 = [];
  const pk0 = [];
  const pk1 = [];
  const pubChunks = [];

  for (let i = 0; i < 256; i++) {
    const idxBytes = new Uint8Array([(i >> 8) & 0xff, i & 0xff]);
    const s0 = await sha256(concatBytes(seed, idxBytes, new Uint8Array([0])));
    const s1 = await sha256(concatBytes(seed, idxBytes, new Uint8Array([1])));
    const p0 = await sha256(s0);
    const p1 = await sha256(s1);
    sk0.push(s0);
    sk1.push(s1);
    pk0.push(p0);
    pk1.push(p1);
    pubChunks.push(p0, p1);
  }

  const pubKeyHash = toHex(await sha256(concatBytes(...pubChunks)));
  const payload = encodeInvoiceCommitment(terms);
  const msgDigest = await sha256(payload);
  const preimages = [];
  for (let i = 0; i < 256; i++) {
    const bit = (msgDigest[Math.floor(i / 8)] >> (7 - (i % 8))) & 1;
    preimages.push(bit === 1 ? sk1[i] : sk0[i]);
  }
  const sigDigest = toHex(await sha256(concatBytes(msgDigest, ...preimages)));
  const nonce = toHex(authorizationNonceBytes({ ...terms, pubKeyHash }));

  state.keypair = { pk0, pk1, pubKeyHash };
  state.signature = { msgDigest, preimages, sigDigest };
  state.payload = payload;
  state.terms = terms;

  const out = document.getElementById("pqc-output");
  out.className = "output pass";
  out.textContent =
    `Generated 256-bit Lamport-SHA256 Keypair & Signature\n` +
    `pqcPubKeyHash: ${pubKeyHash}\n` +
    `invoiceCommitment: ${toHex(payload)}\n` +
    `messageDigest: ${toHex(msgDigest)}\n` +
    `pqcSigDigest:  ${sigDigest}\n` +
    `authorizationNonce: ${nonce}`;
}

async function verifyCurrentSignature(override = {}) {
  const out = document.getElementById("pqc-output");
  if (!state.keypair || !state.signature) {
    if (out) {
      out.className = "output fail";
      out.textContent = "Generate a keypair and signature first.";
    }
    return false;
  }

  const pk0 = state.keypair.pk0;
  const pk1 = state.keypair.pk1;
  const preimages = override.preimages || state.signature.preimages;
  const msgDigest = override.msgDigest || state.signature.msgDigest;
  const expectedPubHash = override.pubKeyHash || state.keypair.pubKeyHash;
  const expectedSig = override.sigDigest || state.signature.sigDigest;

  const pubChunks = [];
  for (let i = 0; i < 256; i++) pubChunks.push(pk0[i], pk1[i]);
  const actualPubHash = toHex(await sha256(concatBytes(...pubChunks)));
  if (actualPubHash !== expectedPubHash) return false;

  for (let i = 0; i < 256; i++) {
    const bit = (msgDigest[Math.floor(i / 8)] >> (7 - (i % 8))) & 1;
    const hashed = await sha256(preimages[i]);
    const target = bit === 1 ? pk1[i] : pk0[i];
    if (!bytesEqual(hashed, target)) return false;
  }

  const actualSig = toHex(await sha256(concatBytes(msgDigest, ...preimages)));
  return actualSig === expectedSig;
}

function updateEscrowUI(msg, ok = true) {
  document.getElementById("st-status").textContent = currentStatus();
  const log = document.getElementById("escrow-log");
  log.className = ok ? "output pass" : "output fail";
  log.textContent = msg;
}

function bootUi() {
  if (typeof document === "undefined") return;

  document.getElementById("btn-keygen").addEventListener("click", async () => {
    try {
      await generateAndSign();
    } catch (err) {
      const out = document.getElementById("pqc-output");
      out.className = "output fail";
      out.textContent = `FAIL: ${err.message}`;
    }
  });

  document.getElementById("btn-verify").addEventListener("click", async () => {
    const out = document.getElementById("pqc-output");
    if (!state.keypair || !state.signature) {
      out.className = "output fail";
      out.textContent = "Generate a keypair and signature first.";
      return;
    }
    try {
      const currentTerms = readTerms();
      const currentCommitment = encodeInvoiceCommitment(currentTerms);
      if (!bytesEqual(currentCommitment, state.payload)) {
        out.className = "output fail";
        out.textContent =
          "FAIL: Form terms changed since signing — current invoice commitment does not match the signed digest. Re-generate/sign with the updated terms.";
        return;
      }
    } catch (err) {
      out.className = "output fail";
      out.textContent = `FAIL: ${err.message}`;
      return;
    }
    const ok = await verifyCurrentSignature();
    out.className = ok ? "output pass" : "output fail";
    out.textContent = ok
      ? `PASS: Lamport-SHA256 preimages, pqcPubKeyHash, and pqcSigDigest match (${state.signature.sigDigest}).`
      : "FAIL: Lamport-SHA256 verification failed.";
  });

  document.getElementById("btn-fund-eip3009").addEventListener("click", async () => {
    try {
      if (!state.keypair) await generateAndSign();
      const terms = readTerms();
      const pubKeyHash = state.keypair.pubKeyHash;
      const nonce = toHex(authorizationNonceBytes({ ...terms, pubKeyHash }));
      const res = simFund(state.sim, terms, pubKeyHash, nowSeconds(), { nonce });
      if (!res.ok) {
        const hint =
          res.error === "LamportKeyAlreadyUsed"
            ? " This one-time key already produced a proof. Generate a fresh keypair."
            : res.error === "InvoiceAlreadyExists"
              ? " Use a new invoice ID."
              : "";
        updateEscrowUI(`REVERT ${res.error}() for ${terms.invoiceId}.${hint}`, false);
        return;
      }
      state.currentInvoiceId = terms.invoiceId;
      document.getElementById("st-nonce").textContent = nonce;
      document.getElementById("st-pkhash").textContent = pubKeyHash;
      document.getElementById("st-sigdigest").textContent = "-";
      updateEscrowUI(
        `Simulated local EIP-3009 fund for ${terms.invoiceId}. Nonce binds merchant, expiresAt, and pqcPubKeyHash. This page did not broadcast.`,
        true,
      );
    } catch (err) {
      updateEscrowUI(`FAIL: ${err.message}`, false);
    }
  });

  document.getElementById("btn-release-pqc").addEventListener("click", async () => {
    if (!state.currentInvoiceId || currentStatus() !== "Funded") {
      updateEscrowUI("REVERT InvalidStatus(): Invoice must be Funded before release.", false);
      return;
    }
    const inv = state.sim.invoices.get(invoiceKey(state.currentInvoiceId));
    const expectedDigest = await sha256(encodeInvoiceCommitment(inv));
    const digestMatches = bytesEqual(expectedDigest, state.signature.msgDigest);
    const proofValid = digestMatches && (await verifyCurrentSignature());
    const res = simRelease(state.sim, state.currentInvoiceId, {
      pubKeyHash: state.keypair.pubKeyHash,
      proofValid,
    });
    if (!res.ok) {
      const detail =
        res.error === "InvalidLamportProof"
          ? " The signature does not cover this invoice commitment (invoiceId, amount, payer, merchant, chainId, escrow)."
          : res.error === "LamportKeyAlreadyUsed"
            ? " A second proof from a one-time key would leak preimages for both bit values."
            : "";
      updateEscrowUI(`REVERT ${res.error}().${detail}`, false);
      return;
    }
    document.getElementById("st-sigdigest").textContent = state.signature.sigDigest;
    updateEscrowUI(
      `Simulated local Lamport release. Proof matched the on-chain invoice commitment and key ${state.keypair.pubKeyHash.slice(0, 18)}... is now consumed. This page did not broadcast.`,
      true,
    );
  });

  document.getElementById("btn-refund").addEventListener("click", () => {
    if (!state.currentInvoiceId) {
      updateEscrowUI("REVERT InvalidStatus(): Only Funded invoices can be refunded.", false);
      return;
    }
    const inv = state.sim.invoices.get(invoiceKey(state.currentInvoiceId));
    const now = nowSeconds();
    const res = simRefund(state.sim, state.currentInvoiceId, now);
    if (!res.ok) {
      updateEscrowUI(
        res.error === "NotExpired"
          ? `REVERT NotExpired(): now ${now} < stored expiresAt ${inv.expiresAt}.`
          : "REVERT InvalidStatus(): Only Funded invoices can be refunded.",
        false,
      );
      return;
    }
    updateEscrowUI(
      `Simulated local refund. now ${now} >= stored expiresAt ${inv.expiresAt}. This page did not broadcast.`,
      true,
    );
  });

  document.querySelectorAll(".lab-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      try {
        if (!state.keypair) await generateAndSign();
      } catch (err) {
        const out = document.getElementById("lab-output");
        out.className = "output fail";
        out.textContent = `FAIL: ${err.message}`;
        return;
      }
      const sc = btn.dataset.scenario;
      const out = document.getElementById("lab-output");
      if (sc === "tamper-preimage") {
        const tampered = state.signature.preimages.map((p, idx) => {
          if (idx !== 0) return p;
          const copy = new Uint8Array(p);
          copy[0] ^= 1;
          return copy;
        });
        const ok = await verifyCurrentSignature({ preimages: tampered });
        out.className = !ok ? "output pass" : "output fail";
        out.textContent = !ok
          ? "BLOCKED AS EXPECTED: InvalidLamportProof() — 1-bit flip in preimage[0] rejected."
          : "UNEXPECTED PASS";
      } else if (sc === "wrong-pkhash") {
        const ok = await verifyCurrentSignature({ pubKeyHash: "0x" + "00".repeat(32) });
        out.className = !ok ? "output pass" : "output fail";
        out.textContent = !ok
          ? "BLOCKED AS EXPECTED: InvalidLamportPubKeyHash() — mismatched commitment rejected."
          : "UNEXPECTED PASS";
      } else if (sc === "eip3009-replay") {
        let rawTerms;
        try {
          rawTerms = readTerms();
        } catch (err) {
          out.className = "output fail";
          out.textContent = `FAIL: ${err.message}`;
          return;
        }
        const now = nowSeconds();
        const terms = {
          ...rawTerms,
          expiresAt:
            rawTerms.expiresAt > now && rawTerms.expiresAt < UINT64_LIMIT - 1n
              ? rawTerms.expiresAt
              : now + 3600n,
        };
        const honest = toHex(authorizationNonceBytes({ ...terms, pubKeyHash: state.keypair.pubKeyHash }));
        const flipped =
          terms.merchant.toLowerCase() === "0x" + "22".repeat(20)
            ? "0x" + "33".repeat(20)
            : "0x" + "22".repeat(20);
        const hijack = toHex(
          authorizationNonceBytes({
            ...terms,
            merchant: flipped,
            pubKeyHash: state.keypair.pubKeyHash,
          }),
        );
        const later = toHex(
          authorizationNonceBytes({
            ...terms,
            expiresAt: terms.expiresAt + 1n,
            pubKeyHash: state.keypair.pubKeyHash,
          }),
        );
        // Scratch simulator: lab scenarios never touch the live escrow state above.
        const scratch = createEscrowSim();
        const pubKeyHash = state.keypair.pubKeyHash;
        const first = simFund(scratch, terms, pubKeyHash, now, { nonce: honest });
        const replay = simFund(scratch, terms, pubKeyHash, now, { nonce: honest });
        const replayBlocked = first.ok && replay.error === "InvoiceAlreadyExists" && scratch.usedNonces.has(honest);
        const distinct = honest !== hijack && honest !== later;
        out.className = distinct && replayBlocked ? "output pass" : "output fail";
        out.textContent =
          distinct && replayBlocked
            ? `BLOCKED AS EXPECTED: replaying the funded authorization reverts InvoiceAlreadyExists(), and the token has marked nonce ${honest} used. A substituted merchant yields nonce ${hijack}, so the payer's signature fails InvalidSigner().`
            : `UNEXPECTED: ${first.ok ? replay.error || "replay accepted" : first.error}`;
      } else if (sc === "premature-refund") {
        let terms;
        try {
          terms = readTerms();
        } catch (err) {
          out.className = "output fail";
          out.textContent = `FAIL: ${err.message}`;
          return;
        }
        const scratch = createEscrowSim();
        const now = nowSeconds();
        const funded = simFund(scratch, terms, state.keypair.pubKeyHash, now);
        const refund = funded.ok ? simRefund(scratch, terms.invoiceId, now) : funded;
        const blocked = !refund.ok && (refund.error === "NotExpired" || refund.error === "InvalidExpiry");
        out.className = blocked ? "output pass" : "output fail";
        out.textContent = !blocked
          ? `NOT BLOCKED: refund accepted at now ${now}.`
          : refund.error === "NotExpired"
            ? `BLOCKED AS EXPECTED: NotExpired() — now ${now} < stored expiresAt ${terms.expiresAt}.`
            : `BLOCKED AS EXPECTED: InvalidExpiry() — expiresAt ${terms.expiresAt} is not in the future, so the invoice cannot be funded and instantly refunded.`;
      }
    });
  });
}

bootUi();
