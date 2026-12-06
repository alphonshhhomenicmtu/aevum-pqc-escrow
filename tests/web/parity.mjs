// Reads JSON vectors on stdin and prints the web/app.js encodings on stdout.
// Used by tests/test_web_parity.py to prove Python and the browser demo agree byte for byte.
import { authorizationNonceBytes, encodeInvoiceCommitment, invoiceIdWord } from "../../web/app.js";

const toHex = (bytes) => "0x" + Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");

let raw = "";
for await (const chunk of process.stdin) raw += chunk;
const input = JSON.parse(raw);

const out = { invoiceIds: {}, commitments: [], nonces: [] };
for (const id of input.invoiceIds) {
  try {
    out.invoiceIds[id] = toHex(invoiceIdWord(id));
  } catch (err) {
    out.invoiceIds[id] = `error: ${err.message}`;
  }
}
for (const t of input.terms) {
  const terms = { ...t, amount: BigInt(t.amount), chainId: BigInt(t.chainId), expiresAt: BigInt(t.expiresAt) };
  out.commitments.push(toHex(encodeInvoiceCommitment(terms)));
  out.nonces.push(toHex(authorizationNonceBytes(terms)));
}
process.stdout.write(JSON.stringify(out));
