"""Cross-checks pqc_verifier against the browser demo (web/app.js) and hardens input bounds.

The escrow only sees bytes32 invoice ids. If Python and the browser map the same
human-readable id to different bytes32 values, a merchant who signs in one tool
produces a Lamport proof the other tool (and the contract) will reject.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from pqc_verifier import (
    authorization_nonce,
    build_invoice_commitment,
    generate_lamport_keypair,
    invoice_id_to_bytes32,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
NODE = shutil.which("node")
needs_node = pytest.mark.skipif(NODE is None, reason="node is required for browser parity checks")

INVOICE_IDS = [
    "inv-aevum-001",
    "0x" + "ab" * 32,
    "0X" + "ab" * 32,
    "0x" + "AB" * 32,
    "0x" + "g" * 64,
    " inv-1 ",
    "inv-\u00e9",
]

TERMS = [
    {
        "invoiceId": "inv-aevum-001",
        "amount": 5_000_000,
        "merchant": "0x1111111111111111111111111111111111111111",
        "payer": "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "escrow": "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        "chainId": 44005,
        "expiresAt": 1_893_456_000,
        "pubKeyHash": "0x" + "44" * 32,
    },
    {
        "invoiceId": "0X" + "cd" * 32,
        "amount": 2**128,
        "merchant": "0X" + "AB" * 20,
        "payer": "0x" + "0f" * 20,
        "escrow": "0X" + "ee" * 20,
        "chainId": 1,
        "expiresAt": 2**64 - 1,
        "pubKeyHash": "0x" + "55" * 32,
    },
]


def _run_node(script: str, payload: dict) -> dict:
    # Integers travel as decimal strings: JSON numbers above 2**53 lose precision in JS.
    payload = {
        **payload,
        "terms": [{k: str(v) if isinstance(v, int) else v for k, v in t.items()} for t in payload.get("terms", [])],
    }
    proc = subprocess.run(
        [NODE, str(REPO_ROOT / "tests" / "web" / script)],
        input=json.dumps(payload),
        capture_output=True,
        text=True,
        check=True,
        timeout=60,
    )
    return json.loads(proc.stdout)


@needs_node
def test_invoice_id_canonicalization_matches_browser():
    js = _run_node("parity.mjs", {"invoiceIds": INVOICE_IDS, "terms": []})["invoiceIds"]
    for invoice_id in INVOICE_IDS:
        assert "0x" + invoice_id_to_bytes32(invoice_id).hex() == js[invoice_id], invoice_id


@needs_node
def test_commitment_and_nonce_match_browser_byte_for_byte():
    js = _run_node("parity.mjs", {"invoiceIds": [], "terms": TERMS})
    for idx, t in enumerate(TERMS):
        commitment = build_invoice_commitment(
            t["invoiceId"], t["amount"], t["merchant"], payer=t["payer"], chain_id=t["chainId"], escrow=t["escrow"]
        )
        nonce = authorization_nonce(
            t["escrow"],
            t["invoiceId"],
            payer=t["payer"],
            merchant=t["merchant"],
            amount=t["amount"],
            expires_at=t["expiresAt"],
            pqc_pub_key_hash=t["pubKeyHash"],
            chain_id=t["chainId"],
        )
        assert "0x" + commitment.hex() == js["commitments"][idx]
        assert nonce == js["nonces"][idx]


@needs_node
def test_browser_escrow_simulator_matches_contract_rules():
    proc = subprocess.run(
        [NODE, "--test", str(REPO_ROOT / "tests" / "web" / "escrow_sim.test.mjs")],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr


def test_authorization_nonce_rejects_expiry_outside_uint64():
    # The escrow takes `uint64 expiresAt`. A nonce over a larger value can never be submitted.
    with pytest.raises(ValueError):
        authorization_nonce(
            "0x" + "bb" * 20,
            "inv-1",
            payer="0x" + "aa" * 20,
            merchant="0x" + "11" * 20,
            amount=1,
            expires_at=2**64,
            pqc_pub_key_hash="0x" + "44" * 32,
            chain_id=44005,
        )


@pytest.mark.parametrize("seed", [b"", b"short", b"\x00" * 31])
def test_keygen_rejects_seeds_shorter_than_256_bits(seed: bytes):
    # Every secret preimage is sha256(seed || idx || bit). A short seed caps the
    # whole key at the seed's entropy, so a 5-byte seed is brute-forceable.
    with pytest.raises(ValueError):
        generate_lamport_keypair(seed=seed)
