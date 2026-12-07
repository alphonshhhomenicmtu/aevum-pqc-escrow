#!/usr/bin/env bash
set -euo pipefail

# Turnkey deploy script for QDay Aevum Testnet (Chain ID 44005, Shanghai EVM)
# Requires PRIVATE_KEY in env (never hardcode keys).
# Usage:
#   PRIVATE_KEY=0x... ./scripts/deploy_aevum.sh --dry-run
#   PRIVATE_KEY=0x... ./scripts/deploy_aevum.sh --broadcast

RPC_URL="${RPC_URL:-https://rpc-test.qday.info}"
FORGE_BIN="${FORGE_BIN:-forge}"
MODE="${1:-}"

if [ $# -gt 1 ]; then
    echo "Usage: PRIVATE_KEY=0x... $0 [--dry-run|--broadcast]" >&2
    exit 2
fi

case "$MODE" in
    --dry-run)
        ;;
    --broadcast)
        ;;
    *)
        echo "Usage: PRIVATE_KEY=0x... $0 [--dry-run|--broadcast]" >&2
        echo "Refusing to broadcast without explicit --broadcast flag (use --dry-run to simulate)." >&2
        exit 2
        ;;
esac

if [ -z "${PRIVATE_KEY:-}" ]; then
    echo "ERROR: PRIVATE_KEY env var is required" >&2
    exit 1
fi

cd "$(dirname "$0")/../contracts"

if [ "$MODE" = "--dry-run" ]; then
    echo "[deploy_aevum] Running dry-run simulation against $RPC_URL (Chain 44005)..."
    "$FORGE_BIN" script script/Deploy.s.sol:DeployPqcInvoiceEscrow --rpc-url "$RPC_URL"
else
    echo "[deploy_aevum] Broadcasting to $RPC_URL (Chain 44005)..."
    "$FORGE_BIN" script script/Deploy.s.sol:DeployPqcInvoiceEscrow --rpc-url "$RPC_URL" --broadcast
fi
