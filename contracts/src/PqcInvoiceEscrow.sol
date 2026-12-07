// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

/// @notice Minimal ERC-20 interface for tUSD8 on QDay Aevum Testnet (Shanghai EVM).
interface IERC20Minimal {
    function transfer(address to, uint256 value) external returns (bool);
    function transferFrom(address from, address to, uint256 value) external returns (bool);
}

/// @notice EIP-3009 signed transfer interface implemented by tUSD8.
interface IERC3009Minimal {
    function receiveWithAuthorization(
        address from,
        address to,
        uint256 value,
        uint256 validAfter,
        uint256 validBefore,
        bytes32 nonce,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external;
}

/// @title PqcInvoiceEscrow
/// @notice Post-Quantum verifiable tUSD8 escrow supporting standard and gasless EIP-3009 settlement.
contract PqcInvoiceEscrow {
    enum Status {
        None,
        Funded,
        Released,
        Refunded
    }

    struct Invoice {
        address payer;
        address merchant;
        uint256 amount;
        uint64 expiresAt;
        bytes32 pqcPubKeyHash;
        bytes32 pqcSigDigest;
        Status status;
    }

    uint256 private constant LAMPORT_BITS = 256;
    uint256 private constant NOT_ENTERED = 1;
    uint256 private constant ENTERED = 2;

    IERC20Minimal public immutable token;

    uint256 private _locked = NOT_ENTERED;

    mapping(bytes32 invoiceId => Invoice) private _invoices;

    /// @notice Lamport keys are one-time. A key that has produced an on-chain proof can never sign or be funded again.
    mapping(bytes32 pqcPubKeyHash => bool) public lamportKeyConsumed;

    /// @notice True only when the invoice was settled by `releaseWithLamportProof`.
    /// `release()` stores a merchant-chosen digest that is NOT a verified Lamport proof.
    mapping(bytes32 invoiceId => bool) public releasedWithLamportProof;

    event InvoiceFunded(
        bytes32 indexed invoiceId,
        address indexed payer,
        address indexed merchant,
        uint256 amount,
        bytes32 pqcPubKeyHash,
        uint64 expiresAt
    );
    /// @notice Emitted only after an on-chain Lamport-SHA256 proof verified against the invoice commitment.
    event InvoiceReleased(bytes32 indexed invoiceId, bytes32 pqcSigDigest);
    /// @notice Emitted by the ECDSA-only `release()` escape hatch. `pqcSigDigest` is unverified.
    event InvoiceReleasedWithoutProof(bytes32 indexed invoiceId, bytes32 pqcSigDigest);
    event InvoiceRefunded(bytes32 indexed invoiceId, address indexed payer, uint256 amount);

    error ZeroAddress();
    error ZeroAmount();
    error ZeroCommitment();
    error InvalidExpiry();
    error InvoiceAlreadyExists();
    error InvalidStatus();
    error NotMerchant();
    error NotExpired();
    error InvalidLamportPubKeyHash();
    error InvalidLamportProof();
    error LamportKeyAlreadyUsed();
    error TransferFailed();
    error ReentrantCall();

    modifier nonReentrant() {
        if (_locked != NOT_ENTERED) revert ReentrantCall();
        _locked = ENTERED;
        _;
        _locked = NOT_ENTERED;
    }

    constructor(address token_) {
        if (token_ == address(0)) revert ZeroAddress();
        token = IERC20Minimal(token_);
    }

    function fund(
        bytes32 invoiceId,
        address merchant,
        uint256 amount,
        uint64 expiresAt,
        bytes32 pqcPubKeyHash
    ) external nonReentrant {
        _createInvoice(invoiceId, msg.sender, merchant, amount, expiresAt, pqcPubKeyHash);
        _safeTransferFrom(msg.sender, address(this), amount);
    }

    function fundWithAuthorization(
        bytes32 invoiceId,
        address from,
        address merchant,
        uint256 amount,
        uint64 expiresAt,
        bytes32 pqcPubKeyHash,
        uint256 validAfter,
        uint256 validBefore,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external nonReentrant {
        // EIP-3009 signs only from/to/value/window/nonce. The nonce commits every
        // relayer-supplied term so merchant, expiry, and the Lamport key cannot be swapped.
        bytes32 nonce = authorizationNonce(invoiceId, from, merchant, amount, expiresAt, pqcPubKeyHash);
        _createInvoice(invoiceId, from, merchant, amount, expiresAt, pqcPubKeyHash);
        IERC3009Minimal(address(token)).receiveWithAuthorization(
            from, address(this), amount, validAfter, validBefore, nonce, v, r, s
        );
    }

    /// @notice ECDSA-only escape hatch. Settles without a Lamport proof and is reported as unverified.
    function release(bytes32 invoiceId, bytes32 pqcSigDigest) external nonReentrant {
        Invoice storage inv = _invoices[invoiceId];
        if (inv.status != Status.Funded) revert InvalidStatus();
        if (msg.sender != inv.merchant) revert NotMerchant();
        if (pqcSigDigest == bytes32(0)) revert ZeroCommitment();

        inv.pqcSigDigest = pqcSigDigest;
        inv.status = Status.Released;
        emit InvoiceReleasedWithoutProof(invoiceId, pqcSigDigest);

        _safeTransfer(inv.merchant, inv.amount);
    }

    /// @notice Release escrow when the Lamport proof signs this invoice's on-chain commitment.
    function releaseWithLamportProof(
        bytes32 invoiceId,
        bytes32[256] calldata preimages,
        bytes32[256] calldata pk0,
        bytes32[256] calldata pk1
    ) external nonReentrant {
        Invoice storage inv = _invoices[invoiceId];
        if (inv.status != Status.Funded) revert InvalidStatus();
        if (msg.sender != inv.merchant) revert NotMerchant();

        bytes32 expectedPubKeyHash = inv.pqcPubKeyHash;
        // Check consumed key before hashing the 16 KB public key to save gas on replays.
        // A second published signature from the same key leaks preimages for both bit values.
        if (lamportKeyConsumed[expectedPubKeyHash]) revert LamportKeyAlreadyUsed();

        bytes32 pubKeyHash = computeLamportPubKeyHash(pk0, pk1);
        if (pubKeyHash != expectedPubKeyHash) revert InvalidLamportPubKeyHash();

        bytes32 messageDigest = invoiceMessageDigest(invoiceId);
        bytes32 sigDigest = verifyLamportProof(messageDigest, preimages, pk0, pk1);
        lamportKeyConsumed[pubKeyHash] = true;
        releasedWithLamportProof[invoiceId] = true;
        inv.pqcSigDigest = sigDigest;
        inv.status = Status.Released;
        emit InvoiceReleased(invoiceId, sigDigest);

        _safeTransfer(inv.merchant, inv.amount);
    }

    function refundExpired(bytes32 invoiceId) external nonReentrant {
        Invoice storage inv = _invoices[invoiceId];
        if (inv.status != Status.Funded) revert InvalidStatus();
        if (block.timestamp < inv.expiresAt) revert NotExpired();

        inv.status = Status.Refunded;
        emit InvoiceRefunded(invoiceId, inv.payer, inv.amount);

        _safeTransfer(inv.payer, inv.amount);
    }

    function computeLamportPubKeyHash(bytes32[256] calldata pk0, bytes32[256] calldata pk1)
        public
        pure
        returns (bytes32)
    {
        bytes memory buf = new bytes(LAMPORT_BITS * 64);
        for (uint256 i = 0; i < LAMPORT_BITS;) {
            bytes32 p0 = pk0[i];
            bytes32 p1 = pk1[i];
            assembly {
                let ptr := add(add(buf, 32), mul(i, 64))
                mstore(ptr, p0)
                mstore(add(ptr, 32), p1)
            }
            unchecked {
                ++i;
            }
        }
        return sha256(buf);
    }

    function verifyLamportProof(
        bytes32 messageDigest,
        bytes32[256] calldata preimages,
        bytes32[256] calldata pk0,
        bytes32[256] calldata pk1
    ) public view returns (bytes32) {
        uint256 msgUint = uint256(messageDigest);
        bytes memory sigBuf = new bytes(32 + LAMPORT_BITS * 32);
        assembly {
            mstore(add(sigBuf, 32), messageDigest)
        }
        for (uint256 i = 0; i < LAMPORT_BITS;) {
            uint256 bit = (msgUint >> (255 - i)) & 1;
            bytes32 preimage = preimages[i];
            bytes32 expectedPk = bit == 1 ? pk1[i] : pk0[i];
            bytes32 computedPk;
            // Reuse Solidity scratch space (0x00..0x3f) for SHA-256 precompile 0x02 to avoid
            // 256 heap allocations (~16 KB quadratic memory expansion) inside the loop.
            assembly {
                mstore(0x00, preimage)
                if iszero(staticcall(gas(), 0x02, 0x00, 32, 0x20, 32)) {
                    revert(0, 0)
                }
                computedPk := mload(0x20)
                mstore(add(add(sigBuf, 64), mul(i, 32)), preimage)
            }
            if (computedPk != expectedPk) revert InvalidLamportProof();
            unchecked {
                ++i;
            }
        }
        return sha256(sigBuf);
    }

    /// @notice EIP-3009 nonce. Relayers cannot substitute payer, merchant, amount, expiry, or the Lamport key.
    function authorizationNonce(
        bytes32 invoiceId,
        address payer,
        address merchant,
        uint256 amount,
        uint64 expiresAt,
        bytes32 pqcPubKeyHash
    ) public view returns (bytes32) {
        return keccak256(
            abi.encode(block.chainid, address(this), invoiceId, payer, merchant, amount, expiresAt, pqcPubKeyHash)
        );
    }

    /// @notice ABI encoding of the stored invoice. Lamport signatures must cover these exact bytes.
    function invoiceCommitment(bytes32 invoiceId) public view returns (bytes memory) {
        Invoice storage inv = _invoices[invoiceId];
        return abi.encode(invoiceId, inv.amount, inv.payer, inv.merchant, block.chainid, address(this));
    }

    /// @notice sha256 of `invoiceCommitment`. This is the only digest `releaseWithLamportProof` accepts.
    function invoiceMessageDigest(bytes32 invoiceId) public view returns (bytes32) {
        return sha256(invoiceCommitment(invoiceId));
    }

    function getInvoice(bytes32 invoiceId) external view returns (Invoice memory) {
        return _invoices[invoiceId];
    }

    function _createInvoice(
        bytes32 invoiceId,
        address payer,
        address merchant,
        uint256 amount,
        uint64 expiresAt,
        bytes32 pqcPubKeyHash
    ) private {
        if (payer == address(0) || merchant == address(0)) revert ZeroAddress();
        if (amount == 0) revert ZeroAmount();
        if (pqcPubKeyHash == bytes32(0)) revert ZeroCommitment();
        // An already-expired invoice is refundable in the same block, which lets a payer
        // claw funds back after the merchant has acted on InvoiceFunded.
        if (expiresAt <= block.timestamp) revert InvalidExpiry();
        if (lamportKeyConsumed[pqcPubKeyHash]) revert LamportKeyAlreadyUsed();
        if (_invoices[invoiceId].status != Status.None) revert InvoiceAlreadyExists();

        _invoices[invoiceId] = Invoice({
            payer: payer,
            merchant: merchant,
            amount: amount,
            expiresAt: expiresAt,
            pqcPubKeyHash: pqcPubKeyHash,
            pqcSigDigest: bytes32(0),
            status: Status.Funded
        });

        emit InvoiceFunded(invoiceId, payer, merchant, amount, pqcPubKeyHash, expiresAt);
    }

    function _safeTransfer(address to, uint256 amount) private {
        address tok = address(token);
        if (tok.code.length == 0) revert TransferFailed();
        (bool ok, bytes memory data) = tok.call(abi.encodeWithSelector(IERC20Minimal.transfer.selector, to, amount));
        if (!ok || (data.length != 0 && !abi.decode(data, (bool)))) revert TransferFailed();
    }

    function _safeTransferFrom(address from, address to, uint256 amount) private {
        address tok = address(token);
        if (tok.code.length == 0) revert TransferFailed();
        (bool ok, bytes memory data) =
            tok.call(abi.encodeWithSelector(IERC20Minimal.transferFrom.selector, from, to, amount));
        if (!ok || (data.length != 0 && !abi.decode(data, (bool)))) revert TransferFailed();
    }
}
