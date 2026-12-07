// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {PqcInvoiceEscrow} from "../src/PqcInvoiceEscrow.sol";

interface Vm {
    function prank(address msgSender) external;
    function warp(uint256 newTimestamp) external;
    function addr(uint256 privateKey) external pure returns (address);
    function sign(uint256 privateKey, bytes32 digest) external pure returns (uint8 v, bytes32 r, bytes32 s);
    function expectRevert(bytes4 revertSelector) external;
}

contract MockTUSD8 {
    string public constant name = "tUSD8";
    string public constant version = "2";
    uint8 public constant decimals = 6;

    bytes32 public constant RECEIVE_WITH_AUTHORIZATION_TYPEHASH = keccak256(
        "ReceiveWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)"
    );
    bytes32 public immutable DOMAIN_SEPARATOR;

    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;
    mapping(address => mapping(bytes32 => bool)) public authorizationState;

    error AuthorizationUsed();
    error InvalidSigner();
    error ExpiredAuthorization();

    constructor() {
        DOMAIN_SEPARATOR = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256(bytes(name)),
                keccak256(bytes(version)),
                block.chainid,
                address(this)
            )
        );
    }

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        return true;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        require(balanceOf[msg.sender] >= amount, "INSUFFICIENT");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        require(balanceOf[from] >= amount, "INSUFFICIENT");
        require(allowance[from][msg.sender] >= amount, "ALLOWANCE");
        allowance[from][msg.sender] -= amount;
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        return true;
    }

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
    ) external {
        if (block.timestamp <= validAfter || block.timestamp >= validBefore) revert ExpiredAuthorization();
        if (authorizationState[from][nonce]) revert AuthorizationUsed();

        bytes32 structHash = keccak256(
            abi.encode(RECEIVE_WITH_AUTHORIZATION_TYPEHASH, from, to, value, validAfter, validBefore, nonce)
        );
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", DOMAIN_SEPARATOR, structHash));
        address signer = ecrecover(digest, v, r, s);
        if (signer == address(0) || signer != from) revert InvalidSigner();

        authorizationState[from][nonce] = true;
        require(balanceOf[from] >= value, "INSUFFICIENT");
        balanceOf[from] -= value;
        balanceOf[to] += value;
    }
}

contract PqcInvoiceEscrowTest {
    Vm private constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    MockTUSD8 private tusd8;
    PqcInvoiceEscrow private escrow;

    uint256 private constant PAYER_PK = 0xA11CE;
    address private payer;
    address private merchant = address(0xBEEF);

    function setUp() public {
        payer = vm.addr(PAYER_PK);
        tusd8 = new MockTUSD8();
        escrow = new PqcInvoiceEscrow(address(tusd8));
        tusd8.mint(payer, 100_000_000); // 100 tUSD8 (6 decimals)
    }

    function _makeLamport(bytes32 seed)
        internal
        pure
        returns (bytes32[256] memory sk0, bytes32[256] memory sk1, bytes32[256] memory pk0, bytes32[256] memory pk1)
    {
        for (uint256 i = 0; i < 256; i++) {
            sk0[i] = sha256(abi.encodePacked(seed, uint16(i), uint8(0)));
            sk1[i] = sha256(abi.encodePacked(seed, uint16(i), uint8(1)));
            pk0[i] = sha256(abi.encodePacked(sk0[i]));
            pk1[i] = sha256(abi.encodePacked(sk1[i]));
        }
    }

    function _signLamport(bytes32 msgDigest, bytes32[256] memory sk0, bytes32[256] memory sk1)
        internal
        pure
        returns (bytes32[256] memory preimages)
    {
        uint256 m = uint256(msgDigest);
        for (uint256 i = 0; i < 256; i++) {
            uint256 bit = (m >> (255 - i)) & 1;
            preimages[i] = bit == 1 ? sk1[i] : sk0[i];
        }
    }

    function _signReceiveAuth(
        uint256 pk,
        address to,
        uint256 value,
        uint256 validAfter,
        uint256 validBefore,
        bytes32 nonce
    ) internal view returns (uint8 v, bytes32 r, bytes32 s) {
        address from = vm.addr(pk);
        bytes32 structHash = keccak256(
            abi.encode(tusd8.RECEIVE_WITH_AUTHORIZATION_TYPEHASH(), from, to, value, validAfter, validBefore, nonce)
        );
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", tusd8.DOMAIN_SEPARATOR(), structHash));
        return vm.sign(pk, digest);
    }

    function test_FundAndReleaseWithValidLamportProof() public {
        (bytes32[256] memory sk0, bytes32[256] memory sk1, bytes32[256] memory pk0, bytes32[256] memory pk1) =
            _makeLamport(keccak256("seed-1"));
        bytes32 pubHash = escrow.computeLamportPubKeyHash(pk0, pk1);
        bytes32 invoiceId = keccak256("inv-001");

        vm.prank(payer);
        tusd8.approve(address(escrow), 5_000_000);
        vm.prank(payer);
        escrow.fund(invoiceId, merchant, 5_000_000, uint64(block.timestamp + 1 days), pubHash);

        bytes32 msgDigest = escrow.invoiceMessageDigest(invoiceId);
        bytes32[256] memory preimages = _signLamport(msgDigest, sk0, sk1);

        vm.prank(merchant);
        escrow.releaseWithLamportProof(invoiceId, preimages, pk0, pk1);

        assert(tusd8.balanceOf(merchant) == 5_000_000);
        assert(escrow.getInvoice(invoiceId).status == PqcInvoiceEscrow.Status.Released);
    }

    function test_FundWithAuthorizationEIP3009Gasless() public {
        (, , bytes32[256] memory pk0, bytes32[256] memory pk1) = _makeLamport(keccak256("seed-2"));
        bytes32 pubHash = escrow.computeLamportPubKeyHash(pk0, pk1);
        bytes32 invoiceId = keccak256("inv-gasless");
        uint64 expiry = uint64(block.timestamp + 1 days);
        uint256 validBefore = block.timestamp + 1 hours;
        bytes32 nonce = escrow.authorizationNonce(invoiceId, payer, merchant, 10_000_000, expiry, pubHash);

        (uint8 v, bytes32 r, bytes32 s) = _signReceiveAuth(
            PAYER_PK, address(escrow), 10_000_000, 0, validBefore, nonce
        );

        // Relayer submits without payer paying native tQDAY gas. The nonce already binds merchant, expiry, and key.
        escrow.fundWithAuthorization(
            invoiceId, payer, merchant, 10_000_000, expiry, pubHash, 0, validBefore, v, r, s
        );

        assert(tusd8.balanceOf(address(escrow)) == 10_000_000);
        assert(escrow.getInvoice(invoiceId).payer == payer);
    }

    function test_RevertWhen_ReplayInvoiceOrAuthorization() public {
        (, , bytes32[256] memory pk0, bytes32[256] memory pk1) = _makeLamport(keccak256("seed-3"));
        bytes32 pubHash = escrow.computeLamportPubKeyHash(pk0, pk1);
        bytes32 invoiceId = keccak256("inv-replay");
        uint64 expiry = uint64(block.timestamp + 1 days);
        uint256 validBefore = block.timestamp + 1 hours;
        bytes32 nonce = escrow.authorizationNonce(invoiceId, payer, merchant, 1_000_000, expiry, pubHash);

        (uint8 v, bytes32 r, bytes32 s) = _signReceiveAuth(
            PAYER_PK, address(escrow), 1_000_000, 0, validBefore, nonce
        );

        escrow.fundWithAuthorization(
            invoiceId, payer, merchant, 1_000_000, expiry, pubHash, 0, validBefore, v, r, s
        );

        vm.expectRevert(PqcInvoiceEscrow.InvoiceAlreadyExists.selector);
        escrow.fundWithAuthorization(
            invoiceId, payer, merchant, 1_000_000, expiry, pubHash, 0, validBefore, v, r, s
        );
    }

    function test_RevertWhen_RelayerHijacksEIP3009Terms() public {
        (, , bytes32[256] memory pk0, bytes32[256] memory pk1) = _makeLamport(keccak256("seed-hijack"));
        bytes32 honestHash = escrow.computeLamportPubKeyHash(pk0, pk1);
        bytes32 invoiceId = keccak256("inv-hijack");
        uint64 honestExpiry = uint64(block.timestamp + 1 days);
        uint256 validBefore = block.timestamp + 1 hours;
        bytes32 nonce = escrow.authorizationNonce(invoiceId, payer, merchant, 4_000_000, honestExpiry, honestHash);
        assert(
            nonce
                == keccak256(
                    abi.encode(
                        block.chainid, address(escrow), invoiceId, payer, merchant, uint256(4_000_000), honestExpiry, honestHash
                    )
                )
        );

        (uint8 v, bytes32 r, bytes32 s) =
            _signReceiveAuth(PAYER_PK, address(escrow), 4_000_000, 0, validBefore, nonce);

        address attackerMerchant = address(0xBAD);
        uint64 swappedExpiry = uint64(block.timestamp + 30 days);
        bytes32 swappedPk = keccak256("attacker-pk");

        vm.expectRevert(MockTUSD8.InvalidSigner.selector);
        escrow.fundWithAuthorization(
            invoiceId, payer, attackerMerchant, 4_000_000, honestExpiry, honestHash, 0, validBefore, v, r, s
        );

        vm.expectRevert(MockTUSD8.InvalidSigner.selector);
        escrow.fundWithAuthorization(
            invoiceId, payer, merchant, 4_000_000, swappedExpiry, honestHash, 0, validBefore, v, r, s
        );

        vm.expectRevert(MockTUSD8.InvalidSigner.selector);
        escrow.fundWithAuthorization(
            invoiceId, payer, merchant, 4_000_000, honestExpiry, swappedPk, 0, validBefore, v, r, s
        );

        vm.expectRevert(MockTUSD8.InvalidSigner.selector);
        escrow.fundWithAuthorization(
            invoiceId, address(0xB0B), merchant, 4_000_000, honestExpiry, honestHash, 0, validBefore, v, r, s
        );

        vm.expectRevert(MockTUSD8.InvalidSigner.selector);
        escrow.fundWithAuthorization(
            invoiceId, payer, merchant, 4_000_001, honestExpiry, honestHash, 0, validBefore, v, r, s
        );

        escrow.fundWithAuthorization(
            invoiceId, payer, merchant, 4_000_000, honestExpiry, honestHash, 0, validBefore, v, r, s
        );
        PqcInvoiceEscrow.Invoice memory inv = escrow.getInvoice(invoiceId);
        assert(inv.merchant == merchant);
        assert(inv.expiresAt == honestExpiry);
        assert(inv.pqcPubKeyHash == honestHash);
        assert(tusd8.balanceOf(address(escrow)) == 4_000_000);
    }

    function test_RevertWhen_TamperedLamportPreimage() public {
        (bytes32[256] memory sk0, bytes32[256] memory sk1, bytes32[256] memory pk0, bytes32[256] memory pk1) =
            _makeLamport(keccak256("seed-4"));
        bytes32 pubHash = escrow.computeLamportPubKeyHash(pk0, pk1);
        bytes32 invoiceId = keccak256("inv-tamper");

        vm.prank(payer);
        tusd8.approve(address(escrow), 2_000_000);
        vm.prank(payer);
        escrow.fund(invoiceId, merchant, 2_000_000, uint64(block.timestamp + 1 days), pubHash);

        bytes32 msgDigest = escrow.invoiceMessageDigest(invoiceId);
        bytes32[256] memory preimages = _signLamport(msgDigest, sk0, sk1);
        preimages[0] = bytes32(uint256(preimages[0]) ^ 1); // flip 1 bit

        vm.prank(merchant);
        vm.expectRevert(PqcInvoiceEscrow.InvalidLamportProof.selector);
        escrow.releaseWithLamportProof(invoiceId, preimages, pk0, pk1);
    }

    function test_RevertWhen_WrongPubKeyHash() public {
        (bytes32[256] memory sk0, bytes32[256] memory sk1, bytes32[256] memory pk0, bytes32[256] memory pk1) =
            _makeLamport(keccak256("seed-5"));
        bytes32 invoiceId = keccak256("inv-badpk");

        vm.prank(payer);
        tusd8.approve(address(escrow), 2_000_000);
        vm.prank(payer);
        escrow.fund(invoiceId, merchant, 2_000_000, uint64(block.timestamp + 1 days), keccak256("other-pk"));

        bytes32 msgDigest = escrow.invoiceMessageDigest(invoiceId);
        bytes32[256] memory preimages = _signLamport(msgDigest, sk0, sk1);

        vm.prank(merchant);
        vm.expectRevert(PqcInvoiceEscrow.InvalidLamportPubKeyHash.selector);
        escrow.releaseWithLamportProof(invoiceId, preimages, pk0, pk1);
    }

    function test_RevertWhen_LamportProofNotBoundToInvoice() public {
        (bytes32[256] memory sk0, bytes32[256] memory sk1, bytes32[256] memory pk0, bytes32[256] memory pk1) =
            _makeLamport(keccak256("seed-unbound"));
        bytes32 pubHash = escrow.computeLamportPubKeyHash(pk0, pk1);
        bytes32 invoiceId = keccak256("inv-unbound");

        vm.prank(payer);
        tusd8.approve(address(escrow), 2_000_000);
        vm.prank(payer);
        escrow.fund(invoiceId, merchant, 2_000_000, uint64(block.timestamp + 1 days), pubHash);

        PqcInvoiceEscrow.Invoice memory inv = escrow.getInvoice(invoiceId);
        bytes32 wrongDigest = sha256(
            abi.encode(invoiceId, inv.amount + 1, inv.payer, inv.merchant, block.chainid, address(escrow))
        );
        bytes32[256] memory preimages = _signLamport(wrongDigest, sk0, sk1);

        vm.prank(merchant);
        vm.expectRevert(PqcInvoiceEscrow.InvalidLamportProof.selector);
        escrow.releaseWithLamportProof(invoiceId, preimages, pk0, pk1);
        assert(escrow.getInvoice(invoiceId).status == PqcInvoiceEscrow.Status.Funded);
    }

    function test_RevertWhen_LamportKeyReusedAcrossInvoices() public {
        (bytes32[256] memory sk0, bytes32[256] memory sk1, bytes32[256] memory pk0, bytes32[256] memory pk1) =
            _makeLamport(keccak256("seed-reuse"));
        bytes32 pubHash = escrow.computeLamportPubKeyHash(pk0, pk1);
        bytes32 invoiceA = keccak256("inv-reuse-a");
        bytes32 invoiceB = keccak256("inv-reuse-b");

        // Two live invoices committed to the same one-time key before either settles.
        vm.prank(payer);
        tusd8.approve(address(escrow), 4_000_000);
        vm.prank(payer);
        escrow.fund(invoiceA, merchant, 2_000_000, uint64(block.timestamp + 1 days), pubHash);
        vm.prank(payer);
        escrow.fund(invoiceB, merchant, 2_000_000, uint64(block.timestamp + 1 days), pubHash);

        bytes32[256] memory preimagesA = _signLamport(escrow.invoiceMessageDigest(invoiceA), sk0, sk1);
        vm.prank(merchant);
        escrow.releaseWithLamportProof(invoiceA, preimagesA, pk0, pk1);
        assert(escrow.lamportKeyConsumed(pubHash));

        // A second valid signature from the consumed key must not be accepted.
        bytes32[256] memory preimagesB = _signLamport(escrow.invoiceMessageDigest(invoiceB), sk0, sk1);
        vm.prank(merchant);
        vm.expectRevert(PqcInvoiceEscrow.LamportKeyAlreadyUsed.selector);
        escrow.releaseWithLamportProof(invoiceB, preimagesB, pk0, pk1);
        assert(escrow.getInvoice(invoiceB).status == PqcInvoiceEscrow.Status.Funded);

        // New invoices cannot commit to a consumed key either.
        vm.prank(payer);
        tusd8.approve(address(escrow), 1_000_000);
        vm.prank(payer);
        vm.expectRevert(PqcInvoiceEscrow.LamportKeyAlreadyUsed.selector);
        escrow.fund(keccak256("inv-reuse-c"), merchant, 1_000_000, uint64(block.timestamp + 1 days), pubHash);

        // The stranded invoice stays recoverable through the expiry refund.
        vm.warp(block.timestamp + 1 days + 1);
        escrow.refundExpired(invoiceB);
        assert(escrow.getInvoice(invoiceB).status == PqcInvoiceEscrow.Status.Refunded);
    }

    function test_RefundExpired() public {
        (, , bytes32[256] memory pk0, bytes32[256] memory pk1) = _makeLamport(keccak256("seed-6"));
        bytes32 pubHash = escrow.computeLamportPubKeyHash(pk0, pk1);
        bytes32 invoiceId = keccak256("inv-expire");
        uint64 expiry = uint64(block.timestamp + 1 hours);

        vm.prank(payer);
        tusd8.approve(address(escrow), 3_000_000);
        vm.prank(payer);
        escrow.fund(invoiceId, merchant, 3_000_000, expiry, pubHash);

        vm.warp(expiry + 1);
        escrow.refundExpired(invoiceId);
        assert(tusd8.balanceOf(payer) == 100_000_000);
        assert(escrow.getInvoice(invoiceId).status == PqcInvoiceEscrow.Status.Refunded);
    }

    function test_RevertWhen_RefundBeforeExpiry() public {
        (, , bytes32[256] memory pk0, bytes32[256] memory pk1) = _makeLamport(keccak256("seed-7"));
        bytes32 pubHash = escrow.computeLamportPubKeyHash(pk0, pk1);
        bytes32 invoiceId = keccak256("inv-not-expired");

        vm.prank(payer);
        tusd8.approve(address(escrow), 3_000_000);
        vm.prank(payer);
        escrow.fund(invoiceId, merchant, 3_000_000, uint64(block.timestamp + 1 hours), pubHash);

        vm.expectRevert(PqcInvoiceEscrow.NotExpired.selector);
        escrow.refundExpired(invoiceId);
    }

    function test_RevertWhen_UnauthorizedRelease() public {
        (, , bytes32[256] memory pk0, bytes32[256] memory pk1) = _makeLamport(keccak256("seed-8"));
        bytes32 pubHash = escrow.computeLamportPubKeyHash(pk0, pk1);
        bytes32 invoiceId = keccak256("inv-unauth");

        vm.prank(payer);
        tusd8.approve(address(escrow), 3_000_000);
        vm.prank(payer);
        escrow.fund(invoiceId, merchant, 3_000_000, uint64(block.timestamp + 1 hours), pubHash);

        vm.prank(payer);
        vm.expectRevert(PqcInvoiceEscrow.NotMerchant.selector);
        escrow.release(invoiceId, keccak256("sig"));
    }

    function test_RevertWhen_ZeroAmountOrZeroAddress() public {
        bytes32 pubHash = keccak256("pk-zero");
        vm.prank(payer);
        vm.expectRevert(PqcInvoiceEscrow.ZeroAmount.selector);
        escrow.fund(keccak256("inv-zero-amt"), merchant, 0, uint64(block.timestamp + 1 hours), pubHash);

        vm.prank(payer);
        vm.expectRevert(PqcInvoiceEscrow.ZeroAddress.selector);
        escrow.fund(keccak256("inv-zero-addr"), address(0), 1_000_000, uint64(block.timestamp + 1 hours), pubHash);
    }

    function test_RevertWhen_ZeroSigDigest() public {
        bytes32 pubHash = keccak256("pk-zerosig");
        bytes32 invoiceId = keccak256("inv-zerosig");

        vm.prank(payer);
        tusd8.approve(address(escrow), 1_000_000);
        vm.prank(payer);
        escrow.fund(invoiceId, merchant, 1_000_000, uint64(block.timestamp + 1 hours), pubHash);

        vm.prank(merchant);
        vm.expectRevert(PqcInvoiceEscrow.ZeroCommitment.selector);
        escrow.release(invoiceId, bytes32(0));
    }

    function test_RevertWhen_DoubleReleaseOrDoubleRefund() public {
        bytes32 pubHash = keccak256("pk-double");
        bytes32 invoiceId1 = keccak256("inv-double-rel");
        bytes32 invoiceId2 = keccak256("inv-double-ref");
        uint64 expiry = uint64(block.timestamp + 1 hours);

        vm.prank(payer);
        tusd8.approve(address(escrow), 2_000_000);
        vm.prank(payer);
        escrow.fund(invoiceId1, merchant, 1_000_000, expiry, pubHash);
        vm.prank(payer);
        escrow.fund(invoiceId2, merchant, 1_000_000, expiry, pubHash);

        vm.prank(merchant);
        escrow.release(invoiceId1, keccak256("sig-1"));
        vm.prank(merchant);
        vm.expectRevert(PqcInvoiceEscrow.InvalidStatus.selector);
        escrow.release(invoiceId1, keccak256("sig-1"));

        vm.warp(expiry + 1);
        escrow.refundExpired(invoiceId2);
        vm.expectRevert(PqcInvoiceEscrow.InvalidStatus.selector);
        escrow.refundExpired(invoiceId2);
    }

    function test_RevertWhen_ReleaseAfterRefund() public {
        bytes32 pubHash = keccak256("pk-rel-after-ref");
        bytes32 invoiceId = keccak256("inv-rel-after-ref");
        uint64 expiry = uint64(block.timestamp + 1 hours);

        vm.prank(payer);
        tusd8.approve(address(escrow), 1_000_000);
        vm.prank(payer);
        escrow.fund(invoiceId, merchant, 1_000_000, expiry, pubHash);

        vm.warp(expiry + 1);
        escrow.refundExpired(invoiceId);

        vm.prank(merchant);
        vm.expectRevert(PqcInvoiceEscrow.InvalidStatus.selector);
        escrow.release(invoiceId, keccak256("late-sig"));
    }

    /// An invoice funded with an expiry at or before `now` is refundable in the same block.
    /// A payer could show the merchant a valid `InvoiceFunded` event and claw the funds back
    /// before the merchant's Lamport release lands, so funding must require a future expiry.
    function test_RevertWhen_FundWithExpiryNotInFuture() public {
        vm.warp(1_800_000_000);
        (, , bytes32[256] memory pk0, bytes32[256] memory pk1) = _makeLamport(keccak256("seed-past-expiry"));
        bytes32 pubHash = escrow.computeLamportPubKeyHash(pk0, pk1);

        vm.prank(payer);
        tusd8.approve(address(escrow), 2_000_000);

        vm.prank(payer);
        vm.expectRevert(PqcInvoiceEscrow.InvalidExpiry.selector);
        escrow.fund(keccak256("inv-past"), merchant, 1_000_000, uint64(block.timestamp - 1), pubHash);

        vm.prank(payer);
        vm.expectRevert(PqcInvoiceEscrow.InvalidExpiry.selector);
        escrow.fund(keccak256("inv-now"), merchant, 1_000_000, uint64(block.timestamp), pubHash);

        vm.prank(payer);
        vm.expectRevert(PqcInvoiceEscrow.InvalidExpiry.selector);
        escrow.fund(keccak256("inv-zero-expiry"), merchant, 1_000_000, 0, pubHash);

        // Gasless path enforces the same rule before the token pulls funds.
        bytes32 invoiceId = keccak256("inv-past-gasless");
        uint64 pastExpiry = uint64(block.timestamp - 1);
        uint256 validBefore = block.timestamp + 1 hours;
        bytes32 nonce = escrow.authorizationNonce(invoiceId, payer, merchant, 1_000_000, pastExpiry, pubHash);
        (uint8 v, bytes32 r, bytes32 s) = _signReceiveAuth(PAYER_PK, address(escrow), 1_000_000, 0, validBefore, nonce);
        vm.expectRevert(PqcInvoiceEscrow.InvalidExpiry.selector);
        escrow.fundWithAuthorization(invoiceId, payer, merchant, 1_000_000, pastExpiry, pubHash, 0, validBefore, v, r, s);

        assert(tusd8.balanceOf(address(escrow)) == 0);

        // One second in the future is accepted.
        vm.prank(payer);
        escrow.fund(keccak256("inv-future"), merchant, 1_000_000, uint64(block.timestamp + 1), pubHash);
        assert(escrow.getInvoice(keccak256("inv-future")).status == PqcInvoiceEscrow.Status.Funded);
    }

    /// `release()` is the ECDSA-only escape hatch. It must not be indistinguishable on-chain
    /// from a verified Lamport release, otherwise an indexer or dashboard that reads
    /// `pqcSigDigest` would report an arbitrary merchant-chosen value as a PQC proof.
    function test_ReleaseWithoutProofIsDistinguishableFromLamportRelease() public {
        (bytes32[256] memory sk0, bytes32[256] memory sk1, bytes32[256] memory pk0, bytes32[256] memory pk1) =
            _makeLamport(keccak256("seed-verified-flag"));
        bytes32 pubHash = escrow.computeLamportPubKeyHash(pk0, pk1);
        bytes32 verifiedId = keccak256("inv-verified");
        bytes32 ecdsaId = keccak256("inv-ecdsa-only");
        uint64 expiry = uint64(block.timestamp + 1 days);

        vm.prank(payer);
        tusd8.approve(address(escrow), 2_000_000);
        vm.prank(payer);
        escrow.fund(verifiedId, merchant, 1_000_000, expiry, pubHash);
        vm.prank(payer);
        escrow.fund(ecdsaId, merchant, 1_000_000, expiry, pubHash);

        vm.prank(merchant);
        escrow.release(ecdsaId, keccak256("not-a-lamport-proof"));
        assert(!escrow.releasedWithLamportProof(ecdsaId));
        // The ECDSA path does not consume the key, so the honest proof still settles.
        assert(!escrow.lamportKeyConsumed(pubHash));

        bytes32[256] memory preimages = _signLamport(escrow.invoiceMessageDigest(verifiedId), sk0, sk1);
        vm.prank(merchant);
        escrow.releaseWithLamportProof(verifiedId, preimages, pk0, pk1);
        assert(escrow.releasedWithLamportProof(verifiedId));
        assert(tusd8.balanceOf(merchant) == 2_000_000);
    }

    function test_RevertWhen_ZeroCommitmentAndExactExpiryBoundary() public {
        vm.warp(1_800_000_000);
        vm.prank(payer);
        vm.expectRevert(PqcInvoiceEscrow.ZeroCommitment.selector);
        escrow.fund(keccak256("inv-zero-pk"), merchant, 1_000_000, uint64(block.timestamp + 60), bytes32(0));

        // Exact expiry boundary: expiresAt - 1 must revert NotExpired; expiresAt must succeed.
        bytes32 invoiceId = keccak256("inv-boundary");
        uint64 expiry = uint64(block.timestamp + 60);
        vm.prank(payer);
        tusd8.approve(address(escrow), 1_000_000);
        vm.prank(payer);
        escrow.fund(invoiceId, merchant, 1_000_000, expiry, keccak256("pk-boundary"));

        vm.warp(expiry - 1);
        vm.expectRevert(PqcInvoiceEscrow.NotExpired.selector);
        escrow.refundExpired(invoiceId);

        vm.warp(expiry);
        escrow.refundExpired(invoiceId);
        assert(escrow.getInvoice(invoiceId).status == PqcInvoiceEscrow.Status.Refunded);
    }

    function test_RevertWhen_MalleableEIP3009SignatureReplaysInvoice() public {
        (, , bytes32[256] memory pk0, bytes32[256] memory pk1) = _makeLamport(keccak256("seed-malleable"));
        bytes32 pubHash = escrow.computeLamportPubKeyHash(pk0, pk1);
        bytes32 invoiceId = keccak256("inv-malleable");
        uint64 expiry = uint64(block.timestamp + 1 days);
        uint256 validBefore = block.timestamp + 1 hours;
        bytes32 nonce = escrow.authorizationNonce(invoiceId, payer, merchant, 2_000_000, expiry, pubHash);

        (uint8 v, bytes32 r, bytes32 s) = _signReceiveAuth(
            PAYER_PK, address(escrow), 2_000_000, 0, validBefore, nonce
        );

        escrow.fundWithAuthorization(
            invoiceId, payer, merchant, 2_000_000, expiry, pubHash, 0, validBefore, v, r, s
        );

        // Compute the EIP-2 complementary malleable ECDSA signature (v', r, N - s).
        uint256 secp256k1N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
        uint8 vAlt = v == 27 ? 28 : 27;
        bytes32 sAlt = bytes32(secp256k1N - uint256(s));

        vm.expectRevert(PqcInvoiceEscrow.InvoiceAlreadyExists.selector);
        escrow.fundWithAuthorization(
            invoiceId, payer, merchant, 2_000_000, expiry, pubHash, 0, validBefore, vAlt, r, sAlt
        );
    }

    function test_RevertWhen_ReentrancyDuringFundOrRelease() public {
        ReentrantMockToken hookToken = new ReentrantMockToken();
        PqcInvoiceEscrow guarded = new PqcInvoiceEscrow(address(hookToken));
        hookToken.setTarget(guarded);

        // Seed honest escrow funds from another payer so a reentrant drain would steal them.
        address victim = address(0xCAFE);
        hookToken.mint(victim, 10_000_000);
        vm.prank(victim);
        guarded.fund(keccak256("inv-victim"), merchant, 10_000_000, uint64(block.timestamp + 1 days), keccak256("pk-v"));

        // Malicious payer arms a callback during transferFrom that tries to re-enter release() on the
        // invoice currently being funded. nonReentrant must block it with ReentrantCall.
        bytes32 attackId = keccak256("inv-reenter");
        hookToken.mint(payer, 5_000_000);
        hookToken.armAttack(attackId, true);
        vm.prank(payer);
        vm.expectRevert(PqcInvoiceEscrow.TransferFailed.selector);
        guarded.fund(attackId, payer, 5_000_000, uint64(block.timestamp + 1 days), keccak256("pk-a"));
        assert(hookToken.balanceOf(address(guarded)) == 10_000_000);

        // Verify explicitly without rollback: attempt direct re-entry that catches ReentrantCall
        // and continues honest transfer, asserting the inner call reverted with ReentrantCall.
        hookToken.armAttack(attackId, false);
        hookToken.armProbe(attackId);
        vm.prank(payer);
        guarded.fund(attackId, payer, 5_000_000, uint64(block.timestamp + 1 days), keccak256("pk-a2"));
        assert(hookToken.lastReentrancyBlocked());
        assert(hookToken.balanceOf(address(guarded)) == 15_000_000);

        // Probe re-entry during release transfer as well.
        hookToken.armProbe(attackId);
        vm.prank(payer);
        guarded.release(attackId, keccak256("sig-a2"));
        assert(hookToken.lastReentrancyBlocked());
        assert(hookToken.balanceOf(address(guarded)) == 10_000_000);
    }

    function test_SafeERC20_VoidReturnFalseReturnAndEOAToken() public {
        // 1. USDT-style non-standard token with no bool return value succeeds cleanly.
        VoidReturnToken voidTok = new VoidReturnToken();
        PqcInvoiceEscrow voidEscrow = new PqcInvoiceEscrow(address(voidTok));
        voidTok.mint(payer, 4_000_000);
        bytes32 inv1 = keccak256("inv-void-rel");
        bytes32 inv2 = keccak256("inv-void-ref");
        uint64 exp = uint64(block.timestamp + 1 hours);

        vm.prank(payer);
        voidEscrow.fund(inv1, merchant, 2_000_000, exp, keccak256("pk-v1"));
        vm.prank(merchant);
        voidEscrow.release(inv1, keccak256("sig-v1"));
        assert(voidTok.balanceOf(merchant) == 2_000_000);

        vm.prank(payer);
        voidEscrow.fund(inv2, merchant, 2_000_000, exp, keccak256("pk-v2"));
        vm.warp(exp);
        voidEscrow.refundExpired(inv2);
        assert(voidTok.balanceOf(payer) == 2_000_000);

        // 2. Token returning false reverts TransferFailed.
        FalseReturnToken badTok = new FalseReturnToken();
        PqcInvoiceEscrow badEscrow = new PqcInvoiceEscrow(address(badTok));
        vm.prank(payer);
        vm.expectRevert(PqcInvoiceEscrow.TransferFailed.selector);
        badEscrow.fund(keccak256("inv-false"), merchant, 1_000_000, uint64(block.timestamp + 60), keccak256("pk-f"));

        // 3. EOA (empty code) token reverts TransferFailed instead of silently succeeding.
        PqcInvoiceEscrow eoaEscrow = new PqcInvoiceEscrow(address(0xDEAD));
        vm.prank(payer);
        vm.expectRevert(PqcInvoiceEscrow.TransferFailed.selector);
        eoaEscrow.fund(keccak256("inv-eoa"), merchant, 1_000_000, uint64(block.timestamp + 60), keccak256("pk-e"));
    }

    function testFuzz_VerifyLamportProofEquivalenceAndAnyBitFlipReverts(
        bytes32 seed,
        bytes32 msgDigest,
        uint8 flipWord,
        uint8 flipBit
    ) public view {
        (bytes32[256] memory sk0, bytes32[256] memory sk1, bytes32[256] memory pk0, bytes32[256] memory pk1) =
            _makeLamport(seed);
        bytes32[256] memory preimages = _signLamport(msgDigest, sk0, sk1);

        // Compare optimized scratch-space verifyLamportProof against reference digest construction.
        bytes32 actualSigDigest = escrow.verifyLamportProof(msgDigest, preimages, pk0, pk1);
        bytes memory refBuf = new bytes(32 + 256 * 32);
        assembly {
            mstore(add(refBuf, 32), msgDigest)
        }
        for (uint256 i = 0; i < 256; i++) {
            bytes32 pre = preimages[i];
            assembly {
                mstore(add(add(refBuf, 64), mul(i, 32)), pre)
            }
        }
        assert(actualSigDigest == sha256(refBuf));

        // Flip any 1 bit in any of the 256 preimages -> must always revert InvalidLamportProof.
        bytes32[256] memory tampered = preimages;
        tampered[uint256(flipWord)] = bytes32(uint256(tampered[uint256(flipWord)]) ^ (uint256(1) << uint256(flipBit)));
        try escrow.verifyLamportProof(msgDigest, tampered, pk0, pk1) {
            revert("expected InvalidLamportProof");
        } catch (bytes memory err) {
            assert(bytes4(err) == PqcInvoiceEscrow.InvalidLamportProof.selector);
        }
    }

    function testFuzz_AuthorizationNonceDomainSeparation(
        bytes32 invoiceId,
        address fPayer,
        address fMerchant,
        uint128 amountRaw,
        uint64 expiry,
        bytes32 pkHash
    ) public view {
        uint256 amount = uint256(amountRaw) + 1;
        bytes32 base = escrow.authorizationNonce(invoiceId, fPayer, fMerchant, amount, expiry, pkHash);
        bytes32 diffInv = escrow.authorizationNonce(bytes32(uint256(invoiceId) ^ 1), fPayer, fMerchant, amount, expiry, pkHash);
        bytes32 diffPayer =
            escrow.authorizationNonce(invoiceId, address(uint160(fPayer) ^ 1), fMerchant, amount, expiry, pkHash);
        bytes32 diffMerch =
            escrow.authorizationNonce(invoiceId, fPayer, address(uint160(fMerchant) ^ 1), amount, expiry, pkHash);
        bytes32 diffAmt = escrow.authorizationNonce(invoiceId, fPayer, fMerchant, amount + 1, expiry, pkHash);
        bytes32 diffExp = escrow.authorizationNonce(invoiceId, fPayer, fMerchant, amount, expiry ^ 1, pkHash);
        bytes32 diffPk =
            escrow.authorizationNonce(invoiceId, fPayer, fMerchant, amount, expiry, bytes32(uint256(pkHash) ^ 1));

        assert(base != diffInv);
        assert(base != diffPayer);
        assert(base != diffMerch);
        assert(base != diffAmt);
        assert(base != diffExp);
        assert(base != diffPk);
    }
}

contract ReentrantMockToken {
    mapping(address => uint256) public balanceOf;
    PqcInvoiceEscrow private _target;
    bytes32 private _attackId;
    bool private _armed;
    bool private _probeOnly;
    bool public lastReentrancyBlocked;

    function setTarget(PqcInvoiceEscrow target_) external {
        _target = target_;
    }

    function armAttack(bytes32 invoiceId, bool armed) external {
        _attackId = invoiceId;
        _armed = armed;
        _probeOnly = false;
        lastReentrancyBlocked = false;
    }

    function armProbe(bytes32 invoiceId) external {
        _attackId = invoiceId;
        _armed = false;
        _probeOnly = true;
        lastReentrancyBlocked = false;
    }

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        if (_armed) {
            _armed = false;
            try _target.release(_attackId, keccak256("reenter")) {
                return true;
            } catch {
                return false;
            }
        }
        if (_probeOnly) {
            _probeOnly = false;
            try _target.release(_attackId, keccak256("probe-reenter")) {
                revert("reentrancy unexpectedly succeeded");
            } catch (bytes memory err) {
                require(bytes4(err) == PqcInvoiceEscrow.ReentrantCall.selector, "wrong error");
                lastReentrancyBlocked = true;
            }
        }
        require(balanceOf[from] >= amount, "INSUFFICIENT");
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        return true;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        if (_probeOnly) {
            _probeOnly = false;
            try _target.release(_attackId, keccak256("probe-reenter-2")) {
                revert("reentrancy unexpectedly succeeded");
            } catch (bytes memory err) {
                require(bytes4(err) == PqcInvoiceEscrow.ReentrantCall.selector, "wrong error");
                lastReentrancyBlocked = true;
            }
        }
        require(balanceOf[msg.sender] >= amount, "INSUFFICIENT");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }
}

contract VoidReturnToken {
    mapping(address => uint256) public balanceOf;

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }

    function transferFrom(address from, address to, uint256 amount) external {
        require(balanceOf[from] >= amount, "INSUFFICIENT");
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
    }

    function transfer(address to, uint256 amount) external {
        require(balanceOf[msg.sender] >= amount, "INSUFFICIENT");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
    }
}

contract FalseReturnToken {
    function transferFrom(address, address, uint256) external pure returns (bool) {
        return false;
    }

    function transfer(address, uint256) external pure returns (bool) {
        return false;
    }
}
