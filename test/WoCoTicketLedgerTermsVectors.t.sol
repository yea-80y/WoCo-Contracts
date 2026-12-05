// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "forge-std/Test.sol";
import {WoCoTicketLedger} from "../src/WoCoTicketLedger.sol";

/// @notice Every EIP-712 message the ledger checks, against GOLDEN digests computed
///         with viem (`hashTypedData`, an encoder independent of the contract's own
///         `abi.encode`), under version 3's domain on Base (chain 8453). The app's
///         version 3 encoder (WoCo-Event-App `packages/shared/src/ticket/`) must pin
///         the same values: if the two ever disagree, every signature the app makes is
///         refused on chain. Every field holds a distinct non-zero value where the
///         type allows, so a swapped pair changes the digest. Change a digest here only
///         together with the app's test. (Version 2's goldens stay pinned in the app's
///         ledger2 test, against the deployed version 2.)
contract WoCoTicketLedgerTermsVectorsTest is Test {
    address constant TARGET = 0x5615dEB798BB3E4dFa0139dFa1b3D433Cc23b72f;
    bytes32 constant EVENT_ID = 0xabababababababababababababababababababababababababababababababab;
    address constant HOLDER = 0x1111111111111111111111111111111111111111;
    address constant TO = 0x2222222222222222222222222222222222222222;
    bytes32 constant LEAF = 0x3333333333333333333333333333333333333333333333333333333333333333;
    address constant DELEGATE = 0x4444444444444444444444444444444444444444;
    uint256 constant ISSUED_AT = 1_800_000_000;
    uint256 constant DEADLINE = 1_800_003_600;

    // `forge inspect WoCoTicketLedger storageLayout`; each write below is read back
    // through the public getter, so a wrong slot fails loudly rather than vacuously.
    uint256 constant SLOTS_SLOT = 6;
    uint256 constant TERMS_NONCES_SLOT = 13;
    uint256 constant TRANSFER_NONCES_SLOT = 16;
    uint256 constant SEAT_NONCES_SLOT = 17;
    uint256 constant SLOT_EPOCHS_SLOT = 20;

    WoCoTicketLedger ledger;

    function setUp() public {
        vm.chainId(8453);
        deployCodeTo(
            "WoCoTicketLedger.sol:WoCoTicketLedger",
            abi.encode(makeAddr("owner"), makeAddr("sponsor"), uint32(100)),
            TARGET
        );
        ledger = WoCoTicketLedger(TARGET);
    }

    function _setTermsNonce(uint256 n) private {
        vm.store(TARGET, keccak256(abi.encode(EVENT_ID, TERMS_NONCES_SLOT)), bytes32(n));
        assertEq(ledger.termsNonces(EVENT_ID), n);
    }

    function _nested(uint256 base, uint256 key) private pure returns (bytes32) {
        return keccak256(abi.encode(key, keccak256(abi.encode(EVENT_ID, base))));
    }

    /// Slot 7: owner HOLDER (the low 160 bits of the packed Slot word), transfer
    /// nonce 2, epoch 5; seat 41 freed once; terms nonce 9.
    function _slotSeven() private {
        _setTermsNonce(9);
        vm.store(TARGET, _nested(SLOTS_SLOT, 7), bytes32(uint256(uint160(HOLDER))));
        assertEq(ledger.slotOwner(EVENT_ID, 7), HOLDER);
        vm.store(TARGET, _nested(TRANSFER_NONCES_SLOT, 7), bytes32(uint256(2)));
        assertEq(ledger.transferNonces(EVENT_ID, 7), 2);
        vm.store(TARGET, _nested(SEAT_NONCES_SLOT, 41), bytes32(uint256(1)));
        assertEq(ledger.seatNonces(EVENT_ID, 41), 1);
        vm.store(TARGET, _nested(SLOT_EPOCHS_SLOT, 7), bytes32(uint256(5)));
        assertEq(ledger.slotEpochs(EVENT_ID, 7), 5);
    }

    function test_domainIsVersion3() public view {
        (, string memory name, string memory version, uint256 chainId, address verifyingContract,,) =
            ledger.eip712Domain();
        assertEq(name, "WoCoTicketLedger");
        assertEq(version, "3");
        assertEq(chainId, 8453);
        assertEq(verifyingContract, TARGET);
    }

    function test_termsDigestsMatchTheAppEncoder() public {
        _setTermsNonce(3);
        assertEq(
            ledger.setSupplyDigest(EVENT_ID, 120, ISSUED_AT, DEADLINE),
            0x7f2c5a30c87718fba7310bee8d7f65e3c3ac3437980a563e81cd3121c2e7e4da
        );
        _setTermsNonce(4);
        assertEq(
            ledger.extendSalesEndDigest(EVENT_ID, 1_900_000_000, ISSUED_AT, DEADLINE),
            0xb8bcc75b4f4e476c6ec9c1a8100fddfd8b7ee78744e0dd233da5ccf99cf5187e
        );
        _setTermsNonce(5);
        assertEq(
            ledger.cancelEventDigest(EVENT_ID, ISSUED_AT, DEADLINE),
            0x3451423ba277bb81ef6b06ac1bf2925330ac3685b61a91398b8cf1a8717e9beb
        );
        _setTermsNonce(6);
        assertEq(
            ledger.revokeSignaturesDigest(EVENT_ID, ISSUED_AT, DEADLINE),
            0x2674a3943518a2effd4ce286f04d41a1fc42eeca6fa6d8374a8df1027c5c32dd
        );
    }

    function test_seatMoveDigestsMatchTheAppEncoder() public {
        _slotSeven();
        assertEq(
            ledger.reseatDigest(EVENT_ID, 7, 41, ISSUED_AT, DEADLINE),
            0x3fd80933de809852243250263f6c10a4d716cde3576e6916e7b749cc4ffab175
        );
        uint256 noSeat = ledger.NO_SEAT();
        assertEq(ledger.seatNonces(EVENT_ID, noSeat), 0);
        assertEq(
            ledger.reseatBearerDigest(EVENT_ID, 7, noSeat, ISSUED_AT, DEADLINE),
            0x782b10c8a1f43707fe5578a5aaa3e817128c4ae54cd9515e61648e6440a7ea04
        );
    }

    /// The holder's signed transfer moves to the new domain too.
    function test_transferDigestMatchesTheAppEncoder() public {
        _slotSeven();
        assertEq(
            ledger.transferSlotDigest(EVENT_ID, 7, TO, DEADLINE),
            0x85910432edb1ef5ed4442e9c3e203e057686eaa5d6691caeeb560b21ebf0df9c
        );
    }

    /// Version 3's three new types. `replaceSlotDigest` hashes its struct from
    /// two `abi.encode` halves (for the stack): this is what proves the joined
    /// bytes are the one encoding a wallet signs.
    function test_version3DigestsMatchTheAppEncoder() public {
        _slotSeven();
        assertEq(
            ledger.handoverSlotDigest(EVENT_ID, 7, TO),
            0xaeaffcf8e9d67ce66bf53e20241007d781dd0cb446397031b7d6ad3a9c01f955
        );
        assertEq(
            ledger.replaceSlotDigest(EVENT_ID, 7, TO, LEAF, ISSUED_AT, DEADLINE),
            0x25acda202efd07f99cca480b765ba9ff188682c1e046ef4822cb4dbcf54177ec
        );
        assertEq(
            ledger.replaceApprovalDigest(EVENT_ID, DELEGATE, 25, ISSUED_AT, DEADLINE),
            0xb03c68dd747033025f365fbd1b3f5af739131ea67b0f5091e33ae6e07991eb76
        );
    }
}
