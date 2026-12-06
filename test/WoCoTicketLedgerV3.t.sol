// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "forge-std/Test.sol";
import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
import {WoCoTicketLedger} from "../src/WoCoTicketLedger.sol";

/**
 * Version 3 of WoCoTicketLedger: the receipt fingerprint every mint stores
 * (`holdingRoot`, never zero; a corrected buyer's own leaf per slot), the
 * buyer-held note (`handoverSlotWithSignature`: after the end, to the holder
 * the fingerprint names, check 6), the locked-key rule (a card ticket's
 * one-off key moves nothing until the note hands it over), the ORGANISER's
 * replacement in three forms (its account or key directly, its key's one-off
 * signature, a delegate under a standing approval with a cumulative budget and
 * a ceiling), and the direct organiser forms of the seat moves.
 *
 * Every guard has a test that fails if the guard is removed, except the
 * `SlotHeld` refusals on a CARD ticket: a card ticket is held only once the note
 * hands it over, after the end, when every organiser move has closed
 * (`SalesClosed`) - so moving time forward never reaches them. They are kept as
 * defence in depth, and pinned here by warping back to before the end.
 *
 * Fixtures: slot s of a sale is minted to the one-off key BURNER + s for buyer
 * s (`_sell`); a replacement's new key is REPLACED + s; a buyer's holder key
 * is BUYER + i, its answer key `_answer(i)`, the order's `nkCommit` NK.
 */
contract WoCoTicketLedgerV3Test is Test {
    WoCoTicketLedger public ledger;

    address owner     = address(0x1);
    address sponsor   = address(0x2);
    address organiser = address(0x3);
    address stranger  = address(0xBEEF);
    address courier   = address(0xC0C0);
    address delegate  = address(0xDE1E);

    uint256 constant ORG_KEY   = 0x0E6;
    uint256 constant OTHER_KEY = 0xBAD;
    address orgKey;

    uint256 constant BURNER   = 0x10000;
    uint256 constant REPLACED = 0x20000;
    uint256 constant BUYER    = 0x30000;

    bytes32 constant MANIFEST = keccak256("manifest");
    bytes32 constant ORDER    = keccak256("order");
    bytes32 constant NK       = keccak256("nk-commit");
    bytes32 constant TAG      = keccak256("woco/holding/v1/leaf");
    uint64  constant SUPPLY   = 10;
    uint64  END_TS;

    function setUp() public {
        ledger = new WoCoTicketLedger(owner, sponsor, type(uint32).max);
        orgKey = vm.addr(ORG_KEY);
        // forge-lint: disable-next-line(unsafe-typecast)
        END_TS = uint64(block.timestamp + 7 days);
    }

    // ── fixtures ──────────────────────────────────────────────────────────────

    function _register(uint64 supply) internal returns (bytes32 id) {
        vm.prank(sponsor);
        id = ledger.registerEvent(organiser, orgKey, supply, MANIFEST, END_TS);
    }

    function _register() internal returns (bytes32) {
        return _register(SUPPLY);
    }

    function _registerSeated() internal returns (bytes32 id) {
        vm.prank(sponsor);
        id = ledger.registerSeatedEvent(organiser, orgKey, SUPPLY, MANIFEST, END_TS);
    }

    function _burner(uint256 s) internal pure returns (address) {
        return vm.addr(BURNER + s);
    }

    function _replaced(uint256 s) internal pure returns (address) {
        return vm.addr(REPLACED + s);
    }

    function _buyer(uint256 i) internal pure returns (address) {
        return vm.addr(BUYER + i);
    }

    function _answer(uint256 i) internal pure returns (address) {
        return address(uint160(0xA0000 + i));
    }

    function _leaf(address holder, address answer, bytes32 nk) internal pure returns (bytes32) {
        return keccak256(abi.encode(TAG, holder, answer, nk));
    }

    function _buyerLeaf(uint256 i) internal pure returns (bytes32) {
        return _leaf(_buyer(i), _answer(i), NK);
    }

    /// The leaves of an order of `n` tickets for buyers `base .. base + n - 1`.
    function _order(uint256 base, uint256 n) internal pure returns (bytes32[] memory leaves) {
        leaves = new bytes32[](n);
        for (uint256 i; i < n; ++i) leaves[i] = _buyerLeaf(base + i);
    }

    function _root(bytes32[] memory leaves) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(leaves));
    }

    function _burners(uint256 first, uint256 n) internal pure returns (address[] memory owners) {
        owners = new address[](n);
        for (uint256 i; i < n; ++i) owners[i] = _burner(first + i);
    }

    /// A card sale of `n` tickets with receipts: slot s to its one-off key
    /// BURNER + s, for buyer s.
    function _sell(bytes32 id, uint256 n) internal returns (uint256 first, bytes32[] memory leaves) {
        first = _nextSlot(id);
        leaves = _order(first, n);
        address[] memory owners = _burners(first, n);
        vm.prank(sponsor);
        assertEq(ledger.batchClaimBearer(id, owners, ORDER, _root(leaves)), first);
    }

    /// A seated card sale: slot s in seat s.
    function _sellSeated(bytes32 id, uint256 n) internal returns (bytes32[] memory leaves) {
        uint256 first = _nextSlot(id);
        leaves = _order(first, n);
        uint256[] memory seats = new uint256[](n);
        for (uint256 i; i < n; ++i) seats[i] = first + i;
        address[] memory owners = _burners(first, n);
        vm.prank(sponsor);
        ledger.batchClaimSeatsBearer(id, owners, seats, ORDER, _root(leaves));
    }

    /// A direct (not card) ticket to `to`, as a crypto-pay minter would.
    function _direct(bytes32 id, address to) internal returns (uint256 slot) {
        vm.prank(sponsor);
        slot = ledger.claimFor(id, to, ORDER, keccak256("direct-root"));
    }

    function _nextSlot(bytes32 id) internal view returns (uint64 nextSlot) {
        (, nextSlot, , ) = ledger.getEvent(id);
    }

    function _held(bytes32 id, uint256 slot) internal view returns (bool held) {
        (, held) = ledger.getSlotFlags(id, slot);
    }

    function _sign(uint256 key, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, digest);
        return abi.encodePacked(r, s, v);
    }

    function _deadline() internal view returns (uint256) {
        return block.timestamp + 1 hours;
    }

    /// The note `key` signs for slot `s` to `to`, over the slot as it stands.
    function _note(bytes32 id, uint256 s, address to, uint256 key) internal view returns (bytes memory) {
        return _sign(key, ledger.handoverSlotDigest(id, s, to));
    }

    /// Buyer s's note, signed by slot s's mint key, delivered by a courier.
    function _handover(bytes32 id, uint256 s, bytes32[] memory leaves) internal {
        bytes memory sig = _note(id, s, _buyer(s), BURNER + s);
        vm.prank(courier);
        ledger.handoverSlotWithSignature(id, s, _buyer(s), _answer(s), NK, leaves, sig);
    }

    /// A courier delivers buyer s's note signed by `key`, expecting `err`.
    function _noteRefused(bytes32 id, uint256 s, uint256 key, bytes32[] memory leaves, bytes4 err) internal {
        bytes memory sig = _note(id, s, _buyer(s), key);
        vm.expectRevert(err);
        vm.prank(courier);
        ledger.handoverSlotWithSignature(id, s, _buyer(s), _answer(s), NK, leaves, sig);
    }

    /// One replacement, bound to the slot's owner and epoch as the chain shows
    /// them now. Built before any prank or expectRevert: its reads are calls.
    function _item(bytes32 id, uint256 slot, address to, bytes32 leaf)
        internal
        view
        returns (WoCoTicketLedger.Replacement memory)
    {
        return WoCoTicketLedger.Replacement({
            slot: slot,
            from: ledger.slotOwner(id, slot),
            epoch: ledger.slotEpochs(id, slot),
            to: to,
            leaf: leaf
        });
    }

    function _one(WoCoTicketLedger.Replacement memory it)
        internal
        pure
        returns (WoCoTicketLedger.Replacement[] memory items)
    {
        items = new WoCoTicketLedger.Replacement[](1);
        items[0] = it;
    }

    function _items(bytes32 id, uint256 slot, address to, bytes32 leaf)
        internal
        view
        returns (WoCoTicketLedger.Replacement[] memory)
    {
        return _one(_item(id, slot, to, leaf));
    }

    /// The organiser's account swaps slot `slot` to `to`.
    function _replace(bytes32 id, uint256 slot, address to, bytes32 leaf) internal {
        WoCoTicketLedger.Replacement[] memory items = _items(id, slot, to, leaf);
        vm.prank(organiser);
        ledger.replace(id, items);
    }

    function _replaceSig(bytes32 id, uint256 slot, address to, bytes32 leaf) internal view returns (bytes memory) {
        return _sign(ORG_KEY, ledger.replaceSlotDigest(id, slot, to, leaf, block.timestamp, _deadline()));
    }

    function _approval(uint32 budget) internal view returns (WoCoTicketLedger.ReplaceApprovalTerms memory) {
        return WoCoTicketLedger.ReplaceApprovalTerms({
            budget: budget,
            issuedAt: block.timestamp,
            deadline: block.timestamp + 30 days
        });
    }

    function _approvalSig(bytes32 id, address d, WoCoTicketLedger.ReplaceApprovalTerms memory a)
        internal
        view
        returns (bytes memory)
    {
        return _sign(ORG_KEY, ledger.replaceApprovalDigest(id, d, a.budget, a.issuedAt, a.deadline));
    }

    /// The delegate swaps slot `slot` under a fresh approval of `budget`.
    function _replaceApproved(bytes32 id, uint256 slot, uint32 budget) internal {
        WoCoTicketLedger.Replacement[] memory items = _items(id, slot, _replaced(slot), bytes32(0));
        WoCoTicketLedger.ReplaceApprovalTerms memory a = _approval(budget);
        bytes memory sig = _approvalSig(id, delegate, a);
        vm.prank(delegate);
        ledger.replaceApproved(id, items, a, sig);
    }

    function _assertHolding(bytes32 id, uint256 s, uint64 first, bytes32 root, bytes32 leaf) internal view {
        (uint64 f, bytes32 r, bytes32 l) = ledger.getSlotHolding(id, s);
        assertEq(f, first, "batch first slot");
        assertEq(r, root, "holding root");
        assertEq(l, leaf, "slot leaf");
    }

    // ── the fingerprint at mint (spec §8b) ────────────────────────────────────

    /// "Never zero" is the contract's rule, not a server habit, on all five mints.
    function test_Mint_EveryMintRefusesAZeroRoot() public {
        bytes32 id = _register();
        bytes32 seated = _registerSeated();
        address[] memory one = _burners(0, 1);
        uint256[] memory seat = new uint256[](1);
        seat[0] = 3;
        vm.startPrank(sponsor);
        vm.expectRevert(WoCoTicketLedger.ZeroHoldingRoot.selector);
        ledger.claimFor(id, _burner(0), ORDER, bytes32(0));
        vm.expectRevert(WoCoTicketLedger.ZeroHoldingRoot.selector);
        ledger.batchClaimFor(id, one, ORDER, bytes32(0));
        vm.expectRevert(WoCoTicketLedger.ZeroHoldingRoot.selector);
        ledger.batchClaimBearer(id, one, ORDER, bytes32(0));
        vm.expectRevert(WoCoTicketLedger.ZeroHoldingRoot.selector);
        ledger.batchClaimSeats(seated, one, seat, ORDER, bytes32(0));
        vm.expectRevert(WoCoTicketLedger.ZeroHoldingRoot.selector);
        ledger.batchClaimSeatsBearer(seated, one, seat, ORDER, bytes32(0));
        vm.stopPrank();
        assertEq(_nextSlot(id), 0);
        assertEq(_nextSlot(seated), 0);
    }

    /// Every mint stores its root once, under its own batch start, and every
    /// slot of the batch reads it; an unclaimed slot reads zeros, never batch
    /// 0's root.
    function test_Mint_EveryMintStoresItsRootUnderItsBatch() public {
        bytes32 id = _register();
        bytes32 seated = _registerSeated();
        uint256[] memory seatsA = new uint256[](2);
        (seatsA[0], seatsA[1]) = (0, 1);
        uint256[] memory seatsB = new uint256[](2);
        (seatsB[0], seatsB[1]) = (5, 6);
        vm.startPrank(sponsor);
        ledger.claimFor(id, _burner(0), ORDER, keccak256("r0"));
        ledger.batchClaimFor(id, _burners(1, 2), ORDER, keccak256("r1"));
        ledger.batchClaimBearer(id, _burners(3, 3), ORDER, keccak256("r2"));
        ledger.batchClaimSeats(seated, _burners(0, 2), seatsA, ORDER, keccak256("r3"));
        ledger.batchClaimSeatsBearer(seated, _burners(2, 2), seatsB, ORDER, keccak256("r4"));
        vm.stopPrank();
        _assertHolding(id, 0, 0, keccak256("r0"), 0);
        _assertHolding(id, 1, 1, keccak256("r1"), 0);
        _assertHolding(id, 2, 1, keccak256("r1"), 0);
        for (uint256 s = 3; s < 6; ++s) _assertHolding(id, s, 3, keccak256("r2"), 0);
        _assertHolding(seated, 0, 0, keccak256("r3"), 0);
        _assertHolding(seated, 1, 0, keccak256("r3"), 0);
        _assertHolding(seated, 2, 2, keccak256("r4"), 0);
        _assertHolding(seated, 3, 2, keccak256("r4"), 0);
        _assertHolding(id, 6, 0, 0, 0);
        _assertHolding(seated, 4, 0, 0, 0);
        _assertHolding(keccak256("no such event"), 0, 0, 0, 0);
    }

    /// The server builds the root before the mint and cannot know the slots:
    /// when another order lands first in the same block, the root is stored
    /// under the batch where it actually landed, and since the leaves hold
    /// buyer values only, the order's notes still deliver, position i to slot
    /// first + i.
    function test_Mint_RootFollowsTheBatchWhenAnotherMintLandsFirst() public {
        bytes32 id = _register();
        bytes32[] memory leavesA = _order(200, 2);
        bytes32[] memory leavesB = _order(100, 3); // built expecting slots 0..2
        address[] memory ownersA = _burners(0, 2);
        address[] memory ownersB = _burners(2, 3);
        vm.startPrank(sponsor);
        assertEq(ledger.batchClaimBearer(id, ownersA, ORDER, _root(leavesA)), 0);
        assertEq(ledger.batchClaimBearer(id, ownersB, ORDER, _root(leavesB)), 2);
        vm.stopPrank();
        for (uint256 s = 2; s < 5; ++s) _assertHolding(id, s, 2, _root(leavesB), 0);

        vm.warp(END_TS);
        // Slot 3 is position 1 of order B: buyer 101, not buyer 3.
        bytes memory sig = _note(id, 3, _buyer(101), BURNER + 3);
        vm.prank(courier);
        ledger.handoverSlotWithSignature(id, 3, _buyer(101), _answer(101), NK, leavesB, sig);
        assertEq(ledger.slotOwner(id, 3), _buyer(101));
    }

    /// The batch root is written once, at mint. Only a replacement writes a
    /// slot's own leaf; a later same-buyer swap keeps it, a later corrected
    /// swap replaces it; notes, transfers and seat moves write neither.
    function test_Holding_RootIsWriteOnce_LeafOnlyByReplacement() public {
        bytes32 id = _registerSeated();
        bytes32[] memory leaves = _sellSeated(id, 3);
        bytes32 root = _root(leaves);

        _replace(id, 0, _replaced(0), bytes32(0));
        _assertHolding(id, 0, 0, root, 0);

        bytes32 corrected = _buyerLeaf(50);
        _replace(id, 1, _replaced(1), corrected);
        _assertHolding(id, 1, 0, root, corrected);
        _assertHolding(id, 2, 0, root, 0);

        _replace(id, 1, _replaced(11), bytes32(0));
        _assertHolding(id, 1, 0, root, corrected);

        bytes32 again = _buyerLeaf(51);
        _replace(id, 1, _replaced(21), again);
        _assertHolding(id, 1, 0, root, again);

        vm.prank(organiser);
        ledger.reseatBearer(id, 2, 7);
        _assertHolding(id, 2, 0, root, 0);

        vm.warp(END_TS);
        _handover(id, 2, leaves);
        vm.prank(_buyer(2));
        ledger.transferSlot(id, 2, stranger);
        _assertHolding(id, 2, 0, root, 0);
    }

    // ── the note (spec §7) ────────────────────────────────────────────────────

    /// The note signed at mint lands after the end through anyone, and does
    /// exactly this: the buyer's holder key owns the slot, `held`, both nonces
    /// moved, `SlotTransferred` then `SlotHandedOver`. The buyer moves it freely
    /// from then on.
    function test_Note_LandsAfterTheEndThroughACourier() public {
        bytes32 id = _register();
        (, bytes32[] memory leaves) = _sell(id, 3);
        bytes memory sig = _note(id, 1, _buyer(1), BURNER + 1); // before the key goes
        uint256 nonce = ledger.transferNonces(id, 1);
        uint256 epoch = ledger.slotEpochs(id, 1);

        vm.warp(END_TS + 30 days);
        vm.expectEmit(true, true, true, true, address(ledger));
        emit WoCoTicketLedger.SlotTransferred(id, 1, _burner(1), _buyer(1));
        vm.expectEmit(true, true, true, true, address(ledger));
        emit WoCoTicketLedger.SlotHandedOver(id, 1, _buyer(1));
        vm.prank(courier);
        ledger.handoverSlotWithSignature(id, 1, _buyer(1), _answer(1), NK, leaves, sig);

        assertEq(ledger.slotOwner(id, 1), _buyer(1));
        (bool bearer, bool held) = ledger.getSlotFlags(id, 1);
        assertTrue(bearer);
        assertTrue(held);
        assertEq(ledger.transferNonces(id, 1), nonce + 1);
        assertEq(ledger.slotEpochs(id, 1), epoch + 1);
        assertEq(ledger.slotOwner(id, 0), _burner(0));
        assertFalse(_held(id, 0));

        vm.prank(_buyer(1));
        ledger.transferSlot(id, 1, stranger);
        assertEq(ledger.slotOwner(id, 1), stranger);
    }

    /// The end is the only date: a second before it the note waits
    /// (`NotYetEnded`), at it the note lands.
    function test_Note_LandsAtExactlyTheEnd() public {
        bytes32 id = _register();
        (, bytes32[] memory leaves) = _sell(id, 1);
        vm.warp(END_TS - 1);
        _noteRefused(id, 0, BURNER, leaves, WoCoTicketLedger.NotYetEnded.selector);
        vm.warp(END_TS);
        _handover(id, 0, leaves);
        assertEq(ledger.slotOwner(id, 0), _buyer(0));
    }

    /// The end is read live: after a postponement, the old end refuses and the
    /// new one lands. No date is signed, so the same note works.
    function test_Note_FollowsAPostponement() public {
        bytes32 id = _register();
        (, bytes32[] memory leaves) = _sell(id, 1);
        bytes memory sig = _note(id, 0, _buyer(0), BURNER);
        vm.prank(organiser);
        ledger.extendSalesEnd(id, END_TS + 1 days);

        vm.warp(END_TS);
        vm.expectRevert(WoCoTicketLedger.NotYetEnded.selector);
        ledger.handoverSlotWithSignature(id, 0, _buyer(0), _answer(0), NK, leaves, sig);

        vm.warp(END_TS + 1 days);
        ledger.handoverSlotWithSignature(id, 0, _buyer(0), _answer(0), NK, leaves, sig);
        assertEq(ledger.slotOwner(id, 0), _buyer(0));
    }

    /// A cancelled event's sales are refunded: no note, whether the cancel came
    /// before the end (the organiser's) or after it (the dispute authority's;
    /// the organiser can no longer cancel then, audit 1286 I-3).
    function test_Note_RefusedOnACancelledEvent() public {
        bytes32 id = _register();
        (, bytes32[] memory leaves) = _sell(id, 1);
        bytes32 late = _register();
        (, bytes32[] memory lateLeaves) = _sell(late, 1);
        vm.prank(organiser);
        ledger.cancelEvent(id);
        vm.warp(END_TS);
        _noteRefused(id, 0, BURNER, leaves, WoCoTicketLedger.AlreadyCancelled.selector);

        vm.warp(END_TS + 1 days);
        vm.prank(owner);
        ledger.forceCancelEvent(late);
        _noteRefused(late, 0, BURNER, lateLeaves, WoCoTicketLedger.AlreadyCancelled.selector);
    }

    /// Check 3: claimed, bearer, not held. Unknown event and unclaimed slot too.
    function test_Note_RefusesWhatIsNotAnUnheldCardTicket() public {
        bytes32 id = _register();
        (, bytes32[] memory leaves) = _sell(id, 2);
        vm.warp(END_TS);

        _noteRefused(keccak256("no such event"), 0, BURNER, leaves, WoCoTicketLedger.EventNotFound.selector);
        _noteRefused(id, 5, BURNER + 5, leaves, WoCoTicketLedger.SlotUnclaimed.selector);

        // A direct ticket, its owner a real key: never a note.
        vm.warp(END_TS - 1 days);
        uint256 s = _direct(id, _burner(2));
        vm.warp(END_TS);
        _noteRefused(id, s, BURNER + 2, leaves, WoCoTicketLedger.NotBearer.selector);

        // A landed note, submitted again: the slot is held.
        _handover(id, 0, leaves);
        bytes memory sig = _note(id, 0, _buyer(0), BURNER); // what the old key could still sign
        vm.expectRevert(WoCoTicketLedger.SlotHeld.selector);
        ledger.handoverSlotWithSignature(id, 0, _buyer(0), _answer(0), NK, leaves, sig);
    }

    /// Check 4: the signature recovers to the slot's owner NOW, over the `to`
    /// submitted. A stranger's, the buyer's own, or one signed for another
    /// `to` all fail.
    function test_Note_SignedOnlyByTheSlotsOwnKey() public {
        bytes32 id = _register();
        (, bytes32[] memory leaves) = _sell(id, 2);
        vm.warp(END_TS);
        _noteRefused(id, 0, OTHER_KEY, leaves, WoCoTicketLedger.NotSlotOwner.selector);
        _noteRefused(id, 0, BUYER + 0, leaves, WoCoTicketLedger.NotSlotOwner.selector);
        _noteRefused(id, 0, BURNER + 1, leaves, WoCoTicketLedger.NotSlotOwner.selector);

        bytes memory sig = _note(id, 0, _buyer(1), BURNER); // signed for buyer 1
        vm.expectRevert(WoCoTicketLedger.NotSlotOwner.selector);
        ledger.handoverSlotWithSignature(id, 0, _buyer(0), _answer(0), NK, leaves, sig);
    }

    /// Check 5: never to zero, the ledger, or the slot's own key, even signed so.
    function test_Note_ToGuards() public {
        bytes32 id = _register();
        (, bytes32[] memory leaves) = _sell(id, 1);
        vm.warp(END_TS);
        bytes memory sig = _note(id, 0, address(0), BURNER);
        vm.expectRevert(WoCoTicketLedger.ZeroAddress.selector);
        ledger.handoverSlotWithSignature(id, 0, address(0), _answer(0), NK, leaves, sig);

        sig = _note(id, 0, address(ledger), BURNER);
        vm.expectRevert(WoCoTicketLedger.TransferToLedger.selector);
        ledger.handoverSlotWithSignature(id, 0, address(ledger), _answer(0), NK, leaves, sig);

        // To its own owner is no longer refused as such (audit 1286 L-2): the
        // fingerprint decides, and this one names the buyer, not the one-off key.
        sig = _note(id, 0, _burner(0), BURNER);
        vm.expectRevert(WoCoTicketLedger.HoldingMismatch.selector);
        ledger.handoverSlotWithSignature(id, 0, _burner(0), _answer(0), NK, leaves, sig);
    }

    /// Check 6, the reason it exists: whoever kept the one-off key signs a
    /// note to an address of its own and races the buyer to it after the end.
    /// Its own values do not make the order's leaf, a list carrying its leaf
    /// does not hash to the root, and the buyer's note still lands after.
    function test_Note_AKeptKeyCannotNoteToItself() public {
        bytes32 id = _register();
        (, bytes32[] memory leaves) = _sell(id, 3);
        address keeper = vm.addr(0x7111EF);
        vm.warp(END_TS);
        bytes memory sig = _note(id, 1, keeper, BURNER + 1);

        vm.expectRevert(WoCoTicketLedger.HoldingMismatch.selector);
        ledger.handoverSlotWithSignature(id, 1, keeper, _answer(1), NK, leaves, sig);

        bytes32[] memory ownList = _order(0, 3);
        ownList[1] = _leaf(keeper, _answer(1), NK);
        vm.expectRevert(WoCoTicketLedger.HoldingMismatch.selector);
        ledger.handoverSlotWithSignature(id, 1, keeper, _answer(1), NK, ownList, sig);

        _handover(id, 1, leaves);
        assertEq(ledger.slotOwner(id, 1), _buyer(1));
    }

    /// The unsigned arguments are bound to the signed `to` through the root: a
    /// submitter can vary none of them. Another answer key, another
    /// `nkCommit`, one sibling leaf changed, the list reordered or cut short
    /// before the slot's position, all refused.
    function test_Note_TheUnsignedArgumentsCannotBeVaried() public {
        bytes32 id = _register();
        (, bytes32[] memory leaves) = _sell(id, 3);
        vm.warp(END_TS);
        bytes memory sig = _note(id, 2, _buyer(2), BURNER + 2);

        vm.expectRevert(WoCoTicketLedger.HoldingMismatch.selector);
        ledger.handoverSlotWithSignature(id, 2, _buyer(2), _answer(9), NK, leaves, sig);
        vm.expectRevert(WoCoTicketLedger.HoldingMismatch.selector);
        ledger.handoverSlotWithSignature(id, 2, _buyer(2), _answer(2), keccak256("other nk"), leaves, sig);

        bytes32[] memory sibling = _order(0, 3);
        sibling[0] = keccak256("tampered");
        vm.expectRevert(WoCoTicketLedger.HoldingMismatch.selector);
        ledger.handoverSlotWithSignature(id, 2, _buyer(2), _answer(2), NK, sibling, sig);

        bytes32[] memory reordered = _order(0, 3);
        (reordered[0], reordered[1]) = (reordered[1], reordered[0]);
        vm.expectRevert(WoCoTicketLedger.HoldingMismatch.selector);
        ledger.handoverSlotWithSignature(id, 2, _buyer(2), _answer(2), NK, reordered, sig);

        bytes32[] memory short = _order(0, 2); // position 2 is outside it
        vm.expectRevert(WoCoTicketLedger.HoldingMismatch.selector);
        ledger.handoverSlotWithSignature(id, 2, _buyer(2), _answer(2), NK, short, sig);

        bytes32[] memory none = new bytes32[](0);
        vm.expectRevert(WoCoTicketLedger.HoldingMismatch.selector);
        ledger.handoverSlotWithSignature(id, 2, _buyer(2), _answer(2), NK, none, sig);

        ledger.handoverSlotWithSignature(id, 2, _buyer(2), _answer(2), NK, leaves, sig);
    }

    /// The list must be exactly the order: one leaf too many hashes elsewhere,
    /// even with the slot's leaf in place.
    function test_Note_TheListMustBeTheWholeOrderAndNoMore() public {
        bytes32 id = _register();
        (, bytes32[] memory leaves) = _sell(id, 2);
        vm.warp(END_TS);
        bytes32[] memory longer = _order(0, 3);
        _noteRefused(id, 0, BURNER, longer, WoCoTicketLedger.HoldingMismatch.selector);
        _handover(id, 0, leaves);
    }

    /// A sale without receipts stores a random root: no list hashes to it, so
    /// its tickets never take a note.
    function test_Note_ARandomRootTakesNoNote() public {
        bytes32 id = _register();
        address[] memory owners = _burners(0, 1);
        vm.prank(sponsor);
        ledger.batchClaimBearer(id, owners, ORDER, keccak256("random, no receipts"));
        vm.warp(END_TS);
        _noteRefused(id, 0, BURNER, _order(0, 1), WoCoTicketLedger.HoldingMismatch.selector);
    }

    /// Leaf and list are separated (Fable, fourth round): a list is hashed
    /// packed and a leaf is the tagged encoding of 128 bytes, so a 4-leaf list
    /// could hash to a leaf only with `leaves[0]` the tag. Even a root that IS
    /// a valid leaf passes neither as the list [tag, holder, answer, nk] (its
    /// position holds the tag) nor as the one-entry list [leaf] (which hashes
    /// to something else). Position 3 of that list opens only when the nk word
    /// is itself a leaf (Fable, code sign-off): the root chooser's doing, and a
    /// chooser can name any holder anyway. Hence never store a hash of buyer-
    /// supplied words as a root.
    function test_Note_AListNeverPassesAsALeaf() public {
        bytes32 id = _register();
        bytes32 leaf = _buyerLeaf(0);
        address[] memory owners = _burners(0, 4);
        vm.prank(sponsor);
        ledger.batchClaimBearer(id, owners, ORDER, leaf);
        vm.warp(END_TS);

        bytes32[] memory parts = new bytes32[](4);
        parts[0] = TAG;
        parts[1] = bytes32(uint256(uint160(_buyer(0))));
        parts[2] = bytes32(uint256(uint160(_answer(0))));
        parts[3] = NK;
        assertEq(_root(parts), leaf); // the 128-byte collision, by construction
        _noteRefused(id, 0, BURNER, parts, WoCoTicketLedger.HoldingMismatch.selector);

        bytes32[] memory single = new bytes32[](1);
        single[0] = leaf;
        _noteRefused(id, 0, BURNER, single, WoCoTicketLedger.HoldingMismatch.selector);
    }

    /// A relay's cost is bounded: more than `MAX_BATCH` leaves is refused, even
    /// where the slot's own leaf would ignore the list.
    function test_Note_LeafListIsBounded() public {
        bytes32 id = _register(200);
        (, bytes32[] memory leaves) = _sell(id, 100);
        _replace(id, 1, _replaced(1), _buyerLeaf(1));
        vm.warp(END_TS);

        bytes32[] memory tooMany = new bytes32[](101);
        for (uint256 i; i < 100; ++i) tooMany[i] = leaves[i];
        _noteRefused(id, 0, BURNER, tooMany, WoCoTicketLedger.BatchTooLarge.selector);
        bytes memory sig = _note(id, 1, _buyer(1), REPLACED + 1);
        vm.expectRevert(WoCoTicketLedger.BatchTooLarge.selector);
        ledger.handoverSlotWithSignature(id, 1, _buyer(1), _answer(1), NK, tooMany, sig);

        // A full order of 100 is fine, at its last position.
        _handover(id, 99, leaves);
        assertEq(ledger.slotOwner(id, 99), _buyer(99));
    }

    /// The note dies when the slot's owner changes and stays dead after a round
    /// trip: it names `slotEpochs`, which only ownership moves, so even the
    /// same owner again is a new epoch.
    function test_Note_DiesOnAReplacementAndAfterARoundTrip() public {
        bytes32 id = _register();
        (, bytes32[] memory leaves) = _sell(id, 1);
        bytes memory sig = _note(id, 0, _buyer(0), BURNER);
        _replace(id, 0, _replaced(0), bytes32(0));
        _replace(id, 0, _burner(0), bytes32(0));
        assertEq(ledger.slotOwner(id, 0), _burner(0));
        assertEq(ledger.slotEpochs(id, 0), 2);

        vm.warp(END_TS);
        vm.expectRevert(WoCoTicketLedger.NotSlotOwner.selector);
        ledger.handoverSlotWithSignature(id, 0, _buyer(0), _answer(0), NK, leaves, sig);
        // The key the slot holds now signs a fresh one.
        _handover(id, 0, leaves);
    }

    /// A seat move does not change the owner, so it keeps the note: a
    /// wheelchair swap must not cost the buyer their ticket.
    function test_Note_SurvivesASeatMove() public {
        bytes32 id = _registerSeated();
        bytes32[] memory leaves = _sellSeated(id, 2);
        bytes memory sig = _note(id, 1, _buyer(1), BURNER + 1);
        uint256 nonce = ledger.transferNonces(id, 1);
        vm.prank(organiser);
        ledger.reseatBearer(id, 1, 8);
        assertEq(ledger.transferNonces(id, 1), nonce + 1);
        assertEq(ledger.slotEpochs(id, 1), 0);

        vm.warp(END_TS);
        ledger.handoverSlotWithSignature(id, 1, _buyer(1), _answer(1), NK, leaves, sig);
        assertEq(ledger.slotOwner(id, 1), _buyer(1));
        assertEq(ledger.seatOf(id, 1), 8);
    }

    /// The off switch is for bearer MINTS: a note moves a card ticket to its
    /// buyer, the direction the switch is for, so it still lands.
    function test_Note_LandsAfterTheOffSwitch() public {
        bytes32 id = _register();
        (, bytes32[] memory leaves) = _sell(id, 1);
        vm.prank(owner);
        ledger.disableBearerMints();
        vm.warp(END_TS);
        _handover(id, 0, leaves);
        assertEq(ledger.slotOwner(id, 0), _buyer(0));
    }

    /// After a corrected-buyer swap the slot's own leaf decides, with no list:
    /// the corrected buyer's note lands, the original buyer's is refused even
    /// with the order's list. After a same-buyer swap the original lands.
    function test_Note_FollowsTheReplacementLeaf() public {
        bytes32 id = _register();
        (, bytes32[] memory leaves) = _sell(id, 2);
        _replace(id, 0, _replaced(0), _buyerLeaf(70));
        _replace(id, 1, _replaced(1), bytes32(0));
        vm.warp(END_TS);

        bytes memory toOld = _note(id, 0, _buyer(0), REPLACED + 0);
        vm.expectRevert(WoCoTicketLedger.HoldingMismatch.selector);
        ledger.handoverSlotWithSignature(id, 0, _buyer(0), _answer(0), NK, leaves, toOld);

        bytes32[] memory none = new bytes32[](0);
        bytes memory toNew = _note(id, 0, _buyer(70), REPLACED + 0);
        vm.prank(courier);
        ledger.handoverSlotWithSignature(id, 0, _buyer(70), _answer(70), NK, none, toNew);
        assertEq(ledger.slotOwner(id, 0), _buyer(70));

        bytes memory same = _note(id, 1, _buyer(1), REPLACED + 1);
        ledger.handoverSlotWithSignature(id, 1, _buyer(1), _answer(1), NK, leaves, same);
        assertEq(ledger.slotOwner(id, 1), _buyer(1));
    }

    /// A corrected swap followed by a same-buyer swap keeps the corrected
    /// buyer's leaf: the corrected buyer's note still lands.
    function test_Note_CorrectedThenSameBuyerSwapKeepsTheCorrectedBuyer() public {
        bytes32 id = _register();
        _sell(id, 1);
        _replace(id, 0, _replaced(0), _buyerLeaf(70));
        _replace(id, 0, _replaced(10), bytes32(0));
        vm.warp(END_TS);
        bytes32[] memory none = new bytes32[](0);
        bytes memory sig = _note(id, 0, _buyer(70), REPLACED + 10);
        ledger.handoverSlotWithSignature(id, 0, _buyer(70), _answer(70), NK, none, sig);
        assertEq(ledger.slotOwner(id, 0), _buyer(70));
    }

    /// The note is bound to this ledger on this chain under version 3: the
    /// same message under version 2's domain, another chain id or another
    /// deployment recovers to someone else.
    function test_Note_BoundToThisDomain() public {
        bytes32 id = _register();
        (, bytes32[] memory leaves) = _sell(id, 1);
        WoCoTicketLedger second = new WoCoTicketLedger(owner, sponsor, type(uint32).max);
        bytes32 structHash = keccak256(
            abi.encode(ledger.HANDOVER_SLOT_TYPEHASH(), id, uint256(0), _burner(0), _buyer(0), uint256(0))
        );
        // Sanity: the hand-built digest under version 3 is the ledger's own.
        assertEq(_typed("3", block.chainid, address(ledger), structHash), ledger.handoverSlotDigest(id, 0, _buyer(0)));

        bytes32[3] memory wrong = [
            _typed("2", block.chainid, address(ledger), structHash),
            _typed("3", 42161, address(ledger), structHash),
            _typed("3", block.chainid, address(second), structHash)
        ];
        vm.warp(END_TS);
        for (uint256 i; i < 3; ++i) {
            bytes memory sig = _sign(BURNER, wrong[i]);
            vm.expectRevert(WoCoTicketLedger.NotSlotOwner.selector);
            ledger.handoverSlotWithSignature(id, 0, _buyer(0), _answer(0), NK, leaves, sig);
        }
        _handover(id, 0, leaves);
    }

    function _typed(string memory version, uint256 chainId, address verifying, bytes32 structHash)
        internal
        pure
        returns (bytes32)
    {
        bytes32 domain = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256("WoCoTicketLedger"),
                keccak256(bytes(version)),
                chainId,
                verifying
            )
        );
        return keccak256(abi.encodePacked("\x19\x01", domain, structHash));
    }

    // ── the locked-key rule ───────────────────────────────────────────────────

    /// A card ticket's one-off key moves nothing until the note: neither
    /// transfer path, before the end or after it.
    function test_LockedKey_TransfersRefusedBeforeAndAfterTheEnd() public {
        bytes32 id = _register();
        _sell(id, 1);
        _lockedTransfers(id);
        vm.warp(END_TS + 1 days);
        _lockedTransfers(id);
        assertEq(ledger.slotOwner(id, 0), _burner(0));
    }

    function _lockedTransfers(bytes32 id) internal {
        vm.expectRevert(WoCoTicketLedger.BearerSlotLocked.selector);
        vm.prank(_burner(0));
        ledger.transferSlot(id, 0, stranger);

        uint256 deadline = _deadline();
        bytes memory sig = _sign(BURNER, ledger.transferSlotDigest(id, 0, stranger, deadline));
        vm.expectRevert(WoCoTicketLedger.BearerSlotLocked.selector);
        ledger.transferSlotWithSignature(id, 0, stranger, deadline, sig);
    }

    /// Once handed over, both transfer paths work for the buyer.
    function test_LockedKey_HandedOverTicketMovesFreely() public {
        bytes32 id = _register();
        (, bytes32[] memory leaves) = _sell(id, 2);
        vm.warp(END_TS);
        _handover(id, 0, leaves);
        _handover(id, 1, leaves);

        vm.prank(_buyer(0));
        ledger.transferSlot(id, 0, stranger);
        assertEq(ledger.slotOwner(id, 0), stranger);

        uint256 deadline = _deadline();
        bytes memory sig = _sign(BUYER + 1, ledger.transferSlotDigest(id, 1, stranger, deadline));
        ledger.transferSlotWithSignature(id, 1, stranger, deadline, sig);
        assertEq(ledger.slotOwner(id, 1), stranger);
    }

    /// A direct ticket is its owner's key's from the start: unchanged.
    function test_LockedKey_DirectTicketsUnchanged() public {
        bytes32 id = _register();
        uint256 s = _direct(id, _burner(0));
        vm.prank(_burner(0));
        ledger.transferSlot(id, s, stranger);
        assertEq(ledger.slotOwner(id, s), stranger);
        // A transfer is an owner change: the epoch moves (so a stale note or
        // swap dies) and the slot is held from then on.
        assertEq(ledger.slotEpochs(id, s), 1);
        assertTrue(_held(id, s));
    }

    /// The two-signature seat move cannot be a kept key's back door: on an
    /// unheld card ticket it is refused before the holder's signature is even
    /// read (garbage reads as `BearerSlotLocked`, not a recovery error), on the
    /// direct form and the signed form alike, with a real kept-key signature
    /// too. Otherwise the kept key plus the organiser would set `held` and
    /// block the buyer's note.
    function test_LockedKey_TwoPartySeatMoveRefusedOnACardTicket() public {
        bytes32 id = _registerSeated();
        _sellSeated(id, 1);
        uint256 t = block.timestamp;
        uint256 deadline = _deadline();
        bytes memory kept = _sign(BURNER, ledger.reseatDigest(id, 0, 5, t, deadline));
        bytes memory orgSig = _sign(ORG_KEY, ledger.reseatDigest(id, 0, 5, t, deadline));

        vm.startPrank(organiser);
        vm.expectRevert(WoCoTicketLedger.BearerSlotLocked.selector);
        ledger.reseat(id, 0, 5, t, deadline, hex"");
        vm.expectRevert(WoCoTicketLedger.BearerSlotLocked.selector);
        ledger.reseat(id, 0, 5, t, deadline, kept);
        vm.stopPrank();

        vm.expectRevert(WoCoTicketLedger.BearerSlotLocked.selector);
        ledger.reseatWithSignature(id, 0, 5, t, deadline, orgSig, hex"");
        vm.expectRevert(WoCoTicketLedger.BearerSlotLocked.selector);
        ledger.reseatWithSignature(id, 0, 5, t, deadline, orgSig, kept);
        assertFalse(_held(id, 0));
        assertEq(ledger.seatOf(id, 0), 0);

        // After the end too: the lock is read before the event's clock, so the
        // refusal is the lock, not `SalesClosed`.
        vm.warp(END_TS);
        t = block.timestamp;
        deadline = _deadline();
        kept = _sign(BURNER, ledger.reseatDigest(id, 0, 5, t, deadline));
        orgSig = _sign(ORG_KEY, ledger.reseatDigest(id, 0, 5, t, deadline));
        vm.expectRevert(WoCoTicketLedger.BearerSlotLocked.selector);
        vm.prank(organiser);
        ledger.reseat(id, 0, 5, t, deadline, kept);
        vm.expectRevert(WoCoTicketLedger.BearerSlotLocked.selector);
        ledger.reseatWithSignature(id, 0, 5, t, deadline, orgSig, kept);
        assertFalse(_held(id, 0));
    }

    // ── replacement (spec §8): every form ─────────────────────────────────────

    /// The organiser's account swaps a card ticket in place: same index (so
    /// same edition), same seat, no supply used, `bearer` kept, `held` not set
    /// (so the new key is locked too), both nonces moved, the leaf stored, and
    /// `SlotReplaced` names the caller and no delegate.
    function test_Replace_DirectFromTheAccount() public {
        bytes32 id = _registerSeated();
        _sellSeated(id, 2);
        uint256 nonce = ledger.transferNonces(id, 1);
        uint64 next = _nextSlot(id);
        bytes32 leaf = _buyerLeaf(40);
        WoCoTicketLedger.Replacement[] memory items = _items(id, 1, _replaced(1), leaf);

        vm.expectEmit(true, true, true, true, address(ledger));
        emit WoCoTicketLedger.SlotReplaced(id, 1, _burner(1), _replaced(1), organiser, address(0), leaf);
        vm.prank(organiser);
        ledger.replace(id, items);

        assertEq(ledger.slotOwner(id, 1), _replaced(1));
        (bool bearer, bool held) = ledger.getSlotFlags(id, 1);
        assertTrue(bearer);
        assertFalse(held);
        assertEq(ledger.transferNonces(id, 1), nonce + 1);
        assertEq(ledger.slotEpochs(id, 1), 1);
        assertEq(ledger.seatOf(id, 1), 1);
        assertEq(_nextSlot(id), next);
        (, , bytes32 stored) = ledger.getSlotHolding(id, 1);
        assertEq(stored, leaf);

        vm.expectRevert(WoCoTicketLedger.BearerSlotLocked.selector);
        vm.prank(_replaced(1));
        ledger.transferSlot(id, 1, stranger);
    }

    /// The organiser key sends it too, `by` the key; anyone else is refused.
    function test_Replace_DirectFromTheKey_AndNobodyElse() public {
        bytes32 id = _register();
        _sell(id, 2);
        WoCoTicketLedger.Replacement[] memory items = _items(id, 0, _replaced(0), bytes32(0));

        vm.expectRevert(WoCoTicketLedger.NotOrganiser.selector);
        vm.prank(stranger);
        ledger.replace(id, items);
        vm.expectRevert(WoCoTicketLedger.NotOrganiser.selector);
        vm.prank(sponsor);
        ledger.replace(id, items);
        vm.expectRevert(WoCoTicketLedger.NotOrganiser.selector);
        vm.prank(delegate);
        ledger.replace(id, items);

        vm.expectEmit(true, true, true, true, address(ledger));
        emit WoCoTicketLedger.SlotReplaced(id, 0, _burner(0), _replaced(0), orgKey, address(0), bytes32(0));
        vm.prank(orgKey);
        ledger.replace(id, items);
        assertEq(ledger.slotOwner(id, 0), _replaced(0));
    }

    /// The organiser's one tap: the key's signature, any submitter, `by` the
    /// key. It dies once used (the digest names the owner and epoch it moved).
    function test_ReplaceWithSignature_Lands_AndIsSpent() public {
        bytes32 id = _register();
        _sell(id, 1);
        bytes32 leaf = _buyerLeaf(40);
        uint256 t = block.timestamp;
        uint256 deadline = _deadline();
        bytes memory sig = _replaceSig(id, 0, _replaced(0), leaf);

        vm.expectEmit(true, true, true, true, address(ledger));
        emit WoCoTicketLedger.SlotReplaced(id, 0, _burner(0), _replaced(0), orgKey, address(0), leaf);
        vm.prank(stranger);
        ledger.replaceWithSignature(id, 0, _replaced(0), leaf, t, deadline, sig);
        assertEq(ledger.slotOwner(id, 0), _replaced(0));

        vm.expectRevert(WoCoTicketLedger.NotOrganiserKey.selector);
        ledger.replaceWithSignature(id, 0, _replaced(0), leaf, t, deadline, sig);
    }

    /// Signed by anyone but the organiser key, or for other values, refused.
    function test_ReplaceWithSignature_OnlyTheKeysSignatureForTheseValues() public {
        bytes32 id = _register();
        _sell(id, 1);
        uint256 t = block.timestamp;
        uint256 deadline = _deadline();
        bytes memory other = _sign(OTHER_KEY, ledger.replaceSlotDigest(id, 0, _replaced(0), 0, t, deadline));
        vm.expectRevert(WoCoTicketLedger.NotOrganiserKey.selector);
        ledger.replaceWithSignature(id, 0, _replaced(0), 0, t, deadline, other);

        bytes memory sig = _replaceSig(id, 0, _replaced(0), bytes32(0));
        vm.expectRevert(WoCoTicketLedger.NotOrganiserKey.selector);
        ledger.replaceWithSignature(id, 0, stranger, 0, t, deadline, sig);
        vm.expectRevert(WoCoTicketLedger.NotOrganiserKey.selector);
        ledger.replaceWithSignature(id, 0, _replaced(0), _buyerLeaf(1), t, deadline, sig);
    }

    /// The signed window: expired, post-dated, longer than 6 hours, refused.
    function test_ReplaceWithSignature_Window() public {
        bytes32 id = _register();
        _sell(id, 1);
        vm.warp(block.timestamp + 1 days);
        uint256 t = block.timestamp;
        uint256 ttl = ledger.MAX_TERMS_SIGNATURE_TTL();
        address to = _replaced(0);

        bytes memory sig = _sign(ORG_KEY, ledger.replaceSlotDigest(id, 0, to, 0, t - 2, t - 1));
        vm.expectRevert(WoCoTicketLedger.SignatureExpired.selector);
        ledger.replaceWithSignature(id, 0, to, 0, t - 2, t - 1, sig);

        sig = _sign(ORG_KEY, ledger.replaceSlotDigest(id, 0, to, 0, t + 1, t + 1 hours));
        vm.expectRevert(WoCoTicketLedger.SignatureNotYetValid.selector);
        ledger.replaceWithSignature(id, 0, to, 0, t + 1, t + 1 hours, sig);

        sig = _sign(ORG_KEY, ledger.replaceSlotDigest(id, 0, to, 0, t, t + ttl + 1));
        vm.expectRevert(WoCoTicketLedger.DeadlineTooFar.selector);
        ledger.replaceWithSignature(id, 0, to, 0, t, t + ttl + 1, sig);

        sig = _sign(ORG_KEY, ledger.replaceSlotDigest(id, 0, to, 0, t, t + ttl));
        ledger.replaceWithSignature(id, 0, to, 0, t, t + ttl, sig);
        assertEq(ledger.slotOwner(id, 0), to);
    }

    /// The one-off signature commits to `termsNonces`: `revokeSignatures`, a
    /// terms write and `setAccountKey` each kill it.
    function test_ReplaceWithSignature_DiesOnAnyOrganiserWrite() public {
        bytes32 id = _register();
        _sell(id, 3);
        uint256 t = block.timestamp;
        uint256 deadline = _deadline();

        bytes memory sig = _replaceSig(id, 0, _replaced(0), bytes32(0));
        vm.prank(organiser);
        ledger.revokeSignatures(id);
        vm.expectRevert(WoCoTicketLedger.NotOrganiserKey.selector);
        ledger.replaceWithSignature(id, 0, _replaced(0), 0, t, deadline, sig);

        sig = _replaceSig(id, 1, _replaced(1), bytes32(0));
        vm.prank(organiser);
        ledger.setSupply(id, SUPPLY - 1);
        vm.expectRevert(WoCoTicketLedger.NotOrganiserKey.selector);
        ledger.replaceWithSignature(id, 1, _replaced(1), 0, t, deadline, sig);

        sig = _replaceSig(id, 2, _replaced(2), bytes32(0));
        vm.prank(organiser);
        ledger.setAccountKey(vm.addr(OTHER_KEY));
        vm.expectRevert(WoCoTicketLedger.NotOrganiserKey.selector);
        ledger.replaceWithSignature(id, 2, _replaced(2), 0, t, deadline, sig);
    }

    /// The delegate swaps under the organiser key's standing approval:
    /// `SlotReplaced` names the key as `by` and the delegate, the count moves.
    function test_ReplaceApproved_Lands() public {
        bytes32 id = _register(100);
        _sell(id, 20);
        WoCoTicketLedger.Replacement[] memory items = _items(id, 3, _replaced(3), bytes32(0));
        WoCoTicketLedger.ReplaceApprovalTerms memory a = _approval(5);
        bytes memory sig = _approvalSig(id, delegate, a);

        vm.expectEmit(true, true, true, true, address(ledger));
        emit WoCoTicketLedger.SlotReplaced(id, 3, _burner(3), _replaced(3), orgKey, delegate, bytes32(0));
        vm.prank(delegate);
        ledger.replaceApproved(id, items, a, sig);
        assertEq(ledger.slotOwner(id, 3), _replaced(3));
        assertEq(ledger.replacementsUsed(id, delegate), 1);
    }

    /// The approval names its delegate: anyone else sending it recovers to
    /// another key. A stranger's own approval signature is refused too.
    function test_ReplaceApproved_OnlyItsDelegate() public {
        bytes32 id = _register(100);
        _sell(id, 20);
        WoCoTicketLedger.Replacement[] memory items = _items(id, 0, _replaced(0), bytes32(0));
        WoCoTicketLedger.ReplaceApprovalTerms memory a = _approval(5);
        bytes memory sig = _approvalSig(id, delegate, a);
        vm.expectRevert(WoCoTicketLedger.NotOrganiserKey.selector);
        vm.prank(stranger);
        ledger.replaceApproved(id, items, a, sig);

        bytes memory otherKeys = _sign(OTHER_KEY, ledger.replaceApprovalDigest(id, stranger, 5, a.issuedAt, a.deadline));
        vm.expectRevert(WoCoTicketLedger.NotOrganiserKey.selector);
        vm.prank(stranger);
        ledger.replaceApproved(id, items, a, otherKeys);
        assertEq(ledger.replacementsUsed(id, stranger), 0);
    }

    /// The budget is counted CUMULATIVELY per event and delegate: a re-signed
    /// approval with the same budget does not refill it, a raised one allows
    /// exactly the difference, and a refused call counts nothing.
    function test_ReplaceApproved_BudgetIsCumulative() public {
        bytes32 id = _register(100);
        _sell(id, 50); // ceiling 5
        _replaceApproved(id, 0, 2);
        _replaceApproved(id, 1, 2);
        assertEq(ledger.replacementsUsed(id, delegate), 2);

        vm.warp(block.timestamp + 1); // a re-sign, a new digest
        WoCoTicketLedger.Replacement[] memory items = _items(id, 2, _replaced(2), bytes32(0));
        WoCoTicketLedger.ReplaceApprovalTerms memory a = _approval(2);
        bytes memory sig = _approvalSig(id, delegate, a);
        vm.expectRevert(WoCoTicketLedger.ReplacementBudgetExceeded.selector);
        vm.prank(delegate);
        ledger.replaceApproved(id, items, a, sig);
        assertEq(ledger.replacementsUsed(id, delegate), 2);

        _replaceApproved(id, 2, 3);
        assertEq(ledger.replacementsUsed(id, delegate), 3);
        assertEq(ledger.slotOwner(id, 2), _replaced(2));

        // A list counts every entry: two more against a budget of 4 is one too many.
        WoCoTicketLedger.Replacement[] memory two = new WoCoTicketLedger.Replacement[](2);
        two[0] = _item(id, 3, _replaced(3), bytes32(0));
        two[1] = _item(id, 4, _replaced(4), bytes32(0));
        a = _approval(4);
        sig = _approvalSig(id, delegate, a);
        vm.expectRevert(WoCoTicketLedger.ReplacementBudgetExceeded.selector);
        vm.prank(delegate);
        ledger.replaceApproved(id, two, a, sig);
        assertEq(ledger.replacementsUsed(id, delegate), 3);
        assertEq(ledger.slotOwner(id, 3), _burner(3));
    }

    /// The contract's ceiling: 10% of the tickets minted so far, rounded down,
    /// at least 1, whatever the budget, and it grows as tickets are minted.
    /// Each delegate is counted apart.
    function test_ReplaceApproved_CeilingIsTenPercentOfMinted() public {
        bytes32 id = _register(100);
        _sell(id, 5); // 5 minted: floor 0, so 1
        _replaceApproved(id, 0, 50);
        WoCoTicketLedger.Replacement[] memory items = _items(id, 1, _replaced(1), bytes32(0));
        WoCoTicketLedger.ReplaceApprovalTerms memory a = _approval(50);
        bytes memory sig = _approvalSig(id, delegate, a);
        vm.expectRevert(WoCoTicketLedger.ReplacementBudgetExceeded.selector);
        vm.prank(delegate);
        ledger.replaceApproved(id, items, a, sig);

        _sell(id, 14); // 19 minted: still 1
        vm.expectRevert(WoCoTicketLedger.ReplacementBudgetExceeded.selector);
        vm.prank(delegate);
        ledger.replaceApproved(id, items, a, sig);

        _sell(id, 1); // 20 minted: 2
        vm.prank(delegate);
        ledger.replaceApproved(id, items, a, sig);
        assertEq(ledger.replacementsUsed(id, delegate), 2);

        // Another delegate has its own count, under its own approval.
        address second = address(0xDE2E);
        WoCoTicketLedger.Replacement[] memory next = _items(id, 2, _replaced(2), bytes32(0));
        bytes memory secondSig = _approvalSig(id, second, a);
        vm.prank(second);
        ledger.replaceApproved(id, next, a, secondSig);
        assertEq(ledger.replacementsUsed(id, second), 1);
    }

    /// The organiser's own swaps have no ceiling: on a 30-ticket event (a
    /// delegate's ceiling 3), the account swaps all 30 in one call.
    function test_Replace_TheOrganisersOwnSwapsHaveNoCeiling() public {
        bytes32 id = _register(30);
        _sell(id, 30);
        WoCoTicketLedger.Replacement[] memory items = new WoCoTicketLedger.Replacement[](30);
        for (uint256 s; s < 30; ++s) items[s] = _item(id, s, _replaced(s), bytes32(0));
        vm.prank(organiser);
        ledger.replace(id, items);
        for (uint256 s; s < 30; ++s) assertEq(ledger.slotOwner(id, s), _replaced(s));
        assertEq(ledger.replacementsUsed(id, organiser), 0);
    }

    /// The approval window: at most 400 days, refused post-dated or expired,
    /// and an exactly-400-day window is fine.
    function test_ReplaceApproved_Window() public {
        bytes32 id = _register(100);
        _sell(id, 20);
        vm.warp(block.timestamp + 1 days);
        uint256 t = block.timestamp;
        uint256 ttl = ledger.MAX_REPLACE_APPROVAL_TTL();
        assertEq(ttl, 400 days);
        WoCoTicketLedger.Replacement[] memory items = _items(id, 0, _replaced(0), bytes32(0));

        _approvedRefused(id, items, WoCoTicketLedger.ReplaceApprovalTerms(5, t, t + ttl + 1), WoCoTicketLedger.DeadlineTooFar.selector);
        _approvedRefused(id, items, WoCoTicketLedger.ReplaceApprovalTerms(5, t + 1, t + 1 days), WoCoTicketLedger.SignatureNotYetValid.selector);
        _approvedRefused(id, items, WoCoTicketLedger.ReplaceApprovalTerms(5, t - 2, t - 1), WoCoTicketLedger.SignatureExpired.selector);

        WoCoTicketLedger.ReplaceApprovalTerms memory a = WoCoTicketLedger.ReplaceApprovalTerms(5, t, t + ttl);
        bytes memory sig = _approvalSig(id, delegate, a);
        vm.prank(delegate);
        ledger.replaceApproved(id, items, a, sig);
        assertEq(ledger.slotOwner(id, 0), _replaced(0));
    }

    function _approvedRefused(
        bytes32 id,
        WoCoTicketLedger.Replacement[] memory items,
        WoCoTicketLedger.ReplaceApprovalTerms memory a,
        bytes4 err
    ) internal {
        bytes memory sig = _approvalSig(id, delegate, a);
        vm.expectRevert(err);
        vm.prank(delegate);
        ledger.replaceApproved(id, items, a, sig);
    }

    /// A standing approval commits to `termsNonces`: `revokeSignatures`, a
    /// terms write and `setAccountKey` each end it.
    function test_ReplaceApproved_DiesOnAnyOrganiserWrite() public {
        bytes32 id = _register(100);
        _sell(id, 30);
        WoCoTicketLedger.Replacement[] memory items = _items(id, 0, _replaced(0), bytes32(0));
        WoCoTicketLedger.ReplaceApprovalTerms memory a = _approval(5);

        bytes memory sig = _approvalSig(id, delegate, a);
        vm.prank(organiser);
        ledger.revokeSignatures(id);
        _approvedSigRefused(id, items, a, sig);

        sig = _approvalSig(id, delegate, a);
        vm.prank(organiser);
        ledger.extendSalesEnd(id, END_TS + 1 days);
        _approvedSigRefused(id, items, a, sig);

        sig = _approvalSig(id, delegate, a);
        vm.prank(organiser);
        ledger.setAccountKey(vm.addr(OTHER_KEY));
        _approvedSigRefused(id, items, a, sig);
        assertEq(ledger.replacementsUsed(id, delegate), 0);
    }

    function _approvedSigRefused(
        bytes32 id,
        WoCoTicketLedger.Replacement[] memory items,
        WoCoTicketLedger.ReplaceApprovalTerms memory a,
        bytes memory sig
    ) internal {
        vm.expectRevert(WoCoTicketLedger.NotOrganiserKey.selector);
        vm.prank(delegate);
        ledger.replaceApproved(id, items, a, sig);
    }

    /// `retireDelegate`: the delegate itself or the ledger owner, nobody else;
    /// final on every event; a retry succeeds and logs again.
    function test_RetireDelegate() public {
        bytes32 id = _register(100);
        _sell(id, 30);
        vm.expectRevert(WoCoTicketLedger.NotAuthorised.selector);
        vm.prank(stranger);
        ledger.retireDelegate(delegate);
        vm.expectRevert(WoCoTicketLedger.NotAuthorised.selector);
        vm.prank(organiser);
        ledger.retireDelegate(delegate);

        vm.expectEmit(true, true, false, false, address(ledger));
        emit WoCoTicketLedger.DelegateRetired(delegate, delegate);
        vm.prank(delegate);
        ledger.retireDelegate(delegate);
        assertTrue(ledger.retiredDelegates(delegate));

        vm.expectEmit(true, true, false, false, address(ledger));
        emit WoCoTicketLedger.DelegateRetired(delegate, owner);
        vm.prank(owner);
        ledger.retireDelegate(delegate);

        WoCoTicketLedger.Replacement[] memory items = _items(id, 0, _replaced(0), bytes32(0));
        WoCoTicketLedger.ReplaceApprovalTerms memory a = _approval(5);
        bytes memory sig = _approvalSig(id, delegate, a);
        vm.expectRevert(WoCoTicketLedger.DelegateIsRetired.selector);
        vm.prank(delegate);
        ledger.replaceApproved(id, items, a, sig);

        // The owner retires another delegate; the organiser's own swaps go on.
        address second = address(0xDE2E);
        vm.prank(owner);
        ledger.retireDelegate(second);
        assertTrue(ledger.retiredDelegates(second));
        _replace(id, 0, _replaced(0), bytes32(0));
    }

    // ── replacement: the rules every form shares ──────────────────────────────

    /// A list: empty, over `MAX_BATCH`, or not strictly ascending, refused.
    function test_Replace_ListShape() public {
        bytes32 id = _register(200);
        _sell(id, 100);
        _sell(id, 1);
        WoCoTicketLedger.Replacement[] memory items = new WoCoTicketLedger.Replacement[](0);
        vm.expectRevert(WoCoTicketLedger.BatchEmpty.selector);
        vm.prank(organiser);
        ledger.replace(id, items);

        items = new WoCoTicketLedger.Replacement[](101);
        for (uint256 s; s < 101; ++s) items[s] = _item(id, s, _replaced(s), bytes32(0));
        vm.expectRevert(WoCoTicketLedger.BatchTooLarge.selector);
        vm.prank(organiser);
        ledger.replace(id, items);

        WoCoTicketLedger.Replacement[] memory two = new WoCoTicketLedger.Replacement[](2);
        two[0] = _item(id, 4, _replaced(4), bytes32(0));
        two[1] = _item(id, 4, _replaced(5), bytes32(0));
        vm.expectRevert(WoCoTicketLedger.SlotsNotAscending.selector);
        vm.prank(organiser);
        ledger.replace(id, two);

        two[1] = _item(id, 3, _replaced(3), bytes32(0));
        vm.expectRevert(WoCoTicketLedger.SlotsNotAscending.selector);
        vm.prank(organiser);
        ledger.replace(id, two);
        assertEq(ledger.slotOwner(id, 4), _burner(4));
    }

    /// A list of exactly `MAX_BATCH` lands whole (Fable, code sign-off: only
    /// the 101 refusal was pinned, so the bound could tighten unseen).
    function test_Replace_AFullListOfOneHundredLands() public {
        bytes32 id = _register(200);
        _sell(id, 100);
        WoCoTicketLedger.Replacement[] memory items = new WoCoTicketLedger.Replacement[](100);
        for (uint256 s; s < 100; ++s) items[s] = _item(id, s, _replaced(s), bytes32(0));
        vm.prank(organiser);
        ledger.replace(id, items);
        assertEq(ledger.slotOwner(id, 0), _replaced(0));
        assertEq(ledger.slotOwner(id, 99), _replaced(99));
        assertEq(ledger.slotEpochs(id, 99), 1);
    }

    /// Each entry is bound to the owner and epoch the caller read: a raced
    /// call reverts `StaleReplacement` rather than swap a ticket it did not
    /// mean to, and the whole list with it.
    function test_Replace_StaleOwnerOrEpochRefusesTheWholeList() public {
        bytes32 id = _register();
        _sell(id, 3);
        WoCoTicketLedger.Replacement[] memory two = new WoCoTicketLedger.Replacement[](2);
        two[0] = _item(id, 0, _replaced(0), bytes32(0));
        two[1] = _item(id, 2, _replaced(2), bytes32(0));
        two[1].from = stranger;
        vm.expectRevert(WoCoTicketLedger.StaleReplacement.selector);
        vm.prank(organiser);
        ledger.replace(id, two);
        assertEq(ledger.slotOwner(id, 0), _burner(0));

        two[1] = _item(id, 2, _replaced(2), bytes32(0));
        two[1].epoch = 1;
        vm.expectRevert(WoCoTicketLedger.StaleReplacement.selector);
        vm.prank(organiser);
        ledger.replace(id, two);
        assertEq(ledger.slotOwner(id, 0), _burner(0));

        // The race itself: another swap lands first, and the list read before it is stale.
        WoCoTicketLedger.Replacement[] memory read = _items(id, 1, _replaced(1), bytes32(0));
        _replace(id, 1, _replaced(11), bytes32(0));
        vm.expectRevert(WoCoTicketLedger.StaleReplacement.selector);
        vm.prank(organiser);
        ledger.replace(id, read);
        // A round trip restores the owner, never the epoch.
        _replace(id, 1, _burner(1), bytes32(0));
        vm.expectRevert(WoCoTicketLedger.StaleReplacement.selector);
        vm.prank(organiser);
        ledger.replace(id, read);
    }

    /// Per slot: claimed, bearer, and `to` not zero, the ledger or the owner.
    function test_Replace_SlotGuards() public {
        bytes32 id = _register();
        _sell(id, 1);
        uint256 direct = _direct(id, _burner(5));
        _replaceRefused(id, _items(id, 3, _replaced(3), 0), WoCoTicketLedger.SlotUnclaimed.selector);
        _replaceRefused(id, _items(id, direct, _replaced(5), 0), WoCoTicketLedger.NotBearer.selector);
        _replaceRefused(id, _items(id, 0, address(0), 0), WoCoTicketLedger.ZeroAddress.selector);
        _replaceRefused(id, _items(id, 0, address(ledger), 0), WoCoTicketLedger.TransferToLedger.selector);
        _replaceRefused(id, _items(id, 0, _burner(0), 0), WoCoTicketLedger.TransferToSelf.selector);
    }

    function _replaceRefused(bytes32 id, WoCoTicketLedger.Replacement[] memory items, bytes4 err) internal {
        vm.expectRevert(err);
        vm.prank(organiser);
        ledger.replace(id, items);
    }

    /// Event level, on all three forms: cancelled, at or after the end (the
    /// before-end window, at exactly the end too), and after the off switch.
    function test_Replace_ClosedOnCancelEndAndOffSwitch() public {
        bytes32 id = _register(100);
        _sell(id, 20);
        bytes32 cancelled = _register(100);
        _sell(cancelled, 20);
        _allFormsRefused(id, 0); // open: control, below
        _allFormsRefused(cancelled, 0);

        vm.prank(organiser);
        ledger.cancelEvent(cancelled);
        _allFormsRefused(cancelled, WoCoTicketLedger.AlreadyCancelled.selector);

        vm.warp(END_TS);
        _allFormsRefused(id, WoCoTicketLedger.SalesClosed.selector);

        vm.warp(END_TS - 1 days);
        _allFormsRefused(id, 0);
        vm.prank(owner);
        ledger.disableBearerMints();
        _allFormsRefused(id, WoCoTicketLedger.BearerMintsOff.selector);
    }

    /// Tries slot 0 by each form, each expecting `err`; with `err` zero, it
    /// only checks the three calls would be well formed (simulated, reverted).
    function _allFormsRefused(bytes32 id, bytes4 err) internal {
        if (err == bytes4(0)) {
            uint256 snap = vm.snapshotState();
            _replace(id, 0, _replaced(0), bytes32(0));
            vm.revertToState(snap);
            snap = vm.snapshotState();
            bytes memory controlSig = _replaceSig(id, 0, _replaced(0), bytes32(0));
            ledger.replaceWithSignature(id, 0, _replaced(0), 0, block.timestamp, _deadline(), controlSig);
            vm.revertToState(snap);
            snap = vm.snapshotState();
            _replaceApproved(id, 0, 5);
            vm.revertToState(snap);
            return;
        }
        WoCoTicketLedger.Replacement[] memory items = _items(id, 0, _replaced(0), bytes32(0));
        _replaceRefused(id, items, err);

        bytes memory sig = _replaceSig(id, 0, _replaced(0), bytes32(0));
        uint256 t = block.timestamp;
        uint256 deadline = _deadline();
        vm.expectRevert(err);
        ledger.replaceWithSignature(id, 0, _replaced(0), 0, t, deadline, sig);

        WoCoTicketLedger.ReplaceApprovalTerms memory a = _approval(5);
        bytes memory approval = _approvalSig(id, delegate, a);
        vm.expectRevert(err);
        vm.prank(delegate);
        ledger.replaceApproved(id, items, a, approval);
    }

    /// A postponement keeps swaps open past the old end.
    function test_Replace_FollowsAPostponement() public {
        bytes32 id = _register();
        _sell(id, 1);
        vm.prank(organiser);
        ledger.extendSalesEnd(id, END_TS + 1 days);
        vm.warp(END_TS);
        _replace(id, 0, _replaced(0), bytes32(0));
        assertEq(ledger.slotOwner(id, 0), _replaced(0));
    }

    /// A replacement uses no supply, so a sold-out event can still swap.
    function test_Replace_WorksOnASoldOutEvent() public {
        bytes32 id = _register();
        _sell(id, SUPPLY);
        assertEq(ledger.remaining(id), 0);
        _replace(id, SUPPLY - 1, _replaced(9), bytes32(0));
        assertEq(ledger.slotOwner(id, SUPPLY - 1), _replaced(9));
        assertEq(ledger.remaining(id), 0);
        assertEq(_nextSlot(id), SUPPLY);
    }

    /// The defence in depth the timeline makes unreachable: a held card ticket
    /// exists only after the end, when every organiser move is closed. Warped
    /// back to before it, all three swap forms and the bearer seat move still
    /// refuse it (`SlotHeld`), and so does a second note.
    function test_Replace_SlotHeldReachedOnlyByWarpingBack() public {
        bytes32 id = _registerSeated();
        bytes32[] memory leaves = _sellSeated(id, 1);
        vm.warp(END_TS);
        _handover(id, 0, leaves);
        vm.warp(END_TS - 1 hours);
        assertTrue(_held(id, 0));

        WoCoTicketLedger.Replacement[] memory items = _items(id, 0, _replaced(0), bytes32(0));
        _replaceRefused(id, items, WoCoTicketLedger.SlotHeld.selector);

        bytes memory sig = _replaceSig(id, 0, _replaced(0), bytes32(0));
        uint256 t = block.timestamp;
        uint256 deadline = _deadline();
        vm.expectRevert(WoCoTicketLedger.SlotHeld.selector);
        ledger.replaceWithSignature(id, 0, _replaced(0), 0, t, deadline, sig);

        WoCoTicketLedger.ReplaceApprovalTerms memory a = _approval(5);
        bytes memory approval = _approvalSig(id, delegate, a);
        vm.expectRevert(WoCoTicketLedger.SlotHeld.selector);
        vm.prank(delegate);
        ledger.replaceApproved(id, items, a, approval);

        vm.expectRevert(WoCoTicketLedger.SlotHeld.selector);
        vm.prank(organiser);
        ledger.reseatBearer(id, 0, 4);

        bytes memory sig2 = _sign(ORG_KEY, ledger.reseatBearerDigest(id, 0, 4, t, deadline));
        vm.expectRevert(WoCoTicketLedger.SlotHeld.selector);
        ledger.reseatBearerWithSignature(id, 0, 4, t, deadline, sig2);

        // The buyer's own two-party move works on it: it is theirs now.
        bytes memory holderSig = _sign(BUYER, ledger.reseatDigest(id, 0, 4, t, deadline));
        vm.prank(organiser);
        ledger.reseat(id, 0, 4, t, deadline, holderSig);
        assertEq(ledger.seatOf(id, 0), 4);
        assertTrue(_held(id, 0));
    }

    // ── the direct organiser forms (spec §8c) ─────────────────────────────────

    /// `reseatBearer` from the account and from the key; nobody else.
    function test_ReseatBearer_DirectFromAccountAndKey() public {
        bytes32 id = _registerSeated();
        _sellSeated(id, 2);
        vm.expectRevert(WoCoTicketLedger.NotOrganiser.selector);
        vm.prank(stranger);
        ledger.reseatBearer(id, 0, 5);

        vm.expectEmit(true, true, false, true, address(ledger));
        emit WoCoTicketLedger.SlotReseated(id, 0, 0, 5);
        vm.prank(organiser);
        ledger.reseatBearer(id, 0, 5);
        vm.prank(orgKey);
        ledger.reseatBearer(id, 1, 6);
        assertEq(ledger.seatOf(id, 0), 5);
        assertEq(ledger.seatOf(id, 1), 6);
        assertEq(ledger.slotEpochs(id, 0), 0);
        assertFalse(_held(id, 0));
    }

    /// Refused wherever its signed form refuses.
    function test_ReseatBearer_DirectRefusals() public {
        bytes32 id = _registerSeated();
        _sellSeated(id, 1);
        uint256[] memory seat = new uint256[](1);
        seat[0] = 9;
        address[] memory one = new address[](1);
        one[0] = stranger;
        vm.prank(sponsor);
        uint256 direct = ledger.batchClaimSeats(id, one, seat, ORDER, keccak256("r"));

        vm.startPrank(organiser);
        vm.expectRevert(WoCoTicketLedger.SlotUnclaimed.selector);
        ledger.reseatBearer(id, 5, 6);
        vm.expectRevert(WoCoTicketLedger.NotBearer.selector);
        ledger.reseatBearer(id, direct, 6);
        vm.stopPrank();

        bytes32 plain = _register();
        _sell(plain, 1);
        vm.expectRevert(WoCoTicketLedger.NotSeated.selector);
        vm.prank(organiser);
        ledger.reseatBearer(plain, 0, 1);

        vm.warp(END_TS);
        vm.expectRevert(WoCoTicketLedger.SalesClosed.selector);
        vm.prank(organiser);
        ledger.reseatBearer(id, 0, 6);

        vm.warp(END_TS - 1 days);
        vm.prank(organiser);
        ledger.cancelEvent(id);
        vm.expectRevert(WoCoTicketLedger.AlreadyCancelled.selector);
        vm.prank(organiser);
        ledger.reseatBearer(id, 0, 6);

        vm.prank(owner);
        ledger.disableBearerMints();
        vm.expectRevert(WoCoTicketLedger.BearerMintsOff.selector);
        vm.prank(organiser);
        ledger.reseatBearer(id, 0, 6);
    }

    /// `reseat` from the account or the key, the holder still signing; nobody
    /// else sends it, and the holder's signature must be the holder's.
    function test_Reseat_DirectTwoParty() public {
        bytes32 id = _registerSeated();
        uint256[] memory seats = new uint256[](2);
        (seats[0], seats[1]) = (0, 1);
        address[] memory owners = new address[](2);
        (owners[0], owners[1]) = (_buyer(0), _buyer(1));
        vm.prank(sponsor);
        ledger.batchClaimSeats(id, owners, seats, ORDER, keccak256("r"));
        uint256 t = block.timestamp;
        uint256 deadline = _deadline();
        bytes memory holderSig = _sign(BUYER, ledger.reseatDigest(id, 0, 5, t, deadline));

        vm.expectRevert(WoCoTicketLedger.NotOrganiser.selector);
        vm.prank(stranger);
        ledger.reseat(id, 0, 5, t, deadline, holderSig);

        bytes memory wrong = _sign(OTHER_KEY, ledger.reseatDigest(id, 0, 5, t, deadline));
        vm.expectRevert(WoCoTicketLedger.NotSlotOwner.selector);
        vm.prank(organiser);
        ledger.reseat(id, 0, 5, t, deadline, wrong);

        vm.prank(organiser);
        ledger.reseat(id, 0, 5, t, deadline, holderSig);
        assertEq(ledger.seatOf(id, 0), 5);
        assertTrue(_held(id, 0));

        bytes memory second = _sign(BUYER + 1, ledger.reseatDigest(id, 1, 6, t, deadline));
        vm.prank(orgKey);
        ledger.reseat(id, 1, 6, t, deadline, second);
        assertEq(ledger.seatOf(id, 1), 6);

        // The window applies to the holder's half.
        bytes memory late = _sign(BUYER, ledger.reseatDigest(id, 0, 7, t, t + 7 hours));
        vm.expectRevert(WoCoTicketLedger.DeadlineTooFar.selector);
        vm.prank(organiser);
        ledger.reseat(id, 0, 7, t, t + 7 hours, late);

        // Expired, and post-dated.
        vm.warp(t + 2 hours);
        bytes memory expired = _sign(BUYER, ledger.reseatDigest(id, 0, 7, t, t + 1 hours));
        vm.expectRevert(WoCoTicketLedger.SignatureExpired.selector);
        vm.prank(organiser);
        ledger.reseat(id, 0, 7, t, t + 1 hours, expired);
        uint256 ahead = block.timestamp + 1;
        bytes memory early = _sign(BUYER, ledger.reseatDigest(id, 0, 7, ahead, ahead + 1 hours));
        vm.expectRevert(WoCoTicketLedger.SignatureNotYetValid.selector);
        vm.prank(organiser);
        ledger.reseat(id, 0, 7, ahead, ahead + 1 hours, early);
        assertEq(ledger.seatOf(id, 0), 5);
    }

    /// An organiser that retires its key onto its own account
    /// (`setAccountKey(account)`) loses every signed form, since no
    /// signature recovers to an account, and keeps every direct one. The old
    /// key can send none of them.
    function test_DirectForms_SurviveRetiringTheKeyOntoTheAccount() public {
        bytes32 id = _registerSeated();
        _sellSeated(id, 3);
        _directSeat(id, _buyer(3), 3); // slot 3, a direct ticket in seat 3
        uint256 t = block.timestamp;
        uint256 deadline = _deadline();
        // A standing approval signed while the key was live.
        WoCoTicketLedger.ReplaceApprovalTerms memory a = _approval(5);
        bytes memory approval = _approvalSig(id, delegate, a);

        vm.prank(organiser);
        ledger.setAccountKey(organiser);
        assertEq(ledger.getOrganiserKey(id), organiser);
        // The holder's half binds `termsNonces` too, so it is signed after the
        // key move (one signed before it died with it).
        bytes memory holderSig = _sign(BUYER + 3, ledger.reseatDigest(id, 3, 8, t, deadline));

        bytes memory sig = _replaceSig(id, 0, _replaced(0), bytes32(0));
        vm.expectRevert(WoCoTicketLedger.NotOrganiserKey.selector);
        ledger.replaceWithSignature(id, 0, _replaced(0), 0, t, deadline, sig);
        sig = _sign(ORG_KEY, ledger.reseatBearerDigest(id, 1, 7, t, deadline));
        vm.expectRevert(WoCoTicketLedger.NotOrganiserKey.selector);
        ledger.reseatBearerWithSignature(id, 1, 7, t, deadline, sig);
        sig = _sign(ORG_KEY, ledger.reseatDigest(id, 3, 8, t, deadline));
        vm.expectRevert(WoCoTicketLedger.NotOrganiserKey.selector);
        ledger.reseatWithSignature(id, 3, 8, t, deadline, sig, holderSig);

        WoCoTicketLedger.Replacement[] memory items = _items(id, 0, _replaced(0), bytes32(0));
        // The approval dies with the key (its termsNonce moved too): the
        // account cannot name a delegate at all now.
        vm.expectRevert(WoCoTicketLedger.NotOrganiserKey.selector);
        vm.prank(delegate);
        ledger.replaceApproved(id, items, a, approval);
        WoCoTicketLedger.ReplaceApprovalTerms memory fresh = _approval(5);
        approval = _approvalSig(id, delegate, fresh);
        vm.expectRevert(WoCoTicketLedger.NotOrganiserKey.selector);
        vm.prank(delegate);
        ledger.replaceApproved(id, items, fresh, approval);

        vm.expectRevert(WoCoTicketLedger.NotOrganiser.selector);
        vm.prank(orgKey);
        ledger.replace(id, items);
        vm.expectRevert(WoCoTicketLedger.NotOrganiser.selector);
        vm.prank(orgKey);
        ledger.reseatBearer(id, 1, 7);
        vm.expectRevert(WoCoTicketLedger.NotOrganiser.selector);
        vm.prank(orgKey);
        ledger.reseat(id, 3, 8, t, deadline, holderSig);

        vm.expectEmit(true, true, true, true, address(ledger));
        emit WoCoTicketLedger.SlotReplaced(id, 0, _burner(0), _replaced(0), organiser, address(0), bytes32(0));
        vm.prank(organiser);
        ledger.replace(id, items);
        vm.prank(organiser);
        ledger.reseatBearer(id, 1, 7);
        vm.prank(organiser);
        ledger.reseat(id, 3, 8, t, deadline, holderSig);
        assertEq(ledger.slotOwner(id, 0), _replaced(0));
        assertEq(ledger.seatOf(id, 1), 7);
        assertEq(ledger.seatOf(id, 3), 8);
    }

    /// A direct (not card) seated ticket to `to` in `seat`.
    function _directSeat(bytes32 id, address to, uint256 seat) internal {
        address[] memory owners = new address[](1);
        owners[0] = to;
        uint256[] memory seats = new uint256[](1);
        seats[0] = seat;
        vm.prank(sponsor);
        ledger.batchClaimSeats(id, owners, seats, ORDER, keccak256("direct-seat"));
    }

    /// The swap and the approval are bound to this ledger's domain, as the
    /// note is (`test_Note_BoundToThisDomain`): version 2, another chain or a
    /// second deployment signing the same struct are all refused.
    function test_Replace_SignedFormsBoundToThisDomain() public {
        bytes32 id = _register();
        _sell(id, 1);
        address second = address(new WoCoTicketLedger(owner, sponsor, type(uint32).max));
        (bytes32 swapStruct, bytes32 approvalStruct) = _replaceStructs(id);
        _swapRefusedUnder(id, _typed("2", block.chainid, address(ledger), swapStruct));
        _swapRefusedUnder(id, _typed("3", 42161, address(ledger), swapStruct));
        _swapRefusedUnder(id, _typed("3", block.chainid, second, swapStruct));
        _approvalRefusedUnder(id, _typed("2", block.chainid, address(ledger), approvalStruct));
        _approvalRefusedUnder(id, _typed("3", 42161, address(ledger), approvalStruct));
        _approvalRefusedUnder(id, _typed("3", block.chainid, second, approvalStruct));
        _replaceApproved(id, 0, 5);
        assertEq(ledger.slotOwner(id, 0), _replaced(0));
    }

    /// Slot 0's swap to `_replaced(0)` and a budget-5 approval for `delegate`,
    /// hand-built, checked equal to the ledger's own under version 3.
    function _replaceStructs(bytes32 id) internal view returns (bytes32 swapStruct, bytes32 approvalStruct) {
        WoCoTicketLedger.ReplaceApprovalTerms memory a = _approval(5);
        bytes memory head = abi.encode(ledger.REPLACE_SLOT_TYPEHASH(), id, uint256(0), _burner(0), _replaced(0));
        bytes memory tail = abi.encode(bytes32(0), uint256(0), uint256(0), block.timestamp, _deadline());
        swapStruct = keccak256(bytes.concat(head, tail));
        approvalStruct = keccak256(
            abi.encode(ledger.REPLACE_APPROVAL_TYPEHASH(), id, delegate, a.budget, uint256(0), a.issuedAt, a.deadline)
        );
        assertEq(
            _typed("3", block.chainid, address(ledger), swapStruct),
            ledger.replaceSlotDigest(id, 0, _replaced(0), bytes32(0), block.timestamp, _deadline())
        );
        assertEq(
            _typed("3", block.chainid, address(ledger), approvalStruct),
            ledger.replaceApprovalDigest(id, delegate, a.budget, a.issuedAt, a.deadline)
        );
    }

    function _swapRefusedUnder(bytes32 id, bytes32 digest) internal {
        bytes memory sig = _sign(ORG_KEY, digest);
        uint256 t = block.timestamp;
        uint256 deadline = _deadline();
        vm.expectRevert(WoCoTicketLedger.NotOrganiserKey.selector);
        ledger.replaceWithSignature(id, 0, _replaced(0), bytes32(0), t, deadline, sig);
    }

    function _approvalRefusedUnder(bytes32 id, bytes32 digest) internal {
        WoCoTicketLedger.Replacement[] memory items = _items(id, 0, _replaced(0), bytes32(0));
        WoCoTicketLedger.ReplaceApprovalTerms memory a = _approval(5);
        bytes memory sig = _sign(ORG_KEY, digest);
        vm.expectRevert(WoCoTicketLedger.NotOrganiserKey.selector);
        vm.prank(delegate);
        ledger.replaceApproved(id, items, a, sig);
    }

    // ── the account key: every reader follows it ─────────────────────────────

    uint256 constant NEW_KEY = 0x0E8;

    /// After the account moves its key, every place that reads the event's key
    /// reads the new one: the direct path, the signed path, and the `by` of
    /// `SignaturesRevoked`, `SlotReplaced` (one-off swap and delegate) and
    /// `EventCancelled`. The old key can do none of it.
    function test_AccountKey_EveryKeyReaderFollows() public {
        bytes32 id = _register();
        _sell(id, 3);
        address newKey = vm.addr(NEW_KEY);
        vm.prank(organiser);
        ledger.setAccountKey(newKey);
        assertEq(ledger.getOrganiserKey(id), newKey);

        vm.expectRevert(WoCoTicketLedger.NotOrganiser.selector);
        vm.prank(orgKey);
        ledger.setSupply(id, SUPPLY - 1);
        vm.prank(newKey);
        ledger.setSupply(id, SUPPLY - 1);

        _signedRevokeBy(id, newKey);
        _signedSwapBy(id, newKey);
        _delegateSwapBy(id, newKey);

        uint256 t = block.timestamp;
        uint256 deadline = _deadline();
        bytes memory old = _sign(ORG_KEY, ledger.cancelEventDigest(id, t, deadline));
        vm.expectRevert(WoCoTicketLedger.NotOrganiserKey.selector);
        ledger.cancelEventWithSignature(id, t, deadline, old);
        bytes memory sig = _sign(NEW_KEY, ledger.cancelEventDigest(id, t, deadline));
        vm.expectEmit(true, true, true, true, address(ledger));
        emit WoCoTicketLedger.EventCancelled(id, newKey, false);
        ledger.cancelEventWithSignature(id, t, deadline, sig);
    }

    function _signedRevokeBy(bytes32 id, address newKey) internal {
        uint256 t = block.timestamp;
        uint256 deadline = _deadline();
        bytes memory old = _sign(ORG_KEY, ledger.revokeSignaturesDigest(id, t, deadline));
        vm.expectRevert(WoCoTicketLedger.NotOrganiserKey.selector);
        ledger.revokeSignaturesWithSignature(id, t, deadline, old);
        bytes memory sig = _sign(NEW_KEY, ledger.revokeSignaturesDigest(id, t, deadline));
        vm.expectEmit(true, true, true, true, address(ledger));
        emit WoCoTicketLedger.SignaturesRevoked(id, newKey);
        ledger.revokeSignaturesWithSignature(id, t, deadline, sig);
    }

    function _signedSwapBy(bytes32 id, address newKey) internal {
        uint256 t = block.timestamp;
        uint256 deadline = _deadline();
        bytes32 digest = ledger.replaceSlotDigest(id, 0, _replaced(0), bytes32(0), t, deadline);
        bytes memory old = _sign(ORG_KEY, digest);
        vm.expectRevert(WoCoTicketLedger.NotOrganiserKey.selector);
        ledger.replaceWithSignature(id, 0, _replaced(0), bytes32(0), t, deadline, old);
        bytes memory sig = _sign(NEW_KEY, digest);
        vm.expectEmit(true, true, true, true, address(ledger));
        emit WoCoTicketLedger.SlotReplaced(id, 0, _burner(0), _replaced(0), newKey, address(0), bytes32(0));
        ledger.replaceWithSignature(id, 0, _replaced(0), bytes32(0), t, deadline, sig);
    }

    function _delegateSwapBy(bytes32 id, address newKey) internal {
        WoCoTicketLedger.Replacement[] memory items = _items(id, 1, _replaced(1), bytes32(0));
        WoCoTicketLedger.ReplaceApprovalTerms memory a = _approval(5);
        bytes32 digest = ledger.replaceApprovalDigest(id, delegate, a.budget, a.issuedAt, a.deadline);
        bytes memory old = _sign(ORG_KEY, digest);
        vm.expectRevert(WoCoTicketLedger.NotOrganiserKey.selector);
        vm.prank(delegate);
        ledger.replaceApproved(id, items, a, old);
        bytes memory sig = _sign(NEW_KEY, digest);
        vm.expectEmit(true, true, true, true, address(ledger));
        emit WoCoTicketLedger.SlotReplaced(id, 1, _burner(1), _replaced(1), newKey, delegate, bytes32(0));
        vm.prank(delegate);
        ledger.replaceApproved(id, items, a, sig);
    }

    /// Every signed type the organiser key makes, signed BEFORE a key move,
    /// is dead after the move AND after a move back to the same key: on the
    /// way back the key matches again, so only the epoch in `termsNonces`
    /// keeps them dead (audit 1153 L-1 across accounts). The way back is to
    /// the registration key, the one return still allowed (audit 1286 L-4's
    /// documented gap).
    function test_AccountKey_EverySignedTypeDiesOnAMoveAndAMoveBack() public {
        bytes32 id = _registerSeated();
        _sellSeated(id, 3); // card tickets in seats 0..2
        _directSeat(id, _buyer(3), 3); // a direct ticket in seat 3
        PreMove memory p = _preMoveSignatures(id);
        vm.startPrank(organiser);
        ledger.setAccountKey(vm.addr(NEW_KEY));
        ledger.setAccountKey(orgKey);
        vm.stopPrank();
        assertEq(ledger.getOrganiserKey(id), orgKey);
        _allPreMoveRefused(id, p);
    }

    struct PreMove {
        uint256 t;
        uint256 deadline;
        bytes supply;
        bytes extend;
        bytes cancel;
        bytes revoke;
        bytes reseatBearer;
        bytes reseatOrg;
        bytes reseatHolder;
        bytes swap;
        bytes approval;
    }

    function _preMoveSignatures(bytes32 id) internal view returns (PreMove memory p) {
        p.t = block.timestamp;
        p.deadline = _deadline();
        p.supply = _sign(ORG_KEY, ledger.setSupplyDigest(id, SUPPLY - 1, p.t, p.deadline));
        p.extend = _sign(ORG_KEY, ledger.extendSalesEndDigest(id, END_TS + 1 days, p.t, p.deadline));
        p.cancel = _sign(ORG_KEY, ledger.cancelEventDigest(id, p.t, p.deadline));
        p.revoke = _sign(ORG_KEY, ledger.revokeSignaturesDigest(id, p.t, p.deadline));
        p.reseatBearer = _sign(ORG_KEY, ledger.reseatBearerDigest(id, 0, 7, p.t, p.deadline));
        p.reseatOrg = _sign(ORG_KEY, ledger.reseatDigest(id, 3, 8, p.t, p.deadline));
        p.reseatHolder = _sign(BUYER + 3, ledger.reseatDigest(id, 3, 8, p.t, p.deadline));
        p.swap = _sign(ORG_KEY, ledger.replaceSlotDigest(id, 1, _replaced(1), bytes32(0), p.t, p.deadline));
        WoCoTicketLedger.ReplaceApprovalTerms memory a = _approval(5);
        p.approval = _sign(ORG_KEY, ledger.replaceApprovalDigest(id, delegate, a.budget, a.issuedAt, a.deadline));
    }

    function _allPreMoveRefused(bytes32 id, PreMove memory p) internal {
        bytes4 dead = WoCoTicketLedger.NotOrganiserKey.selector;
        vm.expectRevert(dead);
        ledger.setSupplyWithSignature(id, SUPPLY - 1, p.t, p.deadline, p.supply);
        vm.expectRevert(dead);
        ledger.extendSalesEndWithSignature(id, END_TS + 1 days, p.t, p.deadline, p.extend);
        vm.expectRevert(dead);
        ledger.cancelEventWithSignature(id, p.t, p.deadline, p.cancel);
        vm.expectRevert(dead);
        ledger.revokeSignaturesWithSignature(id, p.t, p.deadline, p.revoke);
        vm.expectRevert(dead);
        ledger.reseatBearerWithSignature(id, 0, 7, p.t, p.deadline, p.reseatBearer);
        vm.expectRevert(dead);
        ledger.reseatWithSignature(id, 3, 8, p.t, p.deadline, p.reseatOrg, p.reseatHolder);
        vm.expectRevert(dead);
        ledger.replaceWithSignature(id, 1, _replaced(1), bytes32(0), p.t, p.deadline, p.swap);
        WoCoTicketLedger.Replacement[] memory items = _items(id, 2, _replaced(2), bytes32(0));
        WoCoTicketLedger.ReplaceApprovalTerms memory a = _approval(5);
        vm.expectRevert(dead);
        vm.prank(delegate);
        ledger.replaceApproved(id, items, a, p.approval);
        // Nothing moved.
        assertEq(ledger.seatOf(id, 0), 0);
        assertEq(ledger.seatOf(id, 3), 3);
        assertEq(ledger.slotOwner(id, 1), _burner(1));
        (, bool cancelled) = ledger.getEventStatus(id);
        assertFalse(cancelled);
    }

    /// One account's key move touches no other account's events or nonces.
    function test_AccountKey_OtherAccountsUntouched() public {
        bytes32 mine = _register();
        address other = address(0x0FFE);
        vm.prank(sponsor);
        bytes32 theirs = ledger.registerEvent(other, orgKey, SUPPLY, MANIFEST, END_TS);
        vm.prank(organiser);
        ledger.setAccountKey(vm.addr(NEW_KEY));
        assertEq(ledger.getOrganiserKey(mine), vm.addr(NEW_KEY));
        assertEq(ledger.getOrganiserKey(theirs), orgKey);
        assertEq(ledger.termsNonces(theirs), 0);
        // Its old key still signs for the other account's event.
        uint256 t = block.timestamp;
        uint256 deadline = _deadline();
        bytes memory sig = _sign(ORG_KEY, ledger.setSupplyDigest(theirs, SUPPLY - 1, t, deadline));
        ledger.setSupplyWithSignature(theirs, SUPPLY - 1, t, deadline, sig);
    }

    // ── the server's ABI: version 3's additions ───────────────────────────────

    /// Written out, as the version 1 and 2 pins are, so a signature drift has
    /// to be made in two places. `setAccountKey` replaces version 2's
    /// `setOrganiserKey(bytes32[],address)` (0x92c9fb44, gone): the Safe
    /// allowlist and the sponsorship policy pin the new selector, and
    /// `termsNonces` keeps its selector as a view.
    function test_ServerAbi_Version3Selectors() public view {
        assertEq(bytes32(WoCoTicketLedger.setAccountKey.selector), bytes32(bytes4(0xad7d8c21)));
        assertEq(bytes32(WoCoTicketLedger.accountKey.selector), bytes32(bytes4(0xf5b46825)));
        assertEq(bytes32(WoCoTicketLedger.termsNonces.selector), bytes32(bytes4(0x3678006e)));
        assertEq(bytes32(WoCoTicketLedger.bearerMinted.selector), bytes32(bytes4(0x427b807d)));
        _pin(WoCoTicketLedger.claimFor.selector, "claimFor(bytes32,address,bytes32,bytes32)");
        _pin(WoCoTicketLedger.batchClaimFor.selector, "batchClaimFor(bytes32,address[],bytes32,bytes32)");
        _pin(WoCoTicketLedger.replace.selector, "replace(bytes32,(uint256,address,uint256,address,bytes32)[])");
        _pin(
            WoCoTicketLedger.replaceWithSignature.selector,
            "replaceWithSignature(bytes32,uint256,address,bytes32,uint256,uint256,bytes)"
        );
        _pin(
            WoCoTicketLedger.replaceApproved.selector,
            "replaceApproved(bytes32,(uint256,address,uint256,address,bytes32)[],(uint32,uint256,uint256),bytes)"
        );
        _pin(WoCoTicketLedger.retireDelegate.selector, "retireDelegate(address)");
        _pin(
            WoCoTicketLedger.handoverSlotWithSignature.selector,
            "handoverSlotWithSignature(bytes32,uint256,address,address,bytes32,bytes32[],bytes)"
        );
        _pin(WoCoTicketLedger.handoverSlotDigest.selector, "handoverSlotDigest(bytes32,uint256,address)");
        _pin(WoCoTicketLedger.replaceSlotDigest.selector, "replaceSlotDigest(bytes32,uint256,address,bytes32,uint256,uint256)");
        _pin(WoCoTicketLedger.replaceApprovalDigest.selector, "replaceApprovalDigest(bytes32,address,uint32,uint256,uint256)");
        _pin(WoCoTicketLedger.getSlotHolding.selector, "getSlotHolding(bytes32,uint256)");
        _pin(WoCoTicketLedger.reseatBearer.selector, "reseatBearer(bytes32,uint256,uint256)");
        _pin(WoCoTicketLedger.reseat.selector, "reseat(bytes32,uint256,uint256,uint256,uint256,bytes)");
        _pin(ledger.slotEpochs.selector, "slotEpochs(bytes32,uint256)");
        _pin(ledger.replacementsUsed.selector, "replacementsUsed(bytes32,address)");
        _pin(ledger.retiredDelegates.selector, "retiredDelegates(address)");
        _pin(ledger.MAX_REPLACE_APPROVAL_TTL.selector, "MAX_REPLACE_APPROVAL_TTL()");
        _pin(ledger.REPLACE_CEILING_PERCENT.selector, "REPLACE_CEILING_PERCENT()");
        _pin(ledger.MAX_BATCH.selector, "MAX_BATCH()");
    }

    function _pin(bytes4 got, string memory signature) internal pure {
        assertEq(bytes32(got), bytes32(bytes4(keccak256(bytes(signature)))), signature);
    }

    function test_ServerAbi_Version3EventsErrorsAndTypes() public view {
        assertEq(
            WoCoTicketLedger.SlotReplaced.selector,
            keccak256("SlotReplaced(bytes32,uint256,address,address,address,address,bytes32)")
        );
        assertEq(WoCoTicketLedger.SlotHandedOver.selector, keccak256("SlotHandedOver(bytes32,uint256,address)"));
        assertEq(WoCoTicketLedger.DelegateRetired.selector, keccak256("DelegateRetired(address,address)"));
        assertEq(WoCoTicketLedger.SlotTransferred.selector, keccak256("SlotTransferred(bytes32,uint256,address,address)"));

        _pin(WoCoTicketLedger.BearerSlotLocked.selector, "BearerSlotLocked()");
        _pin(WoCoTicketLedger.NotYetEnded.selector, "NotYetEnded()");
        _pin(WoCoTicketLedger.HoldingMismatch.selector, "HoldingMismatch()");
        _pin(WoCoTicketLedger.ZeroHoldingRoot.selector, "ZeroHoldingRoot()");
        _pin(WoCoTicketLedger.StaleReplacement.selector, "StaleReplacement()");
        _pin(WoCoTicketLedger.ReplacementBudgetExceeded.selector, "ReplacementBudgetExceeded()");
        _pin(WoCoTicketLedger.DelegateIsRetired.selector, "DelegateIsRetired()");
        _pin(WoCoTicketLedger.SlotHeld.selector, "SlotHeld()");
        _pin(WoCoTicketLedger.KeyAlreadyUsed.selector, "KeyAlreadyUsed()");

        assertEq(
            ledger.HANDOVER_SLOT_TYPEHASH(),
            keccak256("HandoverSlot(bytes32 eventId,uint256 slot,address from,address to,uint256 epoch)")
        );
        assertEq(
            ledger.REPLACE_SLOT_TYPEHASH(),
            keccak256(
                "ReplaceSlot(bytes32 eventId,uint256 slot,address from,address to,bytes32 leaf,uint256 epoch,uint256 termsNonce,uint256 issuedAt,uint256 deadline)"
            )
        );
        assertEq(
            ledger.REPLACE_APPROVAL_TYPEHASH(),
            keccak256(
                "ReplaceApproval(bytes32 eventId,address delegate,uint32 budget,uint256 termsNonce,uint256 issuedAt,uint256 deadline)"
            )
        );
        assertEq(ledger.HOLDING_LEAF_TAG(), keccak256("woco/holding/v1/leaf"));
    }

    /// The ledger owner alone ends bearer mints; it cannot renounce.
    function test_OffSwitch_OwnerOnly() public {
        vm.expectRevert(abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, organiser));
        vm.prank(organiser);
        ledger.disableBearerMints();
    }

    // ── audit 1286 ────────────────────────────────────────────────────────────

    uint256 constant KEY_A = 0x1286A;
    uint256 constant KEY_B = 0x1286B;
    uint256 constant KEY_C = 0x1286C;

    function _setKey(address account, address key) internal {
        vm.prank(account);
        ledger.setAccountKey(key);
    }

    function _keyRefused(address account, address key) internal {
        vm.expectRevert(WoCoTicketLedger.KeyAlreadyUsed.selector);
        vm.prank(account);
        ledger.setAccountKey(key);
    }

    function _epoch(address account) internal view returns (uint64 epoch) {
        (, epoch) = ledger.accountKey(account);
    }

    /// L-4: a key the account moved away from never comes back, however many
    /// moves later; a new key always can.
    function test_Audit1286_ReturningAccountKeyRefused() public {
        _setKey(organiser, vm.addr(KEY_A));
        _setKey(organiser, vm.addr(KEY_B));
        _keyRefused(organiser, vm.addr(KEY_A));
        _setKey(organiser, vm.addr(KEY_C));
        _keyRefused(organiser, vm.addr(KEY_A));
        _keyRefused(organiser, vm.addr(KEY_B));
        (address key, uint64 epoch) = ledger.accountKey(organiser);
        assertEq(key, vm.addr(KEY_C));
        assertEq(epoch, 3);
    }

    /// L-4: naming the current key stays a silent no-op once it is recorded.
    function test_Audit1286_CurrentKeyStaysANoOp() public {
        _setKey(organiser, vm.addr(KEY_A));
        vm.recordLogs();
        _setKey(organiser, vm.addr(KEY_A));
        assertEq(vm.getRecordedLogs().length, 0);
        assertEq(_epoch(organiser), 1);
    }

    /// L-4: an account's first key may be its registrations' key, and is then
    /// recorded like any other.
    function test_Audit1286_RegistrationKeyAsFirstAccountKeyIsRecorded() public {
        bytes32 id = _register();
        _setKey(organiser, orgKey);
        assertEq(ledger.getOrganiserKey(id), orgKey);
        _setKey(organiser, vm.addr(KEY_A));
        _keyRefused(organiser, orgKey);
    }

    /// L-4, the documented gap: a registration key that was never an account
    /// key is not recorded, so it may still be set after a move. The app sets
    /// its first key before its first move, which records it.
    function test_Audit1286_UnrecordedRegistrationKeyGapPinned() public {
        _register();
        _setKey(organiser, vm.addr(KEY_A));
        _setKey(organiser, orgKey);
        assertEq(_epoch(organiser), 2);
    }

    /// L-4: the account's own address is exempt, so retiring the key to it is
    /// a lever that can be pulled again; it never re-admits another key.
    function test_Audit1286_SelfKeyMayReturn() public {
        _setKey(organiser, organiser);
        _setKey(organiser, vm.addr(KEY_A));
        _setKey(organiser, organiser);
        assertEq(_epoch(organiser), 3);
        _keyRefused(organiser, vm.addr(KEY_A));
        _setKey(organiser, vm.addr(KEY_B));
        _setKey(organiser, organiser);
        assertEq(_epoch(organiser), 5);
    }

    /// L-4: records are per account.
    function test_Audit1286_UsedKeysArePerAccount() public {
        _setKey(organiser, vm.addr(KEY_A));
        _setKey(organiser, vm.addr(KEY_B));
        _setKey(stranger, vm.addr(KEY_A));
        (address key, ) = ledger.accountKey(stranger);
        assertEq(key, vm.addr(KEY_A));
    }

    /// L-4, the review's case: a key signs an approval for a termsNonce two
    /// ahead, the account moves away and tries to come back. The return is
    /// refused, and the signature never lands, even once the nonce reaches the
    /// value it named.
    function test_Audit1286_AheadSignatureOfARemovedKeyStaysDead() public {
        bytes32 id = _register();
        _sell(id, 3);
        _setKey(organiser, vm.addr(KEY_A));
        uint256 n = ledger.termsNonces(id);

        WoCoTicketLedger.ReplaceApprovalTerms memory a = _approval(5);
        uint256 snap = vm.snapshotState();
        vm.startPrank(organiser);
        ledger.revokeSignatures(id);
        ledger.revokeSignatures(id);
        vm.stopPrank();
        assertEq(ledger.termsNonces(id), n + 2);
        bytes memory ahead = _sign(KEY_A, ledger.replaceApprovalDigest(id, delegate, a.budget, a.issuedAt, a.deadline));
        vm.revertToState(snap);
        assertEq(ledger.termsNonces(id), n);

        _setKey(organiser, vm.addr(KEY_B));
        _keyRefused(organiser, vm.addr(KEY_A));
        vm.prank(organiser);
        ledger.revokeSignatures(id);
        assertEq(ledger.termsNonces(id), n + 2);

        WoCoTicketLedger.Replacement[] memory items = _items(id, 0, _replaced(0), bytes32(0));
        vm.expectRevert(WoCoTicketLedger.NotOrganiserKey.selector);
        vm.prank(delegate);
        ledger.replaceApproved(id, items, a, ahead);
    }

    /// A one-ticket card batch minted straight onto buyer `i`'s holder key.
    function _sellOntoHolder(bytes32 id) internal returns (uint256 s, bytes32[] memory leaves) {
        s = _nextSlot(id);
        leaves = _order(s, 1);
        address[] memory owners = new address[](1);
        owners[0] = _buyer(s);
        vm.prank(sponsor);
        ledger.batchClaimBearer(id, owners, ORDER, _root(leaves));
    }

    /// The only log of an in-place note is `SlotHandedOver` naming the holder.
    function _assertOnlyHandedOver(bytes32 id, uint256 s, address holder) internal {
        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(logs.length, 1, "one log");
        assertEq(logs[0].topics[0], WoCoTicketLedger.SlotHandedOver.selector);
        assertEq(logs[0].topics[1], id);
        assertEq(logs[0].topics[2], bytes32(s));
        assertEq(logs[0].topics[3], bytes32(uint256(uint160(holder))));
    }

    /// L-2: a card ticket minted onto its buyer's own holder key takes its
    /// note in place (batch root path): same owner, now held, both counters
    /// moved, `SlotHandedOver` alone.
    function test_Audit1286_NoteLandsInPlaceByTheBatchRoot() public {
        bytes32 id = _register();
        (uint256 s, bytes32[] memory leaves) = _sellOntoHolder(id);
        uint256 nonce = ledger.transferNonces(id, s);
        uint256 epoch = ledger.slotEpochs(id, s);
        vm.warp(END_TS);
        bytes memory sig = _note(id, s, _buyer(s), BUYER + s);
        vm.recordLogs();
        vm.prank(courier);
        ledger.handoverSlotWithSignature(id, s, _buyer(s), _answer(s), NK, leaves, sig);
        _assertOnlyHandedOver(id, s, _buyer(s));
        assertEq(ledger.slotOwner(id, s), _buyer(s));
        assertTrue(_held(id, s));
        assertEq(ledger.transferNonces(id, s), nonce + 1);
        assertEq(ledger.slotEpochs(id, s), epoch + 1);
    }

    /// L-2: the same through a replacement's stored leaf, with no leaf list.
    function test_Audit1286_NoteLandsInPlaceByTheSlotLeaf() public {
        bytes32 id = _register();
        _sell(id, 1);
        _replace(id, 0, _buyer(5), _buyerLeaf(5));
        vm.warp(END_TS);
        bytes memory sig = _note(id, 0, _buyer(5), BUYER + 5);
        vm.recordLogs();
        ledger.handoverSlotWithSignature(id, 0, _buyer(5), _answer(5), NK, new bytes32[](0), sig);
        _assertOnlyHandedOver(id, 0, _buyer(5));
        assertEq(ledger.slotOwner(id, 0), _buyer(5));
        assertTrue(_held(id, 0));
    }

    /// L-2: in place, the fingerprint still decides: a holder key the leaf
    /// does not name is refused.
    function test_Audit1286_InPlaceNoteStillNeedsTheFingerprint() public {
        bytes32 id = _register();
        (uint256 s, bytes32[] memory leaves) = _sellOntoHolder(id);
        vm.warp(END_TS);
        bytes memory sig = _note(id, s, _buyer(s), BUYER + s);
        vm.expectRevert(WoCoTicketLedger.HoldingMismatch.selector);
        ledger.handoverSlotWithSignature(id, s, _buyer(s), _answer(s + 1), NK, leaves, sig);
    }

    /// L-2: a transfer the holder signed while the slot was locked dies with
    /// the in-place note; the holder moves it freely after; a second note is
    /// refused.
    function test_Audit1286_InPlaceNoteKillsALockedTransferSignature() public {
        bytes32 id = _register();
        (uint256 s, bytes32[] memory leaves) = _sellOntoHolder(id);
        vm.warp(END_TS);
        uint256 deadline = _deadline();
        bytes memory early = _sign(BUYER + s, ledger.transferSlotDigest(id, s, stranger, deadline));
        bytes memory sig = _note(id, s, _buyer(s), BUYER + s);
        ledger.handoverSlotWithSignature(id, s, _buyer(s), _answer(s), NK, leaves, sig);

        vm.expectRevert(WoCoTicketLedger.NotSlotOwner.selector);
        ledger.transferSlotWithSignature(id, s, stranger, deadline, early);

        sig = _note(id, s, _buyer(s), BUYER + s);
        vm.expectRevert(WoCoTicketLedger.SlotHeld.selector);
        ledger.handoverSlotWithSignature(id, s, _buyer(s), _answer(s), NK, leaves, sig);

        vm.prank(_buyer(s));
        ledger.transferSlot(id, s, stranger);
        assertEq(ledger.slotOwner(id, s), stranger);
    }

    /// L-1: a replacement with zero keeps the stored leaf, not the order's: the
    /// original buyer's note is refused, the stored one's lands. Its log says 0.
    function test_Audit1286_ZeroLeafKeepsTheStoredLeaf() public {
        bytes32 id = _register();
        (, bytes32[] memory leaves) = _sell(id, 1);
        _replace(id, 0, _replaced(0), _buyerLeaf(5));
        address next = vm.addr(REPLACED + 100);
        WoCoTicketLedger.Replacement[] memory items = _items(id, 0, next, bytes32(0));
        vm.expectEmit(true, true, true, true, address(ledger));
        emit WoCoTicketLedger.SlotReplaced(id, 0, _replaced(0), next, organiser, address(0), bytes32(0));
        vm.prank(organiser);
        ledger.replace(id, items);
        _assertHolding(id, 0, 0, _root(leaves), _buyerLeaf(5));

        vm.warp(END_TS);
        bytes memory sig = _note(id, 0, _buyer(0), REPLACED + 100);
        vm.expectRevert(WoCoTicketLedger.HoldingMismatch.selector);
        ledger.handoverSlotWithSignature(id, 0, _buyer(0), _answer(0), NK, leaves, sig);
        sig = _note(id, 0, _buyer(5), REPLACED + 100);
        ledger.handoverSlotWithSignature(id, 0, _buyer(5), _answer(5), NK, new bytes32[](0), sig);
        assertEq(ledger.slotOwner(id, 0), _buyer(5));
    }

    /// L-1: passing the order's own leaf restores the original buyer, whose
    /// receipt then lands with no leaf list.
    function test_Audit1286_ExplicitOrderLeafRestoresTheBuyer() public {
        bytes32 id = _register();
        _sell(id, 1);
        _replace(id, 0, _replaced(0), _buyerLeaf(5));
        _replace(id, 0, vm.addr(REPLACED + 100), _buyerLeaf(0));
        vm.warp(END_TS);
        bytes memory sig = _note(id, 0, _buyer(0), REPLACED + 100);
        ledger.handoverSlotWithSignature(id, 0, _buyer(0), _answer(0), NK, new bytes32[](0), sig);
        assertEq(ledger.slotOwner(id, 0), _buyer(0));
    }

    function _directs(uint256 base, uint256 n) internal pure returns (address[] memory owners) {
        owners = new address[](n);
        for (uint256 i; i < n; ++i) owners[i] = address(uint160(0xD0000 + base + i));
    }

    /// L-3: the ceiling is 10% of CARD tickets: 1,000 direct and 100 card
    /// tickets allow a delegate 10 swaps, not 110.
    function test_Audit1286_CeilingFollowsCardMintsOnly() public {
        bytes32 id = _register(1100);
        vm.startPrank(sponsor);
        for (uint256 b; b < 10; ++b) ledger.batchClaimFor(id, _directs(b * 100, 100), ORDER, keccak256("d"));
        vm.stopPrank();
        _sell(id, 100);
        assertEq(ledger.bearerMinted(id), 100);

        WoCoTicketLedger.Replacement[] memory ten = new WoCoTicketLedger.Replacement[](10);
        for (uint256 i; i < 10; ++i) ten[i] = _item(id, 1000 + i, _replaced(1000 + i), bytes32(0));
        WoCoTicketLedger.ReplaceApprovalTerms memory a = _approval(50);
        bytes memory sig = _approvalSig(id, delegate, a);
        vm.prank(delegate);
        ledger.replaceApproved(id, ten, a, sig);

        WoCoTicketLedger.Replacement[] memory items = _items(id, 1010, _replaced(1010), bytes32(0));
        vm.expectRevert(WoCoTicketLedger.ReplacementBudgetExceeded.selector);
        vm.prank(delegate);
        ledger.replaceApproved(id, items, a, sig);
    }

    /// L-3: with fewer than ten card tickets the ceiling is still one.
    function test_Audit1286_CeilingFloorIsOne() public {
        bytes32 id = _register();
        _direct(id, stranger);
        _sell(id, 5);
        _replaceApproved(id, 1, 5);
        WoCoTicketLedger.Replacement[] memory items = _items(id, 2, _replaced(2), bytes32(0));
        WoCoTicketLedger.ReplaceApprovalTerms memory a = _approval(5);
        bytes memory sig = _approvalSig(id, delegate, a);
        vm.expectRevert(WoCoTicketLedger.ReplacementBudgetExceeded.selector);
        vm.prank(delegate);
        ledger.replaceApproved(id, items, a, sig);
    }

    /// L-3: both card mints count their tickets; the three direct mints count
    /// none; an unknown event has no count.
    function test_Audit1286_BearerMintedCountsCardMintsOnly() public {
        bytes32 id = _register();
        bytes32 seated = _registerSeated();
        _direct(id, stranger);
        vm.prank(sponsor);
        ledger.batchClaimFor(id, _directs(0, 2), ORDER, keccak256("d"));
        _sell(id, 3);
        assertEq(ledger.bearerMinted(id), 3);

        uint256[] memory seats = new uint256[](2);
        seats[0] = 0;
        seats[1] = 1;
        vm.prank(sponsor);
        ledger.batchClaimSeats(seated, _directs(10, 2), seats, ORDER, keccak256("d"));
        assertEq(ledger.bearerMinted(seated), 0);
        _sellSeated(seated, 4);
        assertEq(ledger.bearerMinted(seated), 4);

        vm.expectRevert(WoCoTicketLedger.EventNotFound.selector);
        ledger.bearerMinted(keccak256("no such event"));
    }

    /// L-3: the count shares the event's first storage word with its
    /// neighbours and disturbs none of them.
    function test_Audit1286_BearerMintedPacksIntoSlotZero() public {
        bytes32 id = _registerSeated();
        _sellSeated(id, 3);
        uint256 word = uint256(vm.load(address(ledger), keccak256(abi.encode(id, uint256(5)))));
        assertEq(uint64(word), SUPPLY, "totalSupply");
        assertEq(uint64(word >> 64), 3, "nextSlot");
        assertEq(uint64(word >> 128), END_TS, "eventEndTs");
        assertEq(uint8(word >> 192), 1, "exists");
        assertEq(uint8(word >> 200), 0, "cancelled");
        assertEq(uint8(word >> 208), 1, "seated");
        assertEq(uint40(word >> 216), 3, "bearerMinted");
    }

    /// L-3: an address ever made a sponsor can never act as a delegate: the
    /// constructor's sponsor, one added later, and one removed again. A
    /// removal call on a non-sponsor retires nothing.
    function test_Audit1286_SponsorsCanNeverBeDelegates() public {
        assertTrue(ledger.retiredDelegates(sponsor));
        address later = address(0x5905);
        vm.expectEmit(true, true, true, true, address(ledger));
        emit WoCoTicketLedger.DelegateRetired(later, owner);
        vm.prank(owner);
        ledger.addSponsor(later, 10);
        vm.prank(owner);
        ledger.removeSponsor(later);
        vm.prank(owner);
        ledger.removeSponsor(delegate);
        assertFalse(ledger.retiredDelegates(delegate));

        bytes32 id = _register();
        _sell(id, 3);
        address[2] memory sponsors = [sponsor, later];
        for (uint256 i; i < 2; ++i) {
            WoCoTicketLedger.Replacement[] memory items = _items(id, 0, _replaced(0), bytes32(0));
            WoCoTicketLedger.ReplaceApprovalTerms memory a = _approval(5);
            bytes memory sig = _approvalSig(id, sponsors[i], a);
            vm.expectRevert(WoCoTicketLedger.DelegateIsRetired.selector);
            vm.prank(sponsors[i]);
            ledger.replaceApproved(id, items, a, sig);
        }
        _replaceApproved(id, 0, 5);
    }

    /// I-3: every organiser cancel ends at the event's end: the account, the
    /// key sending it, and the key's signature, all refused from `eventEndTs`,
    /// all landing one second before.
    function test_Audit1286_OrganiserCancelsEndAtTheEnd() public {
        bytes32[3] memory ids = [_register(), _register(), _register()];
        vm.warp(END_TS);
        _cancelForms(ids, true);
        vm.warp(END_TS - 1);
        _cancelForms(ids, false);
        for (uint256 i; i < 3; ++i) {
            (, bool cancelled) = ledger.getEventStatus(ids[i]);
            assertTrue(cancelled);
        }
    }

    function _cancelForms(bytes32[3] memory ids, bool refused) internal {
        uint256 issued = block.timestamp;
        bytes memory sig = _sign(ORG_KEY, ledger.cancelEventDigest(ids[2], issued, _deadline()));
        if (refused) vm.expectRevert(WoCoTicketLedger.SalesClosed.selector);
        vm.prank(organiser);
        ledger.cancelEvent(ids[0]);
        if (refused) vm.expectRevert(WoCoTicketLedger.SalesClosed.selector);
        vm.prank(orgKey);
        ledger.cancelEvent(ids[1]);
        if (refused) vm.expectRevert(WoCoTicketLedger.SalesClosed.selector);
        ledger.cancelEventWithSignature(ids[2], issued, _deadline(), sig);
    }

    /// I-3: a cancelled event answers "already cancelled" before "too late",
    /// as every other organiser path does, so a retry of a cancel that landed
    /// reads as done, whoever cancelled and whenever.
    function test_Audit1286_CancelledAnswersBeforeEnded() public {
        bytes32 early = _register();
        bytes32 forced = _register();
        vm.prank(organiser);
        ledger.cancelEvent(early);
        vm.warp(END_TS);
        vm.prank(owner);
        ledger.forceCancelEvent(forced);
        vm.expectRevert(WoCoTicketLedger.AlreadyCancelled.selector);
        vm.prank(organiser);
        ledger.cancelEvent(early);
        vm.expectRevert(WoCoTicketLedger.AlreadyCancelled.selector);
        vm.prank(orgKey);
        ledger.cancelEvent(forced);
    }

    /// I-3: after the end the dispute authority still cancels and stops the
    /// notes; the organiser can still void its own signatures.
    function test_Audit1286_AfterTheEndOnlyTheDisputeAuthorityCancels() public {
        bytes32 id = _register();
        (, bytes32[] memory leaves) = _sell(id, 2);
        vm.warp(END_TS);
        uint256 n = ledger.termsNonces(id);
        vm.prank(organiser);
        ledger.revokeSignatures(id);
        assertEq(ledger.termsNonces(id), n + 1);
        _handover(id, 0, leaves);
        vm.prank(owner);
        ledger.forceCancelEvent(id);
        _noteRefused(id, 1, BURNER + 1, leaves, WoCoTicketLedger.AlreadyCancelled.selector);
        assertEq(ledger.slotOwner(id, 0), _buyer(0));
    }
}
