// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "forge-std/Test.sol";
import {WoCoTicketLedger} from "../src/WoCoTicketLedger.sol";

/**
 * Invariant tests for WoCoTicketLedger.
 *
 * These exist to test the guarantee the contract's natspec makes, rather than
 * individual guards: ALLOCATION is append-only (a slot, once handed out, is
 * never un-handed-out and `nextSlot` only grows), within stamped supply, and
 * stamped terms never move.
 *
 * OWNERSHIP is a separate matter and is NOT permanent: a slot's holder can move
 * it — by sending `transferSlot`, or by signing a move that anyone submits
 * through `transferSlotWithSignature`. What stays true — and what the campaign
 * proves — is that nothing BUT the holder's authority can: not a non-holder
 * caller, not a non-holder's signature, and not a signature already spent.
 * That is the sponsor-boundary guarantee the split exists for.
 *
 * The handler is an authorised sponsor AND the stamped organiser of half the
 * events it registers (a fixed address, `ORGANISER_B`, pranked, of the rest),
 * so it holds strictly MORE power than a real payments contract would — it can
 * cancel, which a sponsor cannot do on an event it did not register. If the
 * invariants hold for it, they hold for any sponsor.
 *
 * VERSION 2 adds moving parts, each with its own rule here: supply moves only
 * through `setSupply`, never below the slots minted and never above the
 * registered supply; the cutoff moves only later, only while open and at most
 * `MAX_SALES_EXTENSION` ahead of now. Terms change only on the ORGANISER's
 * authority: its account or its current key, sending the call or signing it
 * for any submitter; never a stranger, a sponsor that is not the organiser, a
 * key it rotated away from, or a spent signature. The key moves only by the
 * organiser's account (version 3: `setAccountKey`, every event of the account
 * at once, and its epoch is part of every one of their `termsNonces`). On a
 * SEATED event no seat is ever
 * held by two tickets, the seat bitmap is exactly the seats tickets hold, and
 * a seat moves only on the organiser's consent (plus the holder's, through
 * `reseat`), sent or signed.
 *
 * VERSION 3 replaces the platform's `reissue` with the ORGANISER's
 * replacement, by four roads (its account, its key, its key's signature, a
 * delegate's standing approval within budget and ceiling): a slot is swapped
 * only if it was minted bearer and is not held, in place (no slot minted, no
 * supply used), before the end, never cancelled, never after
 * `disableBearerMints`, and never by anyone else. A CARD ticket nobody has
 * handed over is locked: no transfer path and no holder half of a seat move
 * reaches it (the locked-key rule), so a bearer slot is held EXACTLY when the
 * note handed it over, and the note lands only after the end, never on a
 * cancelled event, and only to the holder the receipt fingerprint names.
 * Every claimed slot carries a fingerprint.
 *
 * WHAT THIS CAMPAIGN DOES NOT COVER: the handler never calls
 * `forceCancelEvent`, `addSponsor`/`removeSponsor`, or `setDisputeAuthority`,
 * so these invariants say nothing about admin churn. Those paths are covered
 * by the unit suite instead. The signature ENCODINGS (domain, typehashes,
 * field order) are pinned by the unit suites, not here: the handler signs the
 * contract's own digest views exactly as the contract computes them.
 *
 * Kept in its own file because invariant campaigns are slow; the unit suites
 * run in milliseconds and stay the fast feedback loop.
 */
contract LedgerHandler is Test {
    WoCoTicketLedger internal ledger;

    bytes32[] public eventIds;

    /// Terms recorded at registration, and kept current through the two calls
    /// that may change them (`setSupply`, `extendSalesEnd`), to prove nothing
    /// else rewrites them.
    struct Stamped {
        uint64  totalSupply;
        uint64  eventEndTs;
        address organiser;
        bytes32 manifestRef;
        bool    seenCancelled;
        uint64  registeredSupply;
    }

    mapping(bytes32 => Stamped) public stamped;

    /// Slot owners observed at mint time, to prove slots are never rewritten.
    mapping(bytes32 => mapping(uint256 => address)) public seenSlotOwner;
    /// Every owner change the handler saw land after the mint (transfers,
    /// replacements, notes; never a seat move): what `slotEpochs` must equal.
    mapping(bytes32 => mapping(uint256 => uint256)) public seenOwnerChanges;
    /// Coverage witnesses. Every handler action early-returns on unusable input,
    /// so "the flag stayed false" is only meaningful if attempts were actually
    /// made — without these the invariant passes vacuously.
    uint256 public transfersMade;
    uint256 public unauthorisedAttempts;
    uint256 public signedTransfersMade;
    uint256 public signedUnauthorisedAttempts;
    uint256 public replayAttempts;
    /// Replays made after the slot was handed BACK to its signer, before the
    /// deadline — so the consumed nonce is the only thing that can refuse them.
    uint256 public nonceOnlyReplays;
    /// Set if anything but the holder's authority ever moved a slot. Must stay false.
    bool public unauthorisedTransferSucceeded;
    mapping(bytes32 => uint256) public seenSlotCount;

    /// Keys the handler can sign with. The signature path can only be exercised
    /// on slots minted to these, so their (event, slot) pairs are kept rather
    /// than leaving the fuzzer to find one among the fuzzed owners.
    uint256[] internal actorKeys;
    mapping(address => uint256) internal keyOf;
    bytes32[] internal actorSlotEvent;
    uint256[] internal actorSlotIndex;

    /// The last signature that moved a slot, kept to replay.
    struct SpentSignature {
        bytes32 eventId;
        uint256 slot;
        address from;
        address to;
        uint256 deadline;
        bytes   sig;
    }

    SpentSignature internal lastSpent;
    bool internal hasSpent;

    // ── version 2 ─────────────────────────────────────────────────────────────

    address internal ledgerOwner;
    mapping(bytes32 => mapping(uint256 => bool)) public seenBearer;
    /// A slot a holder has moved, or the note handed over: `held`. Out of
    /// replacement's reach.
    mapping(bytes32 => mapping(uint256 => bool)) public seenMoved;
    bytes32[] internal bearerSlotEvent;
    uint256[] internal bearerSlotIndex;

    uint256 public supplySets;
    uint256 public cutoffExtensions;
    bool public bearerMintsSeenDisabled;

    // ── version 3 ─────────────────────────────────────────────────────────────

    /// Any non-zero fingerprint, for the mints that are not about it: a sale
    /// without receipts, whose root no list hashes to.
    bytes32 internal constant ROOT = keccak256("holding-root");
    bytes32 internal constant LEAF_TAG = keccak256("woco/holding/v1/leaf");
    /// The delegate the handler approves, and one it retires to prove the
    /// retirement holds.
    address public constant DELEGATE = address(0xDE1E);
    address public constant RETIRED_DELEGATE = address(0xDE1F);

    /// Replacements landed, by road: the organiser's account, its key
    /// sending, its key's signature, a delegate's approval.
    uint256 public accountReplacements;
    uint256 public keyReplacements;
    uint256 public signedReplacements;
    uint256 public approvedReplacements;
    uint256 public ineligibleReplacementAttempts;
    uint256 public unauthorisedReplacementAttempts;
    /// The delegate's replacements landed per event: `replacementsUsed` must
    /// equal it.
    mapping(bytes32 => uint256) public approvedUsed;
    /// Set if a replacement or bearer mint landed that the rules forbid: a
    /// non-bearer or held slot swapped, or either after the off switch, the
    /// end, or a cancel.
    bool public forbiddenReplacement;
    /// Set if a replacement minted a slot (moved `nextSlot`).
    bool public replacementUsedASeat;
    /// Set if a replacement landed without the organiser's authority.
    bool public unauthorisedReplacementLanded;

    /// The slot leaf each slot must carry (zero = none), as replacements set it.
    mapping(bytes32 => mapping(uint256 => bytes32)) public seenLeaf;
    /// Slots the note handed over.
    mapping(bytes32 => mapping(uint256 => bool)) public seenHandedOver;
    uint256 public notesMade;
    uint256 public unauthorisedNoteAttempts;
    /// Set if a note landed that the rules forbid: before the end, on a
    /// cancelled event, or to anyone the fingerprint does not name.
    bool public noteRuleBroken;
    uint256 public lockedKeyAttempts;
    /// Set if an unheld card ticket moved by a transfer or a holder half.
    bool public lockedKeyBroken;
    uint256 public directReseats;

    /// A card ticket sold WITH receipts: what its buyer's receipt holds.
    /// `noteFirst` is the batch's first slot + 1 (0 = not such a slot).
    mapping(bytes32 => mapping(uint256 => uint256)) internal noteFirst;
    mapping(bytes32 => mapping(uint256 => address)) internal noteHolder;
    mapping(bytes32 => mapping(uint256 => address)) internal noteAnswer;
    mapping(bytes32 => mapping(uint256 => bytes32)) internal noteNk;
    /// The batch's leaves, by event and first slot.
    mapping(bytes32 => mapping(uint256 => bytes32[])) internal noteLeaves;
    /// The batch roots the handler computed, by event and first slot.
    mapping(bytes32 => mapping(uint256 => bytes32)) public noteRoot;
    bytes32[] internal noteSlotEvent;
    uint256[] internal noteSlotIndex;
    /// Set if the cutoff ever moved earlier.
    bool public cutoffMovedEarlier;
    /// Attempts at terms version 2 forbids (audit 1059): supply above the
    /// registered supply, a cutoff past `MAX_SALES_EXTENSION`, extending a
    /// cutoff that has passed. Each flag is set if one ever landed.
    uint256 public aboveRegisteredAttempts;
    uint256 public tooFarAttempts;
    uint256 public lapsedExtendAttempts;
    bool public supplyAboveRegisteredLanded;
    bool public cutoffTooFarLanded;
    bool public lapsedCutoffExtended;

    // ── the organiser's authority ──────────────────────────────────────────────

    /// The organiser of every event whose organiser is not the handler.
    address public constant ORGANISER_B = address(0x0B0B);
    /// Organiser keys the handler can sign with; events start on one and
    /// rotate among them (`rotateKey`).
    uint256[] internal orgKeys;

    /// The organiser key each event must have: its organiser's account key
    /// once set, else the key its registration named. Moved only by
    /// `_moveAccountKey`, for every event of that organiser at once.
    mapping(bytes32 => address) public expectedKey;
    /// Each organiser account's account key and epoch, as the handler set them.
    mapping(address => address) public accountKeyGhost;
    mapping(address => uint64) public accountEpochGhost;
    /// Every key each account has set (never its own address): the ledger
    /// must refuse each one again (audit 1286 L-4).
    mapping(address => mapping(address => bool)) public usedKeyGhost;
    mapping(address => address[]) internal usedKeysOf;
    /// Set if a recorded key was set again, or a move to an unrecorded key
    /// was refused.
    bool public usedKeyCameBack;
    bool public keyMoveRefusedWrongly;
    /// Set if an organiser cancel landed at or after the event's end.
    bool public organiserCancelAfterEnd;
    /// Organiser cancels tried on an ended live event (must all be refused).
    uint256 public lateCancelAttempts;
    uint256 internal cancelCalls;
    uint256 public usedKeyReturnAttempts;
    /// Tries of the key just left after retiring to the account itself.
    uint256 public selfRetireReturns;
    uint256 internal returnToUsedKeyCalls;
    /// Notes that landed on a slot already on its holder's key (audit 1286 L-2).
    uint256 public inPlaceNotes;
    /// Card tickets minted per event, as the handler minted them.
    mapping(bytes32 => uint256) public bearerCountGhost;
    /// Fresh organiser keys and fresh organiser accounts, never used before.
    uint256 internal nextFreshKey = 0xF00000;
    uint256 internal nextFreshAccount;
    /// Every account named organiser of an event the handler registered.
    mapping(address => bool) internal isTrackedOrganiser;
    /// A key the event's key rotated away from, kept to prove it lost its power.
    mapping(bytes32 => uint256) internal retiredKey;
    bytes32[] internal rotatedEvents;

    uint256 public signedTermsMade;
    uint256 public directKeyTermsMade;
    uint256 public keyRotations;
    uint256 public unauthorisedTermsAttempts;
    uint256 public retiredKeyAttempts;
    uint256 public preMoveReplayAttempts;
    uint256 public accountKeyRepeats;
    uint256 public termsReplayAttempts;
    uint256 public outsiderKeyMoveAttempts;
    /// Set if a terms write landed without the organiser's authority: a
    /// stranger, a non-organiser sponsor, a retired key, a spent signature.
    bool public unauthorisedTermsLanded;
    /// Set if anyone but the organiser's account moved its key.
    bool public keyMovedByOutsider;

    /// The last signed `setSupply`, kept to replay.
    struct SpentTerms {
        bytes32 eventId;
        uint64  supply;
        uint256 issuedAt;
        uint256 deadline;
        bytes   sig;
    }

    SpentTerms internal lastSpentTerms;
    bool internal hasSpentTerms;

    // ── seats ─────────────────────────────────────────────────────────────────

    bytes32[] public seatedIds;
    mapping(bytes32 => bool) public seated;
    /// Seat + 1 per slot as the handler saw it land; 0 = no seat.
    mapping(bytes32 => mapping(uint256 => uint256)) public seenSeat;
    /// Seated slots minted to an actor key, so `reseat` has holders that sign.
    bytes32[] internal actorSeatEvent;
    uint256[] internal actorSeatSlot;

    uint256 public seatMints;
    uint256 public takenSeatAttempts;
    uint256 public bearerReseats;
    uint256 public holderReseats;
    uint256 public unauthorisedReseatAttempts;
    uint256 public kindMismatchAttempts;
    /// Set if a mint landed on a seat a ticket held, a seat moved without the
    /// organiser key (and, for a held slot, the holder), or a mint path
    /// landed on the other kind of event.
    bool public seatRuleBroken;

    constructor(WoCoTicketLedger _ledger, address _ledgerOwner) {
        ledger = _ledger;
        ledgerOwner = _ledgerOwner;
        for (uint256 k = 0xA1; k <= 0xA4; ++k) {
            actorKeys.push(k);
            keyOf[vm.addr(k)] = k;
        }
        for (uint256 k = 0xB1; k <= 0xB3; ++k) {
            orgKeys.push(k);
            keyOf[vm.addr(k)] = k;
        }
    }

    function eventCount() external view returns (uint256) {
        return eventIds.length;
    }

    function registerEvent(uint256 supply, bytes32 manifestRef, uint256 endOffset) external {
        // forge-lint: disable-next-line(unsafe-typecast)
        uint64 supply64 = uint64(bound(supply, 1, 500));
        if (manifestRef == bytes32(0)) manifestRef = bytes32(uint256(1));
        // forge-lint: disable-next-line(unsafe-typecast)
        uint64 endTs = uint64(block.timestamp + bound(endOffset, 1, 365 days));

        // Handler is its own organiser on half, so it can exercise cancelEvent
        // without a prank; `ORGANISER_B` is the organiser of the other half.
        // Bit 1 picks a seated registration, so both kinds share every action.
        address organiser = uint256(manifestRef) & 1 == 0 ? address(this) : ORGANISER_B;
        address key = vm.addr(orgKeys[uint256(manifestRef) % orgKeys.length]);
        bool asSeated = uint256(manifestRef) & 2 != 0;
        bytes32 id = asSeated
            ? ledger.registerSeatedEvent(organiser, key, supply64, manifestRef, endTs)
            : ledger.registerEvent(organiser, key, supply64, manifestRef, endTs);
        _track(id, supply64, endTs, organiser, manifestRef, key, asSeated);
    }

    function _track(
        bytes32 id,
        uint64 supply,
        uint64 endTs,
        address organiser,
        bytes32 manifestRef,
        address key,
        bool asSeated
    ) internal {
        eventIds.push(id);
        isTrackedOrganiser[organiser] = true;
        stamped[id] = Stamped({
            totalSupply:   supply,
            eventEndTs:    endTs,
            organiser:     organiser,
            manifestRef:   manifestRef,
            seenCancelled: false,
            registeredSupply: supply
        });
        // An account key, once set, holds every event naming the account,
        // whatever key the registration named.
        address accountKey = accountKeyGhost[organiser];
        expectedKey[id] = accountKey != address(0) ? accountKey : key;
        if (asSeated) {
            seated[id] = true;
            seatedIds.push(id);
        }
    }

    /// A fresh open GA event the handler registers, named for `organiser`.
    function _registerFresh(address organiser) internal returns (bytes32 id) {
        // forge-lint: disable-next-line(unsafe-typecast)
        uint64 freshEnd = uint64(block.timestamp + 30 days);
        bytes32 manifest = bytes32(uint256(7));
        address key = vm.addr(orgKeys[0]);
        id = ledger.registerEvent(organiser, key, 100, manifest, freshEnd);
        _track(id, 100, freshEnd, organiser, manifest, key, false);
    }

    /// A fresh open SEATED event, organised by the handler.
    function _registerFreshSeated() internal returns (bytes32 id) {
        // forge-lint: disable-next-line(unsafe-typecast)
        uint64 freshEnd = uint64(block.timestamp + 30 days);
        bytes32 manifest = bytes32(uint256(11));
        address key = vm.addr(orgKeys[1]);
        id = ledger.registerSeatedEvent(address(this), key, 300, manifest, freshEnd);
        _track(id, 300, freshEnd, address(this), manifest, key, true);
    }

    function claimFor(uint256 eventIndex, address owner, bytes32 orderRef) external {
        if (eventIds.length == 0) return;
        bytes32 id = eventIds[bound(eventIndex, 0, eventIds.length - 1)];
        if (owner == address(0)) owner = address(0x1);

        try ledger.claimFor(id, owner, orderRef, ROOT) returns (uint256 slot) {
            if (seated[id]) seatRuleBroken = true;
            _recordSlot(id, slot, owner);
        } catch {
            // Reverts are expected (sold out, cancelled, past cutoff) and are
            // themselves the property under test — the invariants below assert
            // that no state moved.
        }
    }

    /// Mint to a key the handler holds, so the signature path has slots to act on.
    function claimForActor(uint256 eventIndex, uint256 actorSeed, bytes32 orderRef) external {
        if (eventIds.length == 0) return;
        bytes32 id = eventIds[bound(eventIndex, 0, eventIds.length - 1)];
        address actor = vm.addr(actorKeys[bound(actorSeed, 0, actorKeys.length - 1)]);

        try ledger.claimFor(id, actor, orderRef, ROOT) returns (uint256 slot) {
            if (seated[id]) seatRuleBroken = true;
            _recordSlot(id, slot, actor);
            actorSlotEvent.push(id);
            actorSlotIndex.push(slot);
        } catch {
            // See claimFor.
        }
    }

    function batchClaimFor(uint256 eventIndex, uint256 n, address owner, bytes32 orderRef) external {
        if (eventIds.length == 0) return;
        bytes32 id = eventIds[bound(eventIndex, 0, eventIds.length - 1)];
        uint256 count = bound(n, 1, 100);
        if (owner == address(0)) owner = address(0x1);

        address[] memory owners = new address[](count);
        for (uint256 i; i < count; ++i) owners[i] = owner;

        try ledger.batchClaimFor(id, owners, orderRef, ROOT) returns (uint256 first) {
            if (seated[id]) seatRuleBroken = true;
            for (uint256 i; i < count; ++i) _recordSlot(id, first + i, owner);
        } catch {
            // See claimFor.
        }
    }

    /// Move a slot, pranking as its current owner — the only caller the
    /// contract accepts. Ownership is tracked through the move so the invariant
    /// asserts "changed only by its owner", not "never changed".
    function transferSlot(uint256 eventIndex, uint256 slotSeed, address newOwner) external {
        if (eventIds.length == 0) return;
        (bytes32 id, uint256 slot) = _claimedSlot(eventIndex, slotSeed);
        if (slot == type(uint256).max) return;
        address current = seenSlotOwner[id][slot];
        if (newOwner == address(0) || newOwner == current) return;

        // A card ticket nobody has handed over: its holder's own call must fail.
        bool locked = seenBearer[id][slot] && !seenMoved[id][slot];
        vm.prank(current);
        try ledger.transferSlot(id, slot, newOwner) {
            if (locked) lockedKeyBroken = true;
            seenSlotOwner[id][slot] = newOwner;
            seenOwnerChanges[id][slot]++;
            seenMoved[id][slot] = true;
            transfersMade++;
        } catch {
            // See claimFor.
        }
    }

    /// A transfer attempted by someone who is NOT the holder. Must always
    /// revert; the invariant's job is to prove no state moved when it did.
    function transferSlotUnauthorised(uint256 eventIndex, uint256 slotSeed, address caller) external {
        if (eventIds.length == 0) return;
        (bytes32 id, uint256 slot) = _claimedSlot(eventIndex, slotSeed);
        if (slot == type(uint256).max) return;
        address current = seenSlotOwner[id][slot];
        if (caller == current || caller == address(0)) return;

        unauthorisedAttempts++;
        vm.prank(caller);
        try ledger.transferSlot(id, slot, caller) {
            // A success here is the failure: it means someone who does not hold
            // the slot moved it. Recorded so the invariant reports it.
            unauthorisedTransferSucceeded = true;
        } catch {}
    }

    /// A move the current holder SIGNED, handed in by an arbitrary submitter.
    function transferSlotSigned(uint256 pick, uint256 toSeed, address submitter) external {
        uint256 n = actorSlotEvent.length;
        if (n == 0) return;
        uint256 i = bound(pick, 0, n - 1);
        bytes32 id = actorSlotEvent[i];
        uint256 slot = actorSlotIndex[i];

        address current = seenSlotOwner[id][slot];
        uint256 key = keyOf[current];
        if (key == 0) return; // moved to a fuzzed owner by the holder path
        address to = vm.addr(actorKeys[bound(toSeed, 0, actorKeys.length - 1)]);
        if (to == current) return;
        if (submitter == address(0)) submitter = address(0xCAFE);

        uint256 deadline = block.timestamp + 1 hours;
        bytes memory sig = _sign(key, ledger.transferSlotDigest(id, slot, to, deadline));

        bool locked = seenBearer[id][slot] && !seenMoved[id][slot];
        vm.prank(submitter);
        try ledger.transferSlotWithSignature(id, slot, to, deadline, sig) {
            if (locked) lockedKeyBroken = true;
            seenSlotOwner[id][slot] = to;
            seenOwnerChanges[id][slot]++;
            seenMoved[id][slot] = true;
            signedTransfersMade++;
            lastSpent = SpentSignature({eventId: id, slot: slot, from: current, to: to, deadline: deadline, sig: sig});
            hasSpent = true;
        } catch {
            // See claimFor.
        }
    }

    /// A signature from a key that does NOT hold the slot, naming itself as
    /// recipient. Must always revert.
    function transferSlotSignedUnauthorised(uint256 pick, uint256 signerSeed, address submitter) external {
        uint256 n = actorSlotEvent.length;
        if (n == 0) return;
        uint256 i = bound(pick, 0, n - 1);
        bytes32 id = actorSlotEvent[i];
        uint256 slot = actorSlotIndex[i];

        address current = seenSlotOwner[id][slot];
        if (current == address(0)) return;
        uint256 k = bound(signerSeed, 0, actorKeys.length - 1);
        // Never the holder itself: the next key instead, so every call counts.
        // An early return here (1 call in 4) starved this action's coverage
        // check in a CI run (12-05).
        if (vm.addr(actorKeys[k]) == current) k = (k + 1) % actorKeys.length;
        uint256 key = actorKeys[k];
        address signer = vm.addr(key);
        if (submitter == address(0)) submitter = address(0xCAFE);

        uint256 deadline = block.timestamp + 1 hours;
        bytes memory sig = _sign(key, ledger.transferSlotDigest(id, slot, signer, deadline));

        signedUnauthorisedAttempts++;
        vm.prank(submitter);
        try ledger.transferSlotWithSignature(id, slot, signer, deadline, sig) {
            unauthorisedTransferSucceeded = true;
        } catch {}
    }

    /// Hand in again the last signature that already moved a slot. The nonce it
    /// committed to has been consumed, so it must never land a second time.
    function replaySpentSignature(address submitter) external {
        if (!hasSpent) return;
        if (submitter == address(0)) submitter = address(0xCAFE);
        SpentSignature memory s = lastSpent;

        replayAttempts++;
        vm.prank(submitter);
        try ledger.transferSlotWithSignature(s.eventId, s.slot, s.to, s.deadline, s.sig) {
            unauthorisedTransferSucceeded = true;
        } catch {}
    }

    /// The replay that isolates the nonce. `replaySpentSignature` is mostly refused
    /// because the slot's owner has changed, which says nothing about the nonce.
    /// Here a fresh signed move is spent, the recipient hands the slot BACK to the
    /// signer through the holder path, and the spent signature is handed in again
    /// inside its deadline — so it differs from a valid one ONLY in its consumed nonce.
    ///
    /// The whole sequence runs in this one call (WoCo-Contracts #18). Built from
    /// `lastSpent`, it needed a signed move whose 1-hour deadline and slot both
    /// survived until this action was picked, while `warp` jumps up to 30 days — and
    /// some seeds never got one in 64 runs, failing the coverage check in afterInvariant.
    function replayAfterRoundTrip(uint256 pick, uint256 toSeed, address submitter) external {
        uint256 n = actorSlotEvent.length;
        if (n == 0) return;
        uint256 i = bound(pick, 0, n - 1);
        bytes32 id = actorSlotEvent[i];
        uint256 slot = actorSlotIndex[i];

        address from = seenSlotOwner[id][slot];
        uint256 key = keyOf[from];
        // Moved to a fuzzed owner by the holder path: mint a fresh actor slot
        // in this same call, so the witness never starves as the action list grows.
        if (key == 0) {
            id = _openGaEvent(pick);
            key = actorKeys[bound(toSeed, 0, actorKeys.length - 1)];
            from = vm.addr(key);
            try ledger.claimFor(id, from, bytes32(uint256(19)), ROOT) returns (uint256 s) {
                _recordSlot(id, s, from);
                actorSlotEvent.push(id);
                actorSlotIndex.push(s);
                slot = s;
            } catch {
                return;
            }
        }
        uint256 t = bound(toSeed, 0, actorKeys.length - 1);
        address to = vm.addr(actorKeys[t]);
        if (to == from) to = vm.addr(actorKeys[(t + 1) % actorKeys.length]);
        if (submitter == address(0)) submitter = address(0xCAFE);

        uint256 deadline = block.timestamp + 1 hours;
        bytes memory sig = _sign(key, ledger.transferSlotDigest(id, slot, to, deadline));

        vm.prank(submitter);
        try ledger.transferSlotWithSignature(id, slot, to, deadline, sig) {
            seenSlotOwner[id][slot] = to;
            seenOwnerChanges[id][slot]++;
            seenMoved[id][slot] = true;
            signedTransfersMade++;
        } catch {
            return;
        }

        vm.prank(to);
        try ledger.transferSlot(id, slot, from) {
            seenSlotOwner[id][slot] = from;
            seenOwnerChanges[id][slot]++;
            transfersMade++;
        } catch {
            return;
        }

        nonceOnlyReplays++;
        vm.prank(submitter);
        try ledger.transferSlotWithSignature(id, slot, to, deadline, sig) {
            unauthorisedTransferSucceeded = true;
        } catch {}
    }

    // ── version 2 actions ─────────────────────────────────────────────────────

    function batchClaimBearer(uint256 eventIndex, uint256 n, address owner, bytes32 orderRef) external {
        if (eventIds.length == 0) return;
        bytes32 id = eventIds[bound(eventIndex, 0, eventIds.length - 1)];
        uint256 count = bound(n, 1, 100);
        if (owner == address(0)) owner = address(0x1);

        address[] memory owners = new address[](count);
        for (uint256 i; i < count; ++i) owners[i] = owner;

        try ledger.batchClaimBearer(id, owners, orderRef, ROOT) returns (uint256 first) {
            if (bearerMintsSeenDisabled) forbiddenReplacement = true;
            if (seated[id]) seatRuleBroken = true;
            for (uint256 i; i < count; ++i) _recordBearer(id, first + i, owner);
        } catch {
            // See claimFor.
        }
    }

    // ── version 3: replacement ────────────────────────────────────────────────

    /// A card ticket a replacement may take NOW: not held, its event open and
    /// not cancelled, the off switch not thrown. The pick if it is one, else
    /// one minted to an actor key on an open GA event in this same call, so the
    /// campaign never starves once warps and cancels have closed the early
    /// events (the #18 lesson: a precondition built by other random actions
    /// may never exist). `ok` is false only when that cannot be done.
    function _replaceable(uint256 eventIndex, uint256 pick) internal returns (bytes32 id, uint256 slot, bool ok) {
        if (bearerMintsSeenDisabled) return (id, slot, false);
        if (bearerSlotEvent.length > 0) {
            uint256 i = bound(pick, 0, bearerSlotEvent.length - 1);
            id = bearerSlotEvent[i];
            slot = bearerSlotIndex[i];
            if (!seenMoved[id][slot] && _open(id)) return (id, slot, true);
        }
        id = _openGaEvent(eventIndex);
        (slot, ok) = _mintBearerTo(id, vm.addr(actorKeys[bound(pick, 0, actorKeys.length - 1)]));
    }

    function _mintBearerTo(bytes32 id, address to) internal returns (uint256 slot, bool ok) {
        address[] memory one = new address[](1);
        one[0] = to;
        try ledger.batchClaimBearer(id, one, bytes32(uint256(5)), ROOT) returns (uint256 first) {
            _recordBearer(id, first, to);
            return (first, true);
        } catch {}
    }

    function _open(bytes32 id) internal view returns (bool) {
        (uint64 endTs, bool cancelled) = ledger.getEventStatus(id);
        return !cancelled && block.timestamp < endTs;
    }

    /// Whether the delegate may make one more replacement on `id`: the total
    /// stays within `REPLACE_CEILING_PERCENT`% of the CARD tickets minted, at
    /// least 1.
    function _delegateHasRoom(bytes32 id) internal view returns (bool) {
        uint256 ceiling = bearerCountGhost[id] * ledger.REPLACE_CEILING_PERCENT() / 100;
        if (ceiling == 0) ceiling = 1;
        return ledger.replacementsUsed(id, DELEGATE) + 1 <= ceiling;
    }

    function _one(uint256 slot, address from, uint256 epoch, address to, bytes32 leaf)
        internal
        pure
        returns (WoCoTicketLedger.Replacement[] memory items)
    {
        items = new WoCoTicketLedger.Replacement[](1);
        items[0] = WoCoTicketLedger.Replacement({slot: slot, from: from, epoch: epoch, to: to, leaf: leaf});
    }

    /// A standing approval for `delegate`, signed by `key`, issued now.
    function _approval(uint256 key, bytes32 id, address delegate, uint32 budget)
        internal
        view
        returns (WoCoTicketLedger.ReplaceApprovalTerms memory terms, bytes memory sig)
    {
        terms = WoCoTicketLedger.ReplaceApprovalTerms({
            budget: budget,
            issuedAt: block.timestamp,
            deadline: block.timestamp + 30 days
        });
        sig = _sign(key, ledger.replaceApprovalDigest(id, delegate, budget, terms.issuedAt, terms.deadline));
    }

    /// Swap one card ticket on the organiser's authority, by the road `road`
    /// picks: its account, its key sending, its key's signature handed in by
    /// anyone, or the delegate's standing approval. Half the time to a
    /// corrected buyer (a new slot leaf the note then follows); otherwise the
    /// fingerprint stays. The new key is an actor key, so a note can follow.
    ///
    /// Four roads share this one action, so at its share of a sequence's calls
    /// a road often got none (measured: every 64-run campaign starved one).
    /// Coverage first: while any road has never landed, a call takes each such
    /// road once, each on a slot `_replaceable` provides; after that, the
    /// fuzzed road (the #18 lesson again).
    function replace(uint256 eventIndex, uint256 pick, uint256 road, uint256 toSeed) external {
        if (eventIds.length == 0) return;
        if (accountReplacements == 0 || keyReplacements == 0 || signedReplacements == 0 || approvedReplacements == 0) {
            if (accountReplacements == 0) _replaceOnce(eventIndex, pick, 0, toSeed);
            if (keyReplacements == 0) _replaceOnce(eventIndex, pick, 1, toSeed);
            if (signedReplacements == 0) _replaceOnce(eventIndex, pick, 2, toSeed);
            if (approvedReplacements == 0) _replaceOnce(eventIndex, pick, 3, toSeed);
            return;
        }
        _replaceOnce(eventIndex, pick, road % 4, toSeed);
    }

    function _replaceOnce(uint256 eventIndex, uint256 pick, uint256 r, uint256 toSeed) internal {
        (bytes32 id, uint256 slot, bool ok) = _replaceable(eventIndex, pick);
        if (!ok) return;
        // The approval road on an event where the delegate has used its
        // ceiling: a fresh event in this same call.
        if (r == 3 && !_delegateHasRoom(id)) {
            id = _registerFresh(address(this));
            (slot, ok) = _mintBearerTo(id, vm.addr(actorKeys[0]));
            if (!ok) return;
        }
        (address to, bytes32 leaf) = _swapTarget(id, slot, toSeed);
        (, uint64 nextBefore, , ) = ledger.getEvent(id);
        if (!_replaceBy(r, id, slot, to, leaf, toSeed)) return;

        (, uint64 nextAfter, , ) = ledger.getEvent(id);
        if (nextAfter != nextBefore) replacementUsedASeat = true;
        // `_replaceable` chose a slot within reach; the call must not have
        // landed on anything else.
        if (bearerMintsSeenDisabled || seenMoved[id][slot] || !seenBearer[id][slot] || !_open(id)) {
            forbiddenReplacement = true;
        }
        seenSlotOwner[id][slot] = to;
        seenOwnerChanges[id][slot]++;
        if (leaf != bytes32(0)) _correctBuyer(id, slot, toSeed);
    }

    /// The new key, and (when `toSeed`'s bit 8 is set) a corrected buyer's
    /// leaf. The new key is never the slot's owner or the buyer the note
    /// would deliver to, so a later note is never to its own holder.
    function _swapTarget(bytes32 id, uint256 slot, uint256 toSeed) internal view returns (address to, bytes32 leaf) {
        address current = seenSlotOwner[id][slot];
        bool corrected = (toSeed >> 8) & 1 == 1;
        address buyer = corrected ? _correctedHolder(toSeed) : noteHolder[id][slot];
        uint256 k = bound(toSeed, 0, actorKeys.length - 1);
        for (uint256 j; j < actorKeys.length; ++j) {
            to = vm.addr(actorKeys[(k + j) % actorKeys.length]);
            if (to != current && to != buyer) break;
        }
        if (corrected) {
            leaf = keccak256(abi.encode(LEAF_TAG, buyer, _correctedAnswer(id, slot, toSeed), _correctedNk(id, slot, toSeed)));
        }
    }

    function _correctedHolder(uint256 toSeed) internal view returns (address) {
        return vm.addr(actorKeys[(toSeed >> 16) % actorKeys.length]);
    }

    function _correctedAnswer(bytes32 id, uint256 slot, uint256 toSeed) internal pure returns (address) {
        return address(uint160(uint256(keccak256(abi.encode("corrected-answer", id, slot, toSeed)))));
    }

    function _correctedNk(bytes32 id, uint256 slot, uint256 toSeed) internal pure returns (bytes32) {
        return keccak256(abi.encode("corrected-nk", id, slot, toSeed));
    }

    /// Record a corrected buyer: the slot leaf the replacement stored, and what
    /// the new buyer's receipt holds. The slot is deliverable from now on.
    function _correctBuyer(bytes32 id, uint256 slot, uint256 toSeed) internal {
        address buyer = _correctedHolder(toSeed);
        address answer = _correctedAnswer(id, slot, toSeed);
        bytes32 nk = _correctedNk(id, slot, toSeed);
        seenLeaf[id][slot] = keccak256(abi.encode(LEAF_TAG, buyer, answer, nk));
        if (noteFirst[id][slot] == 0 && noteHolder[id][slot] == address(0)) {
            noteSlotEvent.push(id);
            noteSlotIndex.push(slot);
        }
        noteHolder[id][slot] = buyer;
        noteAnswer[id][slot] = answer;
        noteNk[id][slot] = nk;
    }

    function _replaceBy(uint256 r, bytes32 id, uint256 slot, address to, bytes32 leaf, uint256 seed)
        internal
        returns (bool landed)
    {
        if (r == 2) {
            uint256 issued = block.timestamp;
            uint256 deadline = block.timestamp + 1 hours;
            bytes memory sig =
                _sign(keyOf[expectedKey[id]], ledger.replaceSlotDigest(id, slot, to, leaf, issued, deadline));
            vm.prank(address(uint160(seed)) == address(0) ? address(0xCAFE) : address(uint160(seed)));
            try ledger.replaceWithSignature(id, slot, to, leaf, issued, deadline, sig) {
                signedReplacements++;
                return true;
            } catch {
                return false;
            }
        }
        WoCoTicketLedger.Replacement[] memory items =
            _one(slot, seenSlotOwner[id][slot], ledger.slotEpochs(id, slot), to, leaf);
        if (r == 3) {
            uint256 used = ledger.replacementsUsed(id, DELEGATE);
            // forge-lint: disable-next-line(unsafe-typecast)
            uint32 budget = uint32(bound(seed, used + 1, used + 50));
            (WoCoTicketLedger.ReplaceApprovalTerms memory terms, bytes memory sig) =
                _approval(keyOf[expectedKey[id]], id, DELEGATE, budget);
            vm.prank(DELEGATE);
            try ledger.replaceApproved(id, items, terms, sig) {
                approvedReplacements++;
                approvedUsed[id]++;
                return true;
            } catch {
                return false;
            }
        }
        vm.prank(r == 0 ? stamped[id].organiser : expectedKey[id]);
        try ledger.replace(id, items) {
            if (r == 0) accountReplacements++;
            else keyReplacements++;
            return true;
        } catch {
            return false;
        }
    }

    /// A replacement the rules put out of reach, sent by the organiser's own
    /// account and bound to the slot as it is, so the rules are the only thing
    /// that can refuse it: a ticket minted to a key someone keeps, a held one,
    /// one on an ended or cancelled event, anything after the off switch. Must
    /// always revert. When the pick is within reach, a ticket minted to a key
    /// someone keeps is minted on an open event in this same call.
    function replaceIneligible(uint256 eventIndex, uint256 slotSeed, address to) external {
        if (eventIds.length == 0) return;
        bytes32 id = eventIds[bound(eventIndex, 0, eventIds.length - 1)];
        uint256 count = seenSlotCount[id];
        uint256 slot;
        bool eligible = true;
        if (count > 0) {
            slot = bound(slotSeed, 0, count - 1);
            eligible = seenSlotOwner[id][slot] == address(0)
                || (seenBearer[id][slot] && !seenMoved[id][slot] && !bearerMintsSeenDisabled && _open(id));
        }
        if (eligible) {
            id = _openGaEvent(eventIndex);
            try ledger.claimFor(id, address(0x3), bytes32(uint256(6)), ROOT) returns (uint256 s) {
                _recordSlot(id, s, address(0x3));
                slot = s;
            } catch {
                return;
            }
        }
        address current = seenSlotOwner[id][slot];
        if (to == address(0) || to == address(ledger) || to == current) {
            to = current == address(0x4) ? address(0x5) : address(0x4);
        }
        WoCoTicketLedger.Replacement[] memory items =
            _one(slot, current, ledger.slotEpochs(id, slot), to, bytes32(0));
        ineligibleReplacementAttempts++;
        vm.prank(stamped[id].organiser);
        try ledger.replace(id, items) {
            forbiddenReplacement = true;
        } catch {}
    }

    /// A replacement of a ticket within reach, WITHOUT the organiser's
    /// authority, each road with one thing wrong: a stranger sending it, a
    /// signature from a key not the event's, an approval signed by one, an
    /// approval for a retired delegate, the delegate past its budget, or a call
    /// bound to an owner or epoch the slot does not have. Must always revert.
    function replaceUnauthorised(uint256 eventIndex, uint256 pick, uint256 road, address caller) external {
        if (eventIds.length == 0) return;
        (bytes32 id, uint256 slot, bool ok) = _replaceable(eventIndex, pick);
        if (!ok) return;
        address current = seenSlotOwner[id][slot];
        address to = current == address(0x4) ? address(0x5) : address(0x4);
        uint256 epoch = ledger.slotEpochs(id, slot);
        uint256 r = road % 6;
        unauthorisedReplacementAttempts++;
        bool landed;
        if (r == 0) {
            if (caller == stamped[id].organiser || caller == expectedKey[id]) caller = address(0xBAD);
            WoCoTicketLedger.Replacement[] memory items = _one(slot, current, epoch, to, bytes32(0));
            vm.prank(caller);
            try ledger.replace(id, items) {
                landed = true;
            } catch {}
        } else if (r == 1) {
            uint256 deadline = block.timestamp + 1 hours;
            // An actor key: never an organiser key here.
            bytes memory sig = _sign(
                actorKeys[bound(pick, 0, actorKeys.length - 1)],
                ledger.replaceSlotDigest(id, slot, to, bytes32(0), block.timestamp, deadline)
            );
            try ledger.replaceWithSignature(id, slot, to, bytes32(0), block.timestamp, deadline, sig) {
                landed = true;
            } catch {}
        } else if (r == 5) {
            // Bound to another owner, or to the epoch before or after.
            WoCoTicketLedger.Replacement[] memory items = pick % 2 == 0
                ? _one(slot, address(0xF00), epoch, to, bytes32(0))
                : _one(slot, current, epoch == 0 ? 1 : epoch - 1, to, bytes32(0));
            vm.prank(stamped[id].organiser);
            try ledger.replace(id, items) {
                landed = true;
            } catch {}
        } else if (r == 4 && pick % 2 == 1) {
            landed = _pastCeiling(pick);
        } else {
            landed = _approvedUnauthorised(r, id, _one(slot, current, epoch, to, bytes32(0)), pick);
        }
        if (landed) unauthorisedReplacementLanded = true;
    }

    /// Road 4, odd pick: a delegate AT the ceiling with budget to spare (the
    /// approval road never goes past it, so without this nothing would show
    /// the ceiling holds). A fresh event with 19 direct tickets and one card
    /// ticket, ceiling 1 (10% of the CARD tickets, floor 1; 10% of all twenty
    /// would be 2, audit 1286 L-3), takes its one approved swap, recorded as
    /// `replace` records it; a second, signed for a budget of 1000, must revert.
    function _pastCeiling(uint256 pick) internal returns (bool landed) {
        if (bearerMintsSeenDisabled) return false;
        bytes32 id = _registerFresh(address(this));
        address[] memory directs = new address[](19);
        for (uint256 i; i < 19; ++i) directs[i] = address(0x1);
        uint256 first = ledger.batchClaimFor(id, directs, bytes32(uint256(19)), ROOT);
        for (uint256 i; i < 19; ++i) _recordSlot(id, first + i, address(0x1));
        (uint256 slot, bool ok) = _mintBearerTo(id, vm.addr(actorKeys[0]));
        if (!ok) return false;
        address to = vm.addr(actorKeys[1 + pick % (actorKeys.length - 1)]);
        if (!_replaceBy(3, id, slot, to, bytes32(0), pick)) return false;
        seenSlotOwner[id][slot] = to;
        seenOwnerChanges[id][slot]++;

        address next = to == address(0x4) ? address(0x5) : address(0x4);
        WoCoTicketLedger.Replacement[] memory items = _one(slot, to, ledger.slotEpochs(id, slot), next, bytes32(0));
        (WoCoTicketLedger.ReplaceApprovalTerms memory terms, bytes memory sig) =
            _approval(keyOf[expectedKey[id]], id, DELEGATE, 1000);
        vm.prank(DELEGATE);
        try ledger.replaceApproved(id, items, terms, sig) {
            landed = true;
        } catch {}
    }

    /// `replaceUnauthorised`'s approval roads: 2 signed by a key not the
    /// event's, 3 for a retired delegate, 4 (even pick) the delegate past its
    /// budget; odd pick is `_pastCeiling`.
    function _approvedUnauthorised(
        uint256 r,
        bytes32 id,
        WoCoTicketLedger.Replacement[] memory items,
        uint256 pick
    ) internal returns (bool landed) {
        address delegate = DELEGATE;
        uint256 key = keyOf[expectedKey[id]];
        uint32 budget = 1000;
        if (r == 2) {
            key = actorKeys[bound(pick, 0, actorKeys.length - 1)];
        } else if (r == 3) {
            delegate = RETIRED_DELEGATE;
            if (!ledger.retiredDelegates(RETIRED_DELEGATE)) {
                vm.prank(RETIRED_DELEGATE);
                ledger.retireDelegate(RETIRED_DELEGATE);
            }
        } else {
            // forge-lint: disable-next-line(unsafe-typecast)
            budget = uint32(ledger.replacementsUsed(id, DELEGATE));
        }
        (WoCoTicketLedger.ReplaceApprovalTerms memory terms, bytes memory sig) = _approval(key, id, delegate, budget);
        vm.prank(delegate);
        try ledger.replaceApproved(id, items, terms, sig) {
            landed = true;
        } catch {}
    }

    // ── version 3: the locked key and the note ────────────────────────────────

    /// A card ticket nobody has handed over, moved by its own key: by
    /// `transferSlot`, by a signed transfer, or by the holder's half of a seat
    /// move (signed, or sent by the organiser's account). Must always revert:
    /// the locked-key rule. The seat roads use an open seated event, so the
    /// lock is the only thing that can refuse them.
    function lockedBearerMove(uint256 pick, uint256 road, uint256 seatSeed) external {
        uint256 r = road % 4;
        (bytes32 id, uint256 slot, bool ok) = _lockedSlot(pick, r >= 2, seatSeed);
        if (!ok) return;
        address owner = seenSlotOwner[id][slot];
        uint256 key = keyOf[owner];
        address to = vm.addr(actorKeys[(bound(pick, 0, actorKeys.length - 1) + 1) % actorKeys.length]);
        if (to == owner) to = address(0x4);
        bool landed;
        if (r == 0) {
            lockedKeyAttempts++;
            vm.prank(owner);
            try ledger.transferSlot(id, slot, to) {
                landed = true;
            } catch {}
        } else if (r == 1) {
            lockedKeyAttempts++;
            uint256 deadline = block.timestamp + 1 hours;
            bytes memory sig = _sign(key, ledger.transferSlotDigest(id, slot, to, deadline));
            try ledger.transferSlotWithSignature(id, slot, to, deadline, sig) {
                landed = true;
            } catch {}
        } else {
            landed = _lockedReseat(id, slot, key, seatSeed, r == 3);
        }
        if (landed) lockedKeyBroken = true;
    }

    function _lockedReseat(bytes32 id, uint256 slot, uint256 key, uint256 seatSeed, bool direct)
        internal
        returns (bool landed)
    {
        uint256 toSeat = _freeSeat(id, seatSeed);
        if (toSeat == type(uint256).max) return false;
        lockedKeyAttempts++;
        uint256 deadline = block.timestamp + 1 hours;
        bytes32 digest = ledger.reseatDigest(id, slot, toSeat, block.timestamp, deadline);
        bytes memory h = _sign(key, digest);
        if (direct) {
            vm.prank(stamped[id].organiser);
            try ledger.reseat(id, slot, toSeat, block.timestamp, deadline, h) {
                landed = true;
            } catch {}
        } else {
            bytes memory o = _sign(keyOf[expectedKey[id]], digest);
            try ledger.reseatWithSignature(id, slot, toSeat, block.timestamp, deadline, o, h) {
                landed = true;
            } catch {}
        }
    }

    /// An unheld card ticket whose key the handler holds: the pick if it is
    /// one (on an open seated event for the seat roads), else one minted in
    /// this same call, unless the off switch is thrown.
    function _lockedSlot(uint256 pick, bool seatRoad, uint256 seatSeed)
        internal
        returns (bytes32 id, uint256 slot, bool ok)
    {
        if (bearerSlotEvent.length > 0) {
            uint256 i = bound(pick, 0, bearerSlotEvent.length - 1);
            id = bearerSlotEvent[i];
            slot = bearerSlotIndex[i];
            ok = !seenMoved[id][slot] && keyOf[seenSlotOwner[id][slot]] != 0;
            if (seatRoad) ok = ok && seated[id] && _open(id);
            if (ok) return (id, slot, true);
        }
        if (bearerMintsSeenDisabled || eventIds.length == 0) return (id, slot, false);
        address owner = vm.addr(actorKeys[bound(pick, 0, actorKeys.length - 1)]);
        if (!seatRoad) {
            id = _openGaEvent(pick);
            (slot, ok) = _mintBearerTo(id, owner);
            return (id, slot, ok);
        }
        id = _openSeated(pick);
        uint256 seat = _freeSeat(id, seatSeed + 3);
        if (seat == type(uint256).max) return (id, slot, false);
        address[] memory one = new address[](1);
        one[0] = owner;
        uint256[] memory seats = new uint256[](1);
        seats[0] = seat;
        try ledger.batchClaimSeatsBearer(id, one, seats, bytes32(uint256(22)), ROOT) returns (uint256 f) {
            _recordBearer(id, f, owner);
            seenSeat[id][f] = seat + 1;
            actorSeatEvent.push(id);
            actorSeatSlot.push(f);
            return (id, f, true);
        } catch {
            return (id, slot, false);
        }
    }

    /// Card tickets sold WITH receipts on an open GA event: a bearer batch to
    /// one-off keys the handler holds, under the root of leaves it computed,
    /// so the note has something to deliver.
    function claimBearerWithReceipts(uint256 eventIndex, uint256 n, uint256 seed) external {
        if (eventIds.length == 0 || bearerMintsSeenDisabled) return;
        _mintWithReceipts(_openGaEvent(eventIndex), bound(n, 1, 4), seed);
    }

    /// Slot `first + i` goes to one-off key `(seed + i) % 4`; its buyer's
    /// holder key is the next actor key, so a note is never to its own holder.
    /// Mints are contiguous, so the batch's first slot is the count minted.
    function _mintWithReceipts(bytes32 id, uint256 count, uint256 seed) internal returns (uint256 first, bool ok) {
        (uint64 supply, uint64 minted, , ) = ledger.getEvent(id);
        if (minted + count > supply) count = supply - minted;
        if (count == 0) return (0, false);
        address[] memory owners = new address[](count);
        bytes32[] memory leaves = new bytes32[](count);
        for (uint256 i; i < count; ++i) {
            owners[i] = vm.addr(actorKeys[(seed + i) % actorKeys.length]);
            (address h, address a, bytes32 nk) = _receipt(id, minted + i, seed + i, seed);
            leaves[i] = keccak256(abi.encode(LEAF_TAG, h, a, nk));
        }
        bytes32 root = keccak256(abi.encodePacked(leaves));
        try ledger.batchClaimBearer(id, owners, bytes32(uint256(20)), root) returns (uint256 f) {
            first = f;
        } catch {
            return (0, false);
        }
        noteRoot[id][first] = root;
        for (uint256 i; i < count; ++i) {
            _recordBearer(id, first + i, owners[i]);
            _storeReceipt(id, first, i, seed);
            noteLeaves[id][first].push(leaves[i]);
        }
        ok = true;
    }

    function _storeReceipt(bytes32 id, uint256 first, uint256 i, uint256 seed) internal {
        uint256 s = first + i;
        (address h, address a, bytes32 nk) = _receipt(id, s, seed + i, seed);
        noteHolder[id][s] = h;
        noteAnswer[id][s] = a;
        noteNk[id][s] = nk;
        noteFirst[id][s] = first + 1;
        noteSlotEvent.push(id);
        noteSlotIndex.push(s);
    }

    /// What slot `s`'s buyer's receipt holds: the holder key (the actor key
    /// after one-off key `k`), the ticket's answer key and the order's
    /// nullifier-key commitment.
    function _receipt(bytes32 id, uint256 s, uint256 k, uint256 seed)
        internal
        view
        returns (address holder, address answer, bytes32 nk)
    {
        holder = vm.addr(actorKeys[(k + 1) % actorKeys.length]);
        answer = address(uint160(uint256(keccak256(abi.encode("answer", id, s, seed)))));
        nk = keccak256(abi.encode("nk", id, s, seed));
    }

    /// A GA event the handler organises, ending one second from now.
    function _registerEnding() internal returns (bytes32 id) {
        // forge-lint: disable-next-line(unsafe-typecast)
        uint64 end = uint64(block.timestamp + 1);
        bytes32 manifest = bytes32(uint256(21));
        address key = vm.addr(orgKeys[0]);
        id = ledger.registerEvent(address(this), key, 10, manifest, end);
        _track(id, 10, end, address(this), manifest, key, false);
    }

    /// A ticket the note can deliver now: sold with receipts (or given a
    /// corrected buyer), its event ended and not cancelled, not held, its key
    /// one the handler holds. The pick if it is one, else one sold on an event
    /// ending now, in this same call (the clock moves one second).
    function _deliverable(uint256 pick) internal returns (bytes32 id, uint256 slot, bool ok) {
        uint256 n = noteSlotEvent.length;
        if (n > 0) {
            uint256 i = bound(pick, 0, n - 1);
            id = noteSlotEvent[i];
            slot = noteSlotIndex[i];
            (uint64 endTs, bool cancelled) = ledger.getEventStatus(id);
            address owner = seenSlotOwner[id][slot];
            if (
                !cancelled && block.timestamp >= endTs && !seenMoved[id][slot] && keyOf[owner] != 0
                    && owner != noteHolder[id][slot]
            ) return (id, slot, true);
        }
        if (bearerMintsSeenDisabled) return (id, slot, false);
        id = _registerEnding();
        (slot, ok) = _mintWithReceipts(id, 1 + pick % 3, pick);
        if (ok) vm.warp(block.timestamp + 1);
    }

    /// What the note for `slot` carries: the batch's leaves, or none when the
    /// slot has its own (a corrected buyer's).
    function _noteLeaves(bytes32 id, uint256 slot) internal view returns (bytes32[] memory) {
        if (seenLeaf[id][slot] != bytes32(0)) return new bytes32[](0);
        return noteLeaves[id][noteFirst[id][slot] - 1];
    }

    /// The last note that landed, kept to submit again.
    struct SpentNote {
        bytes32 eventId;
        uint256 slot;
        address to;
        bytes   sig;
    }

    SpentNote internal lastNote;
    bool internal hasNote;

    /// The note: a card ticket sold with receipts, handed to its buyer after
    /// the event on its one-off key's signature, by any submitter.
    function handover(uint256 pick, address submitter) external {
        (bytes32 id, uint256 slot, bool ok) = _deliverable(pick);
        if (!ok) return;
        _deliver(id, slot, submitter);
    }

    /// A card ticket minted straight onto its buyer's holder key takes its
    /// note in place: same owner, now held, counters moved (audit 1286 L-2).
    /// The invariants check `held` against the notes and `slotEpochs` against
    /// the moves, so a slot left locked, or a phantom move, shows there.
    function handoverInPlace(uint256 seed, address submitter) external {
        if (bearerMintsSeenDisabled) return;
        bytes32 id = _registerEnding();
        address holder = vm.addr(actorKeys[seed % actorKeys.length]);
        address answer = address(uint160(uint256(keccak256(abi.encode("in-place-answer", id, seed)))));
        bytes32 nk = keccak256(abi.encode("in-place-nk", id, seed));
        bytes32 leaf = keccak256(abi.encode(LEAF_TAG, holder, answer, nk));
        bytes32 root = keccak256(abi.encodePacked(leaf));
        address[] memory owners = new address[](1);
        owners[0] = holder;
        uint256 s;
        try ledger.batchClaimBearer(id, owners, bytes32(uint256(23)), root) returns (uint256 f) {
            s = f;
        } catch {
            return;
        }
        noteRoot[id][s] = root;
        _recordBearer(id, s, holder);
        noteHolder[id][s] = holder;
        noteAnswer[id][s] = answer;
        noteNk[id][s] = nk;
        noteFirst[id][s] = s + 1;
        noteLeaves[id][s].push(leaf);
        vm.warp(block.timestamp + 1);
        if (_deliver(id, s, submitter)) inPlaceNotes++;
    }

    function _deliver(bytes32 id, uint256 slot, address submitter) internal returns (bool) {
        address to = noteHolder[id][slot];
        bytes memory sig = _sign(keyOf[seenSlotOwner[id][slot]], ledger.handoverSlotDigest(id, slot, to));
        bytes32[] memory leaves = _noteLeaves(id, slot);
        // A note may land only on an ended, uncancelled event, on a slot not held.
        bool forbidden = _open(id) || seenMoved[id][slot] || _cancelled(id);
        vm.prank(submitter == address(0) ? address(0xCAFE) : submitter);
        try ledger.handoverSlotWithSignature(id, slot, to, noteAnswer[id][slot], noteNk[id][slot], leaves, sig) {
            if (forbidden) noteRuleBroken = true;
            _noteLanded(id, slot, to, sig);
            return true;
        } catch {
            return false;
        }
    }

    function _cancelled(bytes32 id) internal view returns (bool cancelled) {
        (, cancelled) = ledger.getEventStatus(id);
    }

    function _noteLanded(bytes32 id, uint256 slot, address to, bytes memory sig) internal {
        seenSlotOwner[id][slot] = to;
        seenOwnerChanges[id][slot]++;
        seenMoved[id][slot] = true;
        seenHandedOver[id][slot] = true;
        notesMade++;
        lastNote = SpentNote({eventId: id, slot: slot, to: to, sig: sig});
        hasNote = true;
        // The buyer's key holds it now: the transfer actions may move it.
        actorSlotEvent.push(id);
        actorSlotIndex.push(slot);
    }

    /// A note the rules refuse, each road with one thing wrong: before the
    /// end, to a holder the fingerprint does not name, signed by a key that
    /// does not hold the slot, with a tampered receipt, on a sale without
    /// receipts, or used a second time. Must always revert.
    function handoverUnauthorised(uint256 pick, uint256 road, address submitter) external {
        uint256 r = road % 6;
        if (r == 5) {
            _replayNote(pick, submitter);
            return;
        }
        if (r == 4) {
            _noteWithoutReceipts(pick, submitter);
            return;
        }
        bytes32 id;
        uint256 slot;
        bool ok;
        if (r == 0) {
            if (bearerMintsSeenDisabled || eventIds.length == 0) return;
            id = _openGaEvent(pick);
            (slot, ok) = _mintWithReceipts(id, 1, pick);
        } else {
            (id, slot, ok) = _deliverable(pick);
        }
        if (!ok) return;
        _badNote(r, id, slot, submitter);
    }

    /// The note for `slot` with road `r`'s one thing wrong (none for road 0:
    /// the time is what is wrong there).
    function _badNote(uint256 r, bytes32 id, uint256 slot, address submitter) internal {
        address to = noteHolder[id][slot];
        uint256 signer = keyOf[seenSlotOwner[id][slot]];
        address answer = noteAnswer[id][slot];
        bytes32[] memory leaves = _noteLeaves(id, slot);
        if (r == 1) {
            to = _otherActor(to, seenSlotOwner[id][slot]);
        } else if (r == 2) {
            signer = keyOf[to];
        } else if (r == 3) {
            // Another leaf changed (the root check), or the receipt's answer
            // key (the leaf check) when the slot has no siblings.
            if (leaves.length > 1) leaves[(slot - (noteFirst[id][slot] - 1) + 1) % leaves.length] = keccak256("tampered");
            else answer = address(0xA11);
        }
        bytes memory sig = _sign(signer, ledger.handoverSlotDigest(id, slot, to));
        unauthorisedNoteAttempts++;
        vm.prank(submitter == address(0) ? address(0xCAFE) : submitter);
        try ledger.handoverSlotWithSignature(id, slot, to, answer, noteNk[id][slot], leaves, sig) {
            noteRuleBroken = true;
        } catch {}
    }

    /// An actor key that is neither `a` nor `b`.
    function _otherActor(address a, address b) internal view returns (address other) {
        for (uint256 j; j < actorKeys.length; ++j) {
            other = vm.addr(actorKeys[j]);
            if (other != a && other != b) return other;
        }
    }

    /// A card ticket of a sale WITHOUT receipts (minted under a root no list
    /// hashes to), its event ended: its own key signs a note to an actor key,
    /// with a one-leaf list naming that key. Must revert.
    function _noteWithoutReceipts(uint256 pick, address submitter) internal {
        if (bearerMintsSeenDisabled) return;
        bytes32 id = _registerEnding();
        address owner = vm.addr(actorKeys[bound(pick, 0, actorKeys.length - 1)]);
        (uint256 slot, bool ok) = _mintBearerTo(id, owner);
        if (!ok) return;
        vm.warp(block.timestamp + 1);
        address to = vm.addr(actorKeys[(bound(pick, 0, actorKeys.length - 1) + 1) % actorKeys.length]);
        bytes32[] memory leaves = new bytes32[](1);
        leaves[0] = keccak256(abi.encode(LEAF_TAG, to, address(0xA11), bytes32(pick)));
        bytes memory sig = _sign(keyOf[owner], ledger.handoverSlotDigest(id, slot, to));
        unauthorisedNoteAttempts++;
        vm.prank(submitter == address(0) ? address(0xCAFE) : submitter);
        try ledger.handoverSlotWithSignature(id, slot, to, address(0xA11), bytes32(pick), leaves, sig) {
            noteRuleBroken = true;
        } catch {}
    }

    /// The last note that landed, submitted again. When none has, one is
    /// delivered in this same call first.
    function _replayNote(uint256 pick, address submitter) internal {
        if (!hasNote) {
            (bytes32 id, uint256 slot, bool ok) = _deliverable(pick);
            if (!ok || !_deliver(id, slot, submitter)) return;
        }
        SpentNote memory s = lastNote;
        bytes32[] memory leaves = _noteLeaves(s.eventId, s.slot);
        unauthorisedNoteAttempts++;
        vm.prank(submitter == address(0) ? address(0xCAFE) : submitter);
        try ledger.handoverSlotWithSignature(
            s.eventId, s.slot, s.to, noteAnswer[s.eventId][s.slot], noteNk[s.eventId][s.slot], leaves, s.sig
        ) {
            noteRuleBroken = true;
        } catch {}
    }

    /// A supply the event can take now, or 0 if none differs from the current.
    function _nextSupply(bytes32 id, uint256 supplySeed) internal view returns (uint64 supply) {
        (uint64 current, uint64 minted, , ) = ledger.getEvent(id);
        uint64 floor = minted == 0 ? 1 : minted;
        uint64 ceiling = stamped[id].registeredSupply;
        // forge-lint: disable-next-line(unsafe-typecast)
        supply = uint64(bound(supplySeed, floor, ceiling));
        if (supply == current) {
            if (current < ceiling) supply = current + 1;
            else if (current > floor) supply = current - 1;
            else return 0;
        }
    }

    /// On the organiser's authority, by one of its three roads picked by
    /// `road`: its account sending the call, its key sending it, or its key's
    /// signature handed in by any submitter.
    function setSupply(uint256 eventIndex, uint256 supplySeed, uint256 road, address submitter) external {
        if (eventIds.length == 0) return;
        bytes32 id = _openEvent(eventIndex);
        uint64 supply = _nextSupply(id, supplySeed);
        if (supply == 0) return;
        uint256 r = road % 3;
        bool landed;
        if (r == 2) {
            uint256 issued = block.timestamp;
            uint256 deadline = block.timestamp + 1 hours;
            bytes memory sig =
                _sign(keyOf[expectedKey[id]], ledger.setSupplyDigest(id, supply, issued, deadline));
            if (submitter == address(0)) submitter = address(0xCAFE);
            vm.prank(submitter);
            try ledger.setSupplyWithSignature(id, supply, issued, deadline, sig) {
                landed = true;
                signedTermsMade++;
                lastSpentTerms =
                    SpentTerms({eventId: id, supply: supply, issuedAt: issued, deadline: deadline, sig: sig});
                hasSpentTerms = true;
            } catch {}
        } else {
            vm.prank(r == 0 ? stamped[id].organiser : expectedKey[id]);
            try ledger.setSupply(id, supply) {
                landed = true;
                if (r == 1) directKeyTermsMade++;
            } catch {}
        }
        if (landed) {
            stamped[id].totalSupply = supply;
            supplySets++;
        }
    }

    /// As `setSupply`: the account or the key directly, or the key's signature.
    function extendSalesEnd(uint256 eventIndex, uint256 offset, uint256 road, address submitter) external {
        if (eventIds.length == 0) return;
        bytes32 id = _openEvent(eventIndex);
        // `_openEvent` returns an event whose cutoff is still ahead.
        (uint64 endTs, ) = ledger.getEventStatus(id);
        uint256 limit = block.timestamp + ledger.MAX_SALES_EXTENSION();
        if (limit <= endTs) return;
        // forge-lint: disable-next-line(unsafe-typecast)
        uint64 newEnd = uint64(endTs + bound(offset, 1, limit - endTs));
        uint256 r = road % 3;
        bool landed;
        if (r == 2) {
            uint256 issued = block.timestamp;
            uint256 deadline = block.timestamp + 1 hours;
            bytes memory sig =
                _sign(keyOf[expectedKey[id]], ledger.extendSalesEndDigest(id, newEnd, issued, deadline));
            if (submitter == address(0)) submitter = address(0xCAFE);
            vm.prank(submitter);
            try ledger.extendSalesEndWithSignature(id, newEnd, issued, deadline, sig) {
                landed = true;
                signedTermsMade++;
            } catch {}
        } else {
            vm.prank(r == 0 ? stamped[id].organiser : expectedKey[id]);
            try ledger.extendSalesEnd(id, newEnd) {
                landed = true;
                if (r == 1) directKeyTermsMade++;
            } catch {}
        }
        if (landed) {
            if (newEnd <= stamped[id].eventEndTs) cutoffMovedEarlier = true;
            stamped[id].eventEndTs = newEnd;
            cutoffExtensions++;
        }
    }

    /// Terms attempted WITHOUT the organiser's authority: a stranger or a
    /// sponsor sending it, a signature from a key that is not the event's, or
    /// a signature from a key it rotated away from. Must always revert.
    function termsUnauthorised(uint256 eventIndex, uint256 supplySeed, uint256 road, address caller) external {
        if (eventIds.length == 0) return;
        bytes32 id = _openEvent(eventIndex);
        uint64 supply = _nextSupply(id, supplySeed);
        if (supply == 0) return;
        uint256 r = road % 3;
        if (r == 0) {
            if (caller == stamped[id].organiser || caller == expectedKey[id]) caller = address(0xBAD);
            unauthorisedTermsAttempts++;
            vm.prank(caller);
            try ledger.setSupply(id, supply) {
                unauthorisedTermsLanded = true;
            } catch {}
            // The handler is a sponsor: being one is no authority either.
            if (stamped[id].organiser != address(this)) {
                unauthorisedTermsAttempts++;
                try ledger.cancelEvent(id) {
                    unauthorisedTermsLanded = true;
                } catch {}
            }
        } else {
            // An actor key: never an organiser key here.
            uint256 wrong = actorKeys[bound(supplySeed, 0, actorKeys.length - 1)];
            unauthorisedTermsAttempts++;
            uint256 issued = block.timestamp;
            uint256 deadline = block.timestamp + 1 hours;
            bytes memory sig = _sign(wrong, ledger.setSupplyDigest(id, supply, issued, deadline));
            vm.prank(caller == address(0) ? address(0xCAFE) : caller);
            try ledger.setSupplyWithSignature(id, supply, issued, deadline, sig) {
                unauthorisedTermsLanded = true;
            } catch {}
        }
    }

    /// A signature from a key the event's key was rotated away from: from a
    /// rotated event still open, else one rotated in this same call. Must
    /// always revert.
    function termsByRetiredKey(uint256 pick, uint256 supplySeed, address submitter) external {
        bytes32 id;
        bool found;
        if (rotatedEvents.length > 0) {
            id = rotatedEvents[bound(pick, 0, rotatedEvents.length - 1)];
            (uint64 endTs, bool cancelled) = ledger.getEventStatus(id);
            found = !cancelled && block.timestamp < endTs && vm.addr(retiredKey[id]) != expectedKey[id]
                && _nextSupply(id, supplySeed) != 0;
        }
        if (!found) {
            id = _registerFresh(address(this));
            if (!_moveAccountKey(address(this), _freshKey())) return;
        }
        uint64 supply = _nextSupply(id, supplySeed);
        uint256 issued = block.timestamp;
        uint256 deadline = block.timestamp + 1 hours;
        bytes memory sig = _sign(retiredKey[id], ledger.setSupplyDigest(id, supply, issued, deadline));
        retiredKeyAttempts++;
        vm.prank(submitter == address(0) ? address(0xCAFE) : submitter);
        try ledger.setSupplyWithSignature(id, supply, issued, deadline, sig) {
            unauthorisedTermsLanded = true;
        } catch {}
    }

    /// Hand in again the last signed `setSupply`. Its nonce is consumed, so it
    /// must never land twice, even once the supply is back where it signed for.
    function replaySpentTerms(address submitter) external {
        SpentTerms memory s = lastSpentTerms;
        bool live;
        if (hasSpentTerms) {
            (uint64 endTs, bool cancelled) = ledger.getEventStatus(s.eventId);
            live = block.timestamp <= s.deadline && !cancelled && block.timestamp < endTs;
        }
        // No live spent signature: spend one in this same call.
        if (!live) {
            bytes32 fresh = _registerFresh(address(this));
            uint64 target = _nextSupply(fresh, 50);
            uint256 issued = block.timestamp;
            uint256 deadline = block.timestamp + 1 hours;
            bytes memory sig =
                _sign(keyOf[expectedKey[fresh]], ledger.setSupplyDigest(fresh, target, issued, deadline));
            try ledger.setSupplyWithSignature(fresh, target, issued, deadline, sig) {
                stamped[fresh].totalSupply = target;
                supplySets++;
                signedTermsMade++;
            } catch {
                return;
            }
            s = SpentTerms({eventId: fresh, supply: target, issuedAt: issued, deadline: deadline, sig: sig});
            lastSpentTerms = s;
            hasSpentTerms = true;
        }
        (uint64 current, , , ) = ledger.getEvent(s.eventId);
        // Restore a different supply first, so a refusal can only be the nonce.
        if (current == s.supply) {
            uint64 other = _nextSupply(s.eventId, uint256(s.supply) + 1);
            if (other == 0) return;
            vm.prank(stamped[s.eventId].organiser);
            try ledger.setSupply(s.eventId, other) {
                stamped[s.eventId].totalSupply = other;
                supplySets++;
            } catch {
                return;
            }
        }
        termsReplayAttempts++;
        vm.prank(submitter == address(0) ? address(0xCAFE) : submitter);
        try ledger.setSupplyWithSignature(s.eventId, s.supply, s.issuedAt, s.deadline, s.sig) {
            unauthorisedTermsLanded = true;
        } catch {}
    }

    /// A signature the event's key made BEFORE its account moved the key away
    /// and back. Back is to the event's REGISTRATION key, on a fresh account
    /// with no key yet: the one return the ledger allows (audit 1286 L-4's
    /// documented gap; an account key's return is refused, `returnToUsedKey`).
    /// The key matches again, so only the account's epoch in `termsNonces`
    /// refuses it. Must always revert.
    function replayAcrossKeyMove(uint256 supplySeed, address submitter) external {
        address account = address(uint160(0xACC0000 + ++nextFreshAccount));
        bytes32 id = _registerFresh(account);
        address current = expectedKey[id];
        uint64 supply = _nextSupply(id, supplySeed);
        if (supply == 0) return;
        uint256 issued = block.timestamp;
        uint256 deadline = block.timestamp + 1 hours;
        bytes memory sig = _sign(keyOf[current], ledger.setSupplyDigest(id, supply, issued, deadline));
        if (!_moveAccountKey(account, _freshKey())) return;
        if (!_moveAccountKey(account, current)) return;
        preMoveReplayAttempts++;
        vm.prank(submitter == address(0) ? address(0xCAFE) : submitter);
        try ledger.setSupplyWithSignature(id, supply, issued, deadline, sig) {
            unauthorisedTermsLanded = true;
        } catch {}
    }

    /// A retried rotation: the organiser's account names the account key it
    /// already has. Nothing may move and no epoch may be spent (the ghosts
    /// treat it as a no-op, so the terms invariant catches either). Sets a
    /// key first if the account has none, so the repeat always happens.
    function repeatAccountKey(uint256 keySeed) external {
        address current = accountKeyGhost[address(this)];
        if (current == address(0)) {
            current = vm.addr(orgKeys[bound(keySeed, 0, orgKeys.length - 1)]);
            if (!_moveAccountKey(address(this), current)) return;
        }
        accountKeyRepeats++;
        _moveAccountKey(address(this), current);
    }

    /// A key never used before, whose private key the handler holds.
    function _freshKey() internal returns (address a) {
        uint256 k = nextFreshKey++;
        a = vm.addr(k);
        keyOf[a] = k;
    }

    /// The organiser's account moves its account key: every event it
    /// organises follows. The key each event leaves is kept, to prove it
    /// loses every power. Mostly a fresh key; one call in four one of the
    /// registration keys, which lands only if the account never set it.
    function rotateKey(uint256 eventIndex, uint256 keySeed) external {
        if (eventIds.length == 0) return;
        bytes32 id = eventIds[bound(eventIndex, 0, eventIds.length - 1)];
        address next = keySeed % 4 == 0 ? vm.addr(orgKeys[(keySeed >> 2) % orgKeys.length]) : _freshKey();
        _moveAccountKey(stamped[id].organiser, next);
    }

    /// The account names a key it moved away from: the ledger must refuse it
    /// (audit 1286 L-4), however long ago. Moves twice first when the account
    /// has no earlier key to name.
    function returnToUsedKey(uint256 orgSeed, uint256 pick) external {
        address org = orgSeed & 1 == 0 ? address(this) : ORGANISER_B;
        // Alternate the two roads, the first call of every sequence through
        // the account itself, so coverage never rests on what the fuzzer picks.
        if (returnToUsedKeyCalls++ % 2 == 0) {
            _retireToSelfThenReturn(org);
            return;
        }
        if (usedKeysOf[org].length < 2) {
            if (!_moveAccountKey(org, _freshKey())) return;
            if (!_moveAccountKey(org, _freshKey())) return;
        }
        address[] storage used = usedKeysOf[org];
        uint256 i = bound(pick, 0, used.length - 1);
        if (used[i] == accountKeyGhost[org]) i = (i + 1) % used.length;
        usedKeyReturnAttempts++;
        _moveAccountKey(org, used[i]);
    }

    /// Retire the key to the account itself, then try the key just left: it
    /// must be refused (audit 1286 L-4: the account's address is exempt, the
    /// key it left is not). The account ends on a fresh key in the same call,
    /// so no other action meets an event whose key is the account itself.
    function _retireToSelfThenReturn(address org) internal {
        address left = accountKeyGhost[org];
        if (left == address(0) || left == org) {
            left = _freshKey();
            if (!_moveAccountKey(org, left)) return;
        }
        if (!_moveAccountKey(org, org)) return;
        usedKeyReturnAttempts++;
        selfRetireReturns++;
        _moveAccountKey(org, left);
        _moveAccountKey(org, _freshKey());
    }

    /// `organiser` sets its account key to `next`; on success every event it
    /// organises now expects `next`, and each one that had another key keeps
    /// that key as retired. A repeat of the current account key moves nothing.
    function _moveAccountKey(address organiser, address next) internal returns (bool moved) {
        address current = accountKeyGhost[organiser];
        // A key the account set before must be refused, unless it is the
        // current one (a no-op) or the account itself (exempt).
        bool mustRefuse = next != current && next != organiser && usedKeyGhost[organiser][next];
        vm.prank(organiser);
        try ledger.setAccountKey(next) {
            moved = true;
        } catch {
            // Zero and the ledger are never named here: the only refusal left
            // is a recorded key.
            if (!mustRefuse) keyMoveRefusedWrongly = true;
            return false;
        }
        if (mustRefuse) usedKeyCameBack = true;
        if (next != organiser && !usedKeyGhost[organiser][next]) {
            usedKeyGhost[organiser][next] = true;
            usedKeysOf[organiser].push(next);
        }
        if (current == next) return true;
        accountKeyGhost[organiser] = next;
        accountEpochGhost[organiser]++;
        keyRotations++;
        uint256 n = eventIds.length;
        for (uint256 i; i < n; ++i) {
            bytes32 e = eventIds[i];
            if (stamped[e].organiser != organiser) continue;
            address was = expectedKey[e];
            expectedKey[e] = next;
            if (was == next) continue;
            // The account's own address has no key to sign with: the last
            // real key it left stays the one `termsByRetiredKey` tries.
            if (keyOf[was] != 0) retiredKey[e] = keyOf[was];
            (uint64 endTs, bool cancelled) = ledger.getEventStatus(e);
            if (!cancelled && block.timestamp < endTs) rotatedEvents.push(e);
        }
    }

    /// An account key set by anyone but the event's organiser account: the
    /// key itself, a stranger, the handler for an event it does not
    /// organise. It sets only the caller's OWN account key: this event's key
    /// must not move.
    function rotateKeyUnauthorised(uint256 eventIndex, address caller) external {
        if (eventIds.length == 0) return;
        bytes32 id = eventIds[bound(eventIndex, 0, eventIds.length - 1)];
        // Never an organiser the handler tracks (the fixed two, or a fresh
        // account `replayAcrossKeyMove` registered): setting its own key would
        // be a real, allowed move of its own events.
        if (isTrackedOrganiser[caller] || caller == address(this)) {
            caller = expectedKey[id];
        }
        if (caller == address(0)) caller = address(0xCAFE);
        outsiderKeyMoveAttempts++;
        vm.prank(caller);
        try ledger.setAccountKey(address(0xF00D)) {} catch {}
        if (ledger.getOrganiserKey(id) != expectedKey[id]) keyMovedByOutsider = true;
    }

    // ── seats ─────────────────────────────────────────────────────────────────

    /// A seated event still on sale: the picked one if so, else a fresh one.
    function _openSeated(uint256 pick) internal returns (bytes32 id) {
        uint256 n = seatedIds.length;
        if (n > 0) {
            id = seatedIds[bound(pick, 0, n - 1)];
            (uint64 endTs, bool cancelled) = ledger.getEventStatus(id);
            (uint64 supply, uint64 minted, , ) = ledger.getEvent(id);
            if (!cancelled && block.timestamp < endTs && minted < supply) return id;
        }
        id = _registerFreshSeated();
    }

    /// A free seat at or after `seed`, or `type(uint256).max` if all are held.
    /// Reads each bitmap word once: a seated event here has at most two.
    function _freeSeat(bytes32 id, uint256 seed) internal view returns (uint256) {
        uint256 total = stamped[id].registeredSupply;
        uint256[2] memory words = [ledger.seatWord(id, 0), total > 256 ? ledger.seatWord(id, 1) : 0];
        uint256 start = bound(seed, 0, total - 1);
        for (uint256 k; k < total; ++k) {
            uint256 s = (start + k) % total;
            if (words[s >> 8] & (uint256(1) << (s & 255)) == 0) return s;
        }
        return type(uint256).max;
    }

    /// Mint `n` seated slots into free seats, bearer or not, to `owner` or to
    /// an actor key (so `reseat` has holders that sign).
    function claimSeats(uint256 pick, uint256 n, uint256 seatSeed, uint256 actorSeed, bool bearer) external {
        bytes32 id = _openSeated(pick);
        (uint64 supply, uint64 minted, , ) = ledger.getEvent(id);
        uint256 count = bound(n, 1, 5);
        if (minted + count > supply) count = supply - minted;
        if (count == 0) return;

        address[] memory owners = new address[](count);
        uint256[] memory seats = new uint256[](count);
        address owner = vm.addr(actorKeys[bound(actorSeed, 0, actorKeys.length - 1)]);
        uint256 seed = seatSeed;
        for (uint256 i; i < count; ++i) {
            owners[i] = owner;
            uint256 s = _freeSeat(id, seed);
            if (s == type(uint256).max) return;
            // Seats already chosen in this batch are not yet set on chain.
            for (uint256 j; j < i; ++j) if (seats[j] == s) s = _freeSeat(id, s + 1);
            if (s == type(uint256).max) return;
            seats[i] = s;
            seed = s + 7;
        }
        // A duplicate inside the batch the free-seat walk could not avoid is
        // left in: the mint must refuse it.
        bool landed;
        uint256 first;
        if (bearer && !bearerMintsSeenDisabled) {
            try ledger.batchClaimSeatsBearer(id, owners, seats, bytes32(uint256(12)), ROOT) returns (uint256 f) {
                landed = true;
                first = f;
            } catch {}
        } else {
            bearer = false;
            try ledger.batchClaimSeats(id, owners, seats, bytes32(uint256(13)), ROOT) returns (uint256 f) {
                landed = true;
                first = f;
            } catch {}
        }
        if (!landed) return;
        for (uint256 i; i < count; ++i) {
            uint256 slot = first + i;
            if (bearer) _recordBearer(id, slot, owner);
            else _recordSlot(id, slot, owner);
            seenSeat[id][slot] = seats[i] + 1;
            actorSeatEvent.push(id);
            actorSeatSlot.push(slot);
        }
        seatMints++;
    }

    /// Every general-admission mint path on an open seated event. Must always
    /// revert: a seated event never has a seatless ticket.
    function gaMintOnSeated(uint256 pick, uint256 road) external {
        bytes32 id = _openSeated(pick);
        address[] memory one = new address[](1);
        one[0] = address(0x3);
        kindMismatchAttempts++;
        uint256 r = road % 3;
        if (r == 0) {
            try ledger.claimFor(id, address(0x3), bytes32(uint256(18)), ROOT) {
                seatRuleBroken = true;
            } catch {}
        } else if (r == 1) {
            try ledger.batchClaimFor(id, one, bytes32(uint256(18)), ROOT) {
                seatRuleBroken = true;
            } catch {}
        } else {
            try ledger.batchClaimBearer(id, one, bytes32(uint256(18)), ROOT) {
                seatRuleBroken = true;
            } catch {}
        }
    }

    /// A seat mint into a seat a ticket already holds. Must always revert.
    function claimTakenSeat(uint256 pick) external {
        bytes32 id;
        uint256 held;
        bool usable;
        if (actorSeatEvent.length > 0) {
            uint256 i = bound(pick, 0, actorSeatEvent.length - 1);
            id = actorSeatEvent[i];
            held = seenSeat[id][actorSeatSlot[i]];
            (uint64 endTs, bool cancelled) = ledger.getEventStatus(id);
            (uint64 supply, uint64 minted, , ) = ledger.getEvent(id);
            usable = held != 0 && !cancelled && block.timestamp < endTs && minted < supply;
        }
        address[] memory owners = new address[](1);
        owners[0] = address(0x3);
        uint256[] memory seats = new uint256[](1);
        // No usable held seat: take one in this same call.
        if (!usable) {
            id = _openSeated(pick);
            uint256 seat = _freeSeat(id, pick);
            if (seat == type(uint256).max) return;
            seats[0] = seat;
            try ledger.batchClaimSeats(id, owners, seats, bytes32(uint256(17)), ROOT) returns (uint256 f) {
                _recordSlot(id, f, address(0x3));
                seenSeat[id][f] = seat + 1;
            } catch {
                return;
            }
            (uint64 supply2, uint64 minted2, , ) = ledger.getEvent(id);
            if (minted2 >= supply2) return;
            held = seat + 1;
        }
        seats[0] = held - 1;
        takenSeatAttempts++;
        try ledger.batchClaimSeats(id, owners, seats, bytes32(uint256(14)), ROOT) {
            seatRuleBroken = true;
        } catch {}
    }

    /// Move a seated ticket on the organiser key's signature alone (a bearer
    /// one nobody has moved; otherwise it falls to the two-party road).
    /// One external entry per road, so each is picked on its own and neither
    /// witness hangs on a fuzzed bool (audit 1152 sign-off: a run that never
    /// drew `twoParty == true` missed `holderReseats`, about 1 suite in 12).
    function reseatBearerRoad(uint256 pick, uint256 seatSeed, address submitter) external {
        _reseatRoad(pick, seatSeed, false, submitter);
    }

    /// Move a seated ticket on the organiser key's AND its holder's signatures.
    function reseatTwoParty(uint256 pick, uint256 seatSeed, address submitter) external {
        _reseatRoad(pick, seatSeed, true, submitter);
    }

    /// Picks a free seat, or `NO_SEAT` now and then.
    function _reseatRoad(uint256 pick, uint256 seatSeed, bool twoParty, address submitter) internal {
        bytes32 id;
        uint256 slot;
        bool usable;
        if (actorSeatEvent.length > 0) {
            uint256 i = bound(pick, 0, actorSeatEvent.length - 1);
            id = actorSeatEvent[i];
            slot = actorSeatSlot[i];
            (uint64 endTs, bool cancelled) = ledger.getEventStatus(id);
            usable = !cancelled && block.timestamp < endTs && keyOf[seenSlotOwner[id][slot]] != 0;
            // The organiser's road takes an unheld card ticket; the holder's
            // takes anything else (the locked-key rule refuses it a card
            // ticket nobody has handed over: `lockedBearerMove`).
            bool lockedCard = seenBearer[id][slot] && !seenMoved[id][slot];
            usable = usable && (twoParty ? !lockedCard : lockedCard);
        }
        // An unusable pick gets a fresh seat minted in this same call, so the
        // move witnesses never starve (the #18 lesson).
        if (!usable) {
            if (!twoParty && bearerMintsSeenDisabled) return;
            id = _openSeated(pick);
            uint256 seat = _freeSeat(id, seatSeed + 1);
            if (seat == type(uint256).max) return;
            address[] memory one = new address[](1);
            one[0] = vm.addr(actorKeys[bound(pick, 0, actorKeys.length - 1)]);
            uint256[] memory seats = new uint256[](1);
            seats[0] = seat;
            if (twoParty) {
                try ledger.batchClaimSeats(id, one, seats, bytes32(uint256(15)), ROOT) returns (uint256 f) {
                    slot = f;
                } catch {
                    return;
                }
            } else {
                try ledger.batchClaimSeatsBearer(id, one, seats, bytes32(uint256(16)), ROOT) returns (uint256 f) {
                    slot = f;
                } catch {
                    return;
                }
            }
            if (twoParty) _recordSlot(id, slot, one[0]);
            else _recordBearer(id, slot, one[0]);
            seenSeat[id][slot] = seat + 1;
            actorSeatEvent.push(id);
            actorSeatSlot.push(slot);
        }

        uint256 toSeat = seatSeed % 9 == 0 ? ledger.NO_SEAT() : _freeSeat(id, seatSeed);
        if (toSeat == type(uint256).max) return;
        if (toSeat == ledger.NO_SEAT() && seenSeat[id][slot] == 0) return;
        if (submitter == address(0)) submitter = address(0xCAFE);
        uint256 issued = block.timestamp;
        uint256 deadline = block.timestamp + 1 hours;

        bool bearerPath = !twoParty && seenBearer[id][slot] && !seenMoved[id][slot] && !bearerMintsSeenDisabled;
        // Each road signed for any submitter, or sent by the organiser itself
        // (its account or, for the bearer move, its key): the direct forms.
        bool direct = (seatSeed / 9) % 2 == 1;
        bool landed;
        if (bearerPath) {
            if (direct) {
                vm.prank((seatSeed / 18) % 2 == 1 ? expectedKey[id] : stamped[id].organiser);
                try ledger.reseatBearer(id, slot, toSeat) {
                    landed = true;
                } catch {}
            } else {
                bytes memory bearerSig =
                    _sign(keyOf[expectedKey[id]], ledger.reseatBearerDigest(id, slot, toSeat, issued, deadline));
                vm.prank(submitter);
                try ledger.reseatBearerWithSignature(id, slot, toSeat, issued, deadline, bearerSig) {
                    landed = true;
                } catch {}
            }
            if (landed) bearerReseats++;
        } else {
            landed = _twoPartyReseat(id, slot, toSeat, direct, submitter);
            if (landed) {
                holderReseats++;
                seenMoved[id][slot] = true;
            }
        }
        if (landed) {
            if (direct) directReseats++;
            seenSeat[id][slot] = toSeat == ledger.NO_SEAT() ? 0 : toSeat + 1;
        }
    }

    function _twoPartyReseat(bytes32 id, uint256 slot, uint256 toSeat, bool direct, address submitter)
        internal
        returns (bool landed)
    {
        uint256 holderKey = keyOf[seenSlotOwner[id][slot]];
        if (holderKey == 0) return false; // moved to a key the handler does not hold
        uint256 deadline = block.timestamp + 1 hours;
        bytes32 digest = ledger.reseatDigest(id, slot, toSeat, block.timestamp, deadline);
        bytes memory h = _sign(holderKey, digest);
        if (direct) {
            vm.prank(stamped[id].organiser);
            try ledger.reseat(id, slot, toSeat, block.timestamp, deadline, h) {
                landed = true;
            } catch {}
        } else {
            bytes memory orgSig = _sign(keyOf[expectedKey[id]], digest);
            vm.prank(submitter);
            try ledger.reseatWithSignature(id, slot, toSeat, block.timestamp, deadline, orgSig, h) {
                landed = true;
            } catch {}
        }
    }

    /// A seat move without the consent it needs: a bearer move signed by a
    /// key that is not the organiser's, a holder's signature alone (as both
    /// signatures), a held slot through `reseatBearer`, the organiser's half
    /// of a two-party consent handed to `reseatBearer` (audit 1152 L-1), or
    /// either direct form sent by someone who is not the organiser. Must
    /// always revert.
    function reseatUnauthorised(uint256 pick, uint256 seatSeed, uint256 road) external {
        if (actorSeatEvent.length == 0) return;
        uint256 i = bound(pick, 0, actorSeatEvent.length - 1);
        bytes32 id = actorSeatEvent[i];
        uint256 slot = actorSeatSlot[i];
        uint256 toSeat = _freeSeat(id, seatSeed);
        if (toSeat == type(uint256).max) return;
        uint256 issued = block.timestamp;
        uint256 deadline = block.timestamp + 1 hours;
        bytes32 twoPartyDigest = ledger.reseatDigest(id, slot, toSeat, issued, deadline);
        bytes32 bearerDigest = ledger.reseatBearerDigest(id, slot, toSeat, issued, deadline);
        uint256 r = road % 6;
        unauthorisedReseatAttempts++;
        if (r == 0) {
            bytes memory wrong = _sign(actorKeys[bound(seatSeed, 0, actorKeys.length - 1)], bearerDigest);
            try ledger.reseatBearerWithSignature(id, slot, toSeat, issued, deadline, wrong) {
                seatRuleBroken = true;
            } catch {}
        } else if (r == 1) {
            uint256 holderKey = keyOf[seenSlotOwner[id][slot]];
            if (holderKey == 0 || vm.addr(holderKey) == expectedKey[id]) return;
            bytes memory h = _sign(holderKey, twoPartyDigest);
            try ledger.reseatWithSignature(id, slot, toSeat, issued, deadline, h, h) {
                seatRuleBroken = true;
            } catch {}
        } else if (r == 2) {
            if (!seenMoved[id][slot]) return;
            bytes memory orgSig = _sign(keyOf[expectedKey[id]], bearerDigest);
            try ledger.reseatBearerWithSignature(id, slot, toSeat, issued, deadline, orgSig) {
                seatRuleBroken = true;
            } catch {}
        } else if (r == 3) {
            bytes memory twoPartyHalf = _sign(keyOf[expectedKey[id]], twoPartyDigest);
            try ledger.reseatBearerWithSignature(id, slot, toSeat, issued, deadline, twoPartyHalf) {
                seatRuleBroken = true;
            } catch {}
        } else {
            // A direct form from a stranger: the handler is a sponsor, and the
            // organiser of some events, so it never sends these itself.
            address stranger = address(uint160(seatSeed));
            if (stranger == stamped[id].organiser || stranger == expectedKey[id]) stranger = address(0xBAD);
            if (r == 4) {
                vm.prank(stranger);
                try ledger.reseatBearer(id, slot, toSeat) {
                    seatRuleBroken = true;
                } catch {}
            } else {
                uint256 holderKey = keyOf[seenSlotOwner[id][slot]];
                if (holderKey == 0) return;
                bytes memory h = _sign(holderKey, twoPartyDigest);
                vm.prank(stranger);
                try ledger.reseat(id, slot, toSeat, issued, deadline, h) {
                    seatRuleBroken = true;
                } catch {}
            }
        }
    }

    /// Always refused: a supply above the registered one.
    function setSupplyAboveRegistered(uint256 eventIndex, uint256 overSeed) external {
        if (eventIds.length == 0) return;
        bytes32 id = _openEvent(eventIndex);
        // forge-lint: disable-next-line(unsafe-typecast)
        uint64 supply = stamped[id].registeredSupply + uint64(bound(overSeed, 1, 1000));
        aboveRegisteredAttempts++;
        vm.prank(stamped[id].organiser);
        try ledger.setSupply(id, supply) {
            supplyAboveRegisteredLanded = true;
        } catch {}
    }

    /// Always refused: a cutoff more than `MAX_SALES_EXTENSION` past now.
    function extendSalesEndTooFar(uint256 eventIndex, uint256 overSeed) external {
        if (eventIds.length == 0) return;
        bytes32 id = _openEvent(eventIndex);
        // forge-lint: disable-next-line(unsafe-typecast)
        uint64 newEnd = uint64(block.timestamp + ledger.MAX_SALES_EXTENSION() + bound(overSeed, 1, 365 days));
        tooFarAttempts++;
        vm.prank(stamped[id].organiser);
        try ledger.extendSalesEnd(id, newEnd) {
            cutoffTooFarLanded = true;
        } catch {}
    }

    /// Always refused: moving a cutoff that has passed. Uses an event the
    /// campaign closed if there is one, else closes a fresh one, so the
    /// witness never starves.
    function extendLapsedEvent(uint256 eventIndex, uint256 offset) external {
        if (eventIds.length == 0) return;
        uint256 n = eventIds.length;
        uint256 start = bound(eventIndex, 0, n - 1);
        bytes32 id;
        bool found;
        for (uint256 k; k < n; ++k) {
            bytes32 candidate = eventIds[(start + k) % n];
            (uint64 endTs, bool cancelled) = ledger.getEventStatus(candidate);
            if (!cancelled && block.timestamp >= endTs) {
                id = candidate;
                found = true;
                break;
            }
        }
        if (!found) {
            // forge-lint: disable-next-line(unsafe-typecast)
            uint64 end = uint64(block.timestamp + 1);
            bytes32 manifest = bytes32(uint256(8));
            address key = vm.addr(orgKeys[0]);
            id = ledger.registerEvent(address(this), key, 10, manifest, end);
            _track(id, 10, end, address(this), manifest, key, false);
            vm.warp(end);
        }
        // forge-lint: disable-next-line(unsafe-typecast)
        uint64 newEnd = uint64(block.timestamp + bound(offset, 1, 365 days));
        lapsedExtendAttempts++;
        vm.prank(stamped[id].organiser);
        try ledger.extendSalesEnd(id, newEnd) {
            lapsedCutoffExtended = true;
        } catch {}
    }

    /// The off switch. Held back until every witness that needs a fresh card
    /// ticket has landed (each replacement road, a bearer seat move, a note,
    /// the refusals), or most campaigns would switch it off before exercising
    /// them. Notes, and the refusals that need no fresh ticket, carry on after.
    function disableBearerMints() external {
        if (bearerMintsSeenDisabled || bearerReseats == 0 || directReseats == 0) return;
        if (accountReplacements == 0 || keyReplacements == 0 || signedReplacements == 0) return;
        if (approvedReplacements == 0 || unauthorisedReplacementAttempts == 0) return;
        if (notesMade == 0 || unauthorisedNoteAttempts == 0 || lockedKeyAttempts == 0) return;
        if (inPlaceNotes == 0) return;
        vm.prank(ledgerOwner);
        ledger.disableBearerMints();
        bearerMintsSeenDisabled = true;
    }

    /// An event still on sale: the picked one if so, else a fresh one. Random
    /// cancels and warps close every event within a few dozen calls, and the
    /// version-2 coverage checks must not starve on that. A fresh event is
    /// registered exactly as `registerEvent` does, so it is tracked the same.
    function _openEvent(uint256 eventIndex) internal returns (bytes32 id) {
        id = eventIds[bound(eventIndex, 0, eventIds.length - 1)];
        (uint64 endTs, bool cancelled) = ledger.getEventStatus(id);
        (uint64 supply, uint64 minted, , ) = ledger.getEvent(id);
        if (!cancelled && block.timestamp < endTs && minted < supply) return id;
        id = _registerFresh(address(this));
    }

    /// As `_openEvent`, but general admission: the GA mint fallbacks below
    /// must not starve on a seated pick, which refuses them.
    function _openGaEvent(uint256 eventIndex) internal returns (bytes32 id) {
        id = _openEvent(eventIndex);
        if (seated[id]) id = _registerFresh(address(this));
    }

    function _recordBearer(bytes32 id, uint256 slot, address owner) internal {
        _recordSlot(id, slot, owner);
        seenBearer[id][slot] = true;
        bearerCountGhost[id]++;
        bearerSlotEvent.push(id);
        bearerSlotIndex.push(slot);
    }

    /// The organiser cancels; from the event's end it must be refused (audit
    /// 1286 I-3), so an ended event is beyond its organiser key. Every other
    /// call, the first of each sequence among them, is a late one (a counter,
    /// not a fuzzed pick): an ended live event, registered here if the pick is
    /// not one.
    function cancelEvent(uint256 eventIndex) external {
        if (eventIds.length == 0) return;
        bytes32 id = eventIds[bound(eventIndex, 0, eventIds.length - 1)];
        (uint64 endTs, bool cancelled) = ledger.getEventStatus(id);
        if (cancelCalls++ % 2 == 0 && (cancelled || block.timestamp < endTs)) {
            id = _registerEnding();
            vm.warp(block.timestamp + 1);
            (endTs, cancelled) = ledger.getEventStatus(id);
        }
        if (!cancelled && block.timestamp >= endTs) lateCancelAttempts++;

        vm.prank(stamped[id].organiser);
        try ledger.cancelEvent(id) {
            stamped[id].seenCancelled = true;
            if (block.timestamp >= endTs) organiserCancelAfterEnd = true;
        } catch {}
    }

    function warp(uint256 secondsForward) external {
        vm.warp(block.timestamp + bound(secondsForward, 1, 30 days));
    }

    /// A claimed slot to move: the pick if it is one, else one minted on an
    /// open event in the same call, so the transfer witnesses never starve as
    /// the action list grows (#31). `type(uint256).max` if even the mint fails.
    function _claimedSlot(uint256 eventIndex, uint256 slotSeed) internal returns (bytes32 id, uint256 slot) {
        id = eventIds[bound(eventIndex, 0, eventIds.length - 1)];
        uint256 count = seenSlotCount[id];
        if (count > 0) {
            slot = bound(slotSeed, 0, count - 1);
            if (seenSlotOwner[id][slot] != address(0)) return (id, slot);
        }
        id = _openGaEvent(eventIndex);
        try ledger.claimFor(id, address(0x3), bytes32(uint256(10)), ROOT) returns (uint256 s) {
            _recordSlot(id, s, address(0x3));
            slot = s;
        } catch {
            slot = type(uint256).max;
        }
    }

    function _recordSlot(bytes32 id, uint256 slot, address owner) internal {
        seenSlotOwner[id][slot] = owner;
        uint256 c = seenSlotCount[id];
        if (slot + 1 > c) seenSlotCount[id] = slot + 1;
    }

    function _sign(uint256 key, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, digest);
        return abi.encodePacked(r, s, v);
    }
}

contract WoCoTicketLedgerInvariantTest is Test {
    WoCoTicketLedger internal ledger;
    LedgerHandler    internal handler;

    /// `_termsNonces`'s storage slot (WoCoTicketLedgerTermsVectors pins it too).
    uint256 internal constant TERMS_NONCES_SLOT = 13;

    // Each invariant runs 40 sequences of 800 calls (32,000 calls, as 64 x 500
    // did). `afterInvariant` checks EVERY sequence for each handler action's
    // count, and with 39 actions a 500-call sequence gave each about 13
    // calls: an action with a 1-in-4 early return starved its check in a CI
    // run (12-05), and one never called at all failed about once in every 25
    // CI runs. At 800 calls each of the 41 actions gets about 19.5, and both
    // odds fall below one in a million per CI run. A longer sequence costs more per call (every
    // check walks every event), so 40 x 800 takes about 1.5 times as long.

    address owner = address(0x1);

    function setUp() public {
        // Deploy with the handler as the initial authorised sponsor.
        ledger  = new WoCoTicketLedger(owner, address(0xDEAD), type(uint32).max);
        handler = new LedgerHandler(ledger, owner);

        vm.prank(owner);
        ledger.addSponsor(address(handler), type(uint32).max);

        // Seeded, so every version-2 action has an event to act on from the
        // first step rather than waiting for the fuzzer to register one.
        handler.registerEvent(50, bytes32(uint256(1)), 30 days);
        handler.registerEvent(200, bytes32(uint256(2)), 200 days);
        // One spent signature from the start, so `replaySpentSignature` always
        // has something to replay however the campaign then runs.
        handler.claimForActor(0, 0, bytes32(uint256(9)));
        handler.transferSlotSigned(0, 1, address(0xCAFE));

        targetContract(address(handler));
    }

    /// Never oversell: allocation never exceeds the event's supply, whoever
    /// moved it and however. A replacement mints nothing, so this covers it too.
    /// forge-config: default.invariant.runs = 40
    /// forge-config: default.invariant.depth = 800
    function invariant_NeverOversells() public view {
        uint256 n = handler.eventCount();
        for (uint256 i; i < n; ++i) {
            bytes32 id = handler.eventIds(i);
            (uint64 totalSupply, uint64 nextSlot, , ) = ledger.getEvent(id);
            assertLe(nextSlot, totalSupply, "nextSlot exceeded supply");
            assertLe(totalSupply, ledger.getRegisteredSupply(id), "supply above the registered supply");
        }
    }

    /// Terms change only as version 2 allows: supply only by `setSupply` and
    /// the cutoff only later by `extendSalesEnd` (the handler tracks both, on
    /// every road), organiser and manifest never, the organiser key only by
    /// the organiser's account, and none of it on anyone else's authority: a
    /// stranger, a sponsor that is not the organiser, a key not the event's, a
    /// key it rotated away from, or a spent signature.
    /// forge-config: default.invariant.runs = 40
    /// forge-config: default.invariant.depth = 800
    function invariant_TermsMoveOnlyAsAllowed() public view {
        assertFalse(handler.cutoffMovedEarlier(), "the sales cutoff moved earlier");
        assertFalse(handler.supplyAboveRegisteredLanded(), "supply was set above the registered supply");
        assertFalse(handler.cutoffTooFarLanded(), "a cutoff moved past MAX_SALES_EXTENSION");
        assertFalse(handler.lapsedCutoffExtended(), "a cutoff that had passed was moved");
        assertFalse(handler.unauthorisedTermsLanded(), "terms changed without the organiser's authority");
        assertFalse(handler.keyMovedByOutsider(), "someone but the organiser's account moved its key");
        assertFalse(handler.usedKeyCameBack(), "an account set a key it had moved away from");
        assertFalse(handler.keyMoveRefusedWrongly(), "a move to a key the account never set was refused");
        uint256 n = handler.eventCount();
        for (uint256 i; i < n; ++i) {
            bytes32 id = handler.eventIds(i);
            (uint64 sSupply, uint64 sEndTs, address sOrg, bytes32 sManifest, , uint64 sRegistered) =
                handler.stamped(id);
            assertEq(ledger.getRegisteredSupply(id), sRegistered, "registeredSupply changed after registration");

            (uint64 totalSupply, , address org, bytes32 manifest) = ledger.getEvent(id);
            (uint64 endTs, ) = ledger.getEventStatus(id);

            assertEq(totalSupply, sSupply,   "totalSupply moved other than by setSupply");
            assertEq(org,         sOrg,      "organiser changed after registration");
            assertEq(manifest,    sManifest, "manifestRef changed after registration");
            assertEq(endTs,       sEndTs,    "eventEndTs moved other than by extendSalesEnd");
            assertEq(ledger.getOrganiserKey(id), handler.expectedKey(id), "organiser key moved other than as allowed");
            assertEq(ledger.isSeated(id), handler.seated(id), "an event changed kind");
            // The nonce an organiser signature commits to is exactly the event's
            // own counter (storage slot 13, as the terms vectors pin it) plus
            // every key move of its account, as the handler counted them.
            uint256 own = uint256(vm.load(address(ledger), keccak256(abi.encode(id, TERMS_NONCES_SLOT))));
            assertEq(ledger.termsNonces(id), own + handler.accountEpochGhost(sOrg), "termsNonces is not counter plus epoch");
        }
        _checkAccountKey(address(handler));
        _checkAccountKey(handler.ORGANISER_B());
    }

    function _checkAccountKey(address organiser) internal view {
        (address key, uint64 epoch) = ledger.accountKey(organiser);
        assertEq(key, handler.accountKeyGhost(organiser), "an account key moved other than by its account");
        assertEq(epoch, handler.accountEpochGhost(organiser), "an account epoch moved other than by a real key move");
    }

    /// Seats: on a seated event every claimed slot holds exactly the seat the
    /// handler saw it take (or none, after a move to `NO_SEAT`), the bitmap
    /// holds exactly those seats, so no seat is held twice; a GA event holds
    /// no seat at all. No mint landed on a held seat or on the other kind of
    /// event, and no seat moved without the consent it needs.
    /// forge-config: default.invariant.runs = 40
    /// forge-config: default.invariant.depth = 800
    function invariant_SeatsAreHeldOnce() public view {
        assertFalse(handler.seatRuleBroken(), "a seat rule was broken");
        uint256 noSeat = ledger.NO_SEAT();
        uint256 n = handler.eventCount();
        for (uint256 i; i < n; ++i) {
            bytes32 id = handler.eventIds(i);
            if (!handler.seated(id)) {
                // A GA event's seat bitmap stays empty (its supply here is at most 500).
                assertEq(ledger.seatWord(id, 0) | ledger.seatWord(id, 1), 0, "a GA event holds a seat");
                continue;
            }
            (, uint64 minted, , ) = ledger.getEvent(id);
            uint256 held;
            for (uint256 s; s < minted; ++s) {
                uint256 seat = ledger.seatOf(id, s);
                uint256 seen = handler.seenSeat(id, s);
                assertEq(seat, seen == 0 ? noSeat : seen - 1, "a ticket's seat moved other than as allowed");
                if (seat == noSeat) continue;
                assertTrue(ledger.seatWord(id, seat >> 8) & (uint256(1) << (seat & 255)) != 0, "a held seat reads free");
                held++;
            }
            uint256 bits;
            uint256 words = (uint256(ledger.getRegisteredSupply(id)) + 255) >> 8;
            for (uint256 w; w < words; ++w) bits += _popcount(ledger.seatWord(id, w));
            assertEq(bits, held, "the seat bitmap is not exactly the seats tickets hold");
        }
    }

    function _popcount(uint256 x) internal pure returns (uint256 c) {
        while (x != 0) {
            x &= x - 1;
            ++c;
        }
    }

    /// Replacement reaches only what the rules allow, on the organiser's
    /// authority only: no non-bearer or held slot, nor anything after the off
    /// switch, the end or a cancel, was ever swapped or bearer-minted; no
    /// replacement minted a slot; the delegate's count is exactly what landed
    /// and within the ceiling; a retired delegate never landed one. The flags
    /// are what the handler saw: `bearer` exactly as minted, `held` exactly
    /// when a holder moved the slot or the note handed it over (never set by a
    /// replacement), and on a card ticket exactly when the note did: the
    /// locked-key rule. Every claimed slot carries a fingerprint, a sale with
    /// receipts exactly the root the handler computed, and every slot leaf is
    /// exactly the one its last corrected replacement set. `slotEpochs` is
    /// exactly the number of owner changes: a note dies on every one, and on
    /// nothing else.
    /// forge-config: default.invariant.runs = 40
    /// forge-config: default.invariant.depth = 800
    function invariant_ReplacementIsBounded() public view {
        assertFalse(handler.forbiddenReplacement(), "a replacement or bearer mint landed that the rules forbid");
        assertFalse(handler.replacementUsedASeat(), "a replacement minted a slot");
        assertFalse(handler.unauthorisedReplacementLanded(), "a replacement landed without the organiser's authority");
        address delegate = handler.DELEGATE();
        address retired = handler.RETIRED_DELEGATE();
        // No key is ever both sponsor and delegate (audit 1286 L-3).
        assertTrue(ledger.retiredDelegates(address(handler)), "a sponsor can act as a delegate");
        assertTrue(ledger.retiredDelegates(address(0xDEAD)), "the constructor's sponsor can act as a delegate");
        assertFalse(ledger.authorisedSponsors(delegate), "the delegate is a sponsor");
        uint256 n = handler.eventCount();
        for (uint256 i; i < n; ++i) {
            bytes32 id = handler.eventIds(i);
            // The ceiling's base is the CARD tickets minted, as the handler minted them.
            uint256 cards = handler.bearerCountGhost(id);
            assertEq(ledger.bearerMinted(id), cards, "bearerMinted is not the card tickets minted");
            uint256 ceiling = cards * ledger.REPLACE_CEILING_PERCENT() / 100;
            if (ceiling == 0) ceiling = 1;
            uint256 used = ledger.replacementsUsed(id, delegate);
            assertEq(used, handler.approvedUsed(id), "the delegate's count is not what landed");
            assertLe(used, ceiling, "the delegate passed the ceiling");
            assertEq(ledger.replacementsUsed(id, retired), 0, "a retired delegate replaced a ticket");
            _checkSlots(id);
        }
    }

    function _checkSlots(bytes32 id) internal view {
        uint256 count = handler.seenSlotCount(id);
        for (uint256 s; s < count; ++s) {
            if (ledger.slotOwner(id, s) == address(0)) continue;
            (bool bearer, bool held) = ledger.getSlotFlags(id, s);
            assertEq(bearer, handler.seenBearer(id, s), "a slot's bearer bit is not as minted");
            assertEq(held, handler.seenMoved(id, s), "held is not exactly 'a holder moved it or the note did'");
            if (bearer) assertEq(held, handler.seenHandedOver(id, s), "a card ticket is held other than by the note");
            // Fable condition 10: the owner never changes without the epoch a
            // note names, and a seat move never moves it.
            assertEq(ledger.slotEpochs(id, s), handler.seenOwnerChanges(id, s), "slotEpochs is not the count of owner changes and in-place notes");
            (uint64 first, bytes32 root, bytes32 leaf) = ledger.getSlotHolding(id, s);
            assertTrue(root != bytes32(0), "a claimed slot has no fingerprint");
            bytes32 computed = handler.noteRoot(id, first);
            if (computed != bytes32(0)) assertEq(root, computed, "a receipts batch carries another root");
            assertEq(leaf, handler.seenLeaf(id, s), "a slot leaf is not the one its replacement set");
        }
    }

    /// The card ticket's two rules: its own key never moves it before the
    /// note (no transfer, no holder half of a seat move), and the note lands
    /// only after the end, never on a cancelled event, never twice, and only to
    /// the holder the fingerprint names.
    /// forge-config: default.invariant.runs = 40
    /// forge-config: default.invariant.depth = 800
    function invariant_CardTicketsMoveOnlyByTheirRules() public view {
        assertFalse(handler.lockedKeyBroken(), "an unheld card ticket moved on its own key");
        assertFalse(handler.noteRuleBroken(), "a note landed that the rules refuse");
    }

    /// The off switch is one-way.
    /// forge-config: default.invariant.runs = 40
    /// forge-config: default.invariant.depth = 800
    function invariant_BearerOffSwitchIsOneWay() public view {
        if (handler.bearerMintsSeenDisabled()) {
            assertTrue(ledger.bearerMintsDisabled(), "bearer mints were switched back on");
        }
    }

    /// Cancellation is one-way. Payments reads this flag to open refunds, so a
    /// cancelled event must never silently revert to live.
    /// forge-config: default.invariant.runs = 40
    /// forge-config: default.invariant.depth = 800
    function invariant_CancellationIsOneWay() public view {
        assertFalse(handler.organiserCancelAfterEnd(), "an organiser cancelled an event that had ended");
        uint256 n = handler.eventCount();
        for (uint256 i; i < n; ++i) {
            bytes32 id = handler.eventIds(i);
            (, , , , bool seenCancelled, ) = handler.stamped(id);
            if (!seenCancelled) continue;
            (, bool cancelled) = ledger.getEventStatus(id);
            assertTrue(cancelled, "a cancelled event became live again");
        }
    }

    /// Coverage, not correctness — and it has to live here rather than in the
    /// invariant body, because an invariant is also evaluated at SETUP, when no
    /// handler call has run and every counter is legitimately zero.
    ///
    /// Without this, `invariant_SlotsAreOnlyMovedByTheirOwner` would pass
    /// trivially in any campaign that never managed a transfer: the handler
    /// early-returns on unusable input, so "no unauthorised move succeeded" is
    /// only evidence if unauthorised moves were actually attempted — on both
    /// paths, and as a replay.
    function afterInvariant() public view {
        assertGt(handler.transfersMade(), 0, "campaign never exercised transferSlot");
        assertGt(
            handler.unauthorisedAttempts(),
            0,
            "campaign never attempted an unauthorised move"
        );
        assertGt(handler.signedTransfersMade(), 0, "campaign never exercised transferSlotWithSignature");
        assertGt(
            handler.signedUnauthorisedAttempts(),
            0,
            "campaign never attempted a signature from a non-holder"
        );
        assertGt(handler.replayAttempts(), 0, "campaign never replayed a spent signature");
        assertGt(
            handler.nonceOnlyReplays(),
            0,
            "campaign never replayed a spent signature with only the nonce standing"
        );
        assertGt(handler.accountReplacements(), 0, "campaign never replaced from the organiser's account");
        assertGt(handler.keyReplacements(), 0, "campaign never replaced from the organiser key");
        assertGt(handler.signedReplacements(), 0, "campaign never landed a signed replacement");
        assertGt(handler.approvedReplacements(), 0, "campaign never landed a delegate's replacement");
        assertGt(handler.ineligibleReplacementAttempts(), 0, "campaign never attempted an ineligible replacement");
        assertGt(handler.unauthorisedReplacementAttempts(), 0, "campaign never tried a replacement without authority");
        assertGt(handler.notesMade(), 0, "campaign never delivered a note");
        assertGt(handler.unauthorisedNoteAttempts(), 0, "campaign never tried a note the rules refuse");
        assertGt(handler.lockedKeyAttempts(), 0, "campaign never tried to move a card ticket on its own key");
        assertGt(handler.directReseats(), 0, "campaign never landed a direct seat move");
        assertGt(handler.supplySets(), 0, "campaign never exercised setSupply");
        assertGt(handler.cutoffExtensions(), 0, "campaign never exercised extendSalesEnd");
        assertGt(handler.aboveRegisteredAttempts(), 0, "campaign never tried a supply above the registered one");
        assertGt(handler.tooFarAttempts(), 0, "campaign never tried a cutoff past MAX_SALES_EXTENSION");
        assertGt(handler.lapsedExtendAttempts(), 0, "campaign never tried to move a cutoff that had passed");
        assertGt(handler.signedTermsMade(), 0, "campaign never landed a signed terms action");
        assertGt(handler.directKeyTermsMade(), 0, "campaign never had the key send terms itself");
        assertGt(handler.keyRotations(), 0, "campaign never rotated an organiser key");
        assertGt(handler.unauthorisedTermsAttempts(), 0, "campaign never tried terms without authority");
        assertGt(handler.retiredKeyAttempts(), 0, "campaign never tried a rotated-away key");
        assertGt(handler.preMoveReplayAttempts(), 0, "campaign never replayed a signature across a key move and back");
        assertGt(handler.accountKeyRepeats(), 0, "campaign never retried an account key it already had");
        assertGt(handler.usedKeyReturnAttempts(), 0, "campaign never tried an account key it had moved away from");
        assertGt(handler.selfRetireReturns(), 0, "campaign never retired a key to the account and tried it again");
        assertGt(handler.lateCancelAttempts(), 0, "campaign never tried an organiser cancel after the end");
        assertGt(handler.inPlaceNotes(), 0, "campaign never landed a note in place");
        assertGt(handler.termsReplayAttempts(), 0, "campaign never replayed a spent terms signature");
        assertGt(handler.outsiderKeyMoveAttempts(), 0, "campaign never tried to move a key from outside");
        assertGt(handler.seatMints(), 0, "campaign never minted seats");
        assertGt(handler.takenSeatAttempts(), 0, "campaign never tried a held seat");
        assertGt(handler.bearerReseats(), 0, "campaign never landed reseatBearer");
        assertGt(handler.holderReseats(), 0, "campaign never landed a two-party reseat");
        assertGt(handler.unauthorisedReseatAttempts(), 0, "campaign never tried a seat move without consent");
        assertGt(handler.kindMismatchAttempts(), 0, "campaign never tried a GA mint on a seated event");
    }

    /// A slot's owner changes ONLY through a transfer its own owner authorised —
    /// by sending it, or by signing it — or through version 3's organiser
    /// replacement of an unheld card ticket (`invariant_ReplacementIsBounded`
    /// fences it) or the note (`invariant_CardTicketsMoveOnlyByTheirRules`).
    ///
    /// This used to read "once a slot has an owner, that owner never changes",
    /// and that literal form is no longer true — transfers exist so a ticket
    /// can change hands. The sentence overstated its own purpose. What the
    /// split protects (see the contract header) is that SPONSOR authority
    /// grants exactly one power: appending new slots, never touching existing
    /// ones. A transfer the holder authorises does not cross that boundary, and
    /// the handler holds strictly more power than a real payments contract, so
    /// if no sponsor/organiser/clock/submitter action rewrites a slot here,
    /// none can.
    ///
    /// The handler tracks ownership THROUGH both transfer paths, replacement
    /// and the note, so this still fails on any rewrite that came from none of
    /// them — which is the property that was actually load-bearing all along.
    /// forge-config: default.invariant.runs = 40
    /// forge-config: default.invariant.depth = 800
    function invariant_SlotsAreOnlyMovedByTheirOwner() public view {
        assertFalse(
            handler.unauthorisedTransferSucceeded(),
            "a slot was moved without its holder's authority"
        );
        uint256 n = handler.eventCount();
        for (uint256 i; i < n; ++i) {
            bytes32 id = handler.eventIds(i);
            uint256 count = handler.seenSlotCount(id);
            for (uint256 s; s < count; ++s) {
                address expected = handler.seenSlotOwner(id, s);
                if (expected == address(0)) continue;
                assertEq(ledger.slotOwner(id, s), expected, "an existing slot was rewritten");
            }
        }
    }
}
