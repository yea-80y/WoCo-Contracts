// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Ownable2Step, Ownable} from "@openzeppelin/contracts/access/Ownable2Step.sol";
import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";

/// @dev `WoCoTicketLedger.UNLIMITED_MINTS`, at file level so the deploy script
///      can import the one definition (a contract's constant cannot be read
///      from its type).
uint32 constant LEDGER_UNLIMITED_MINTS = type(uint32).max;

/**
 * @title WoCoTicketLedger
 * @notice Allocation ledger for event tickets. Mints slots and lets their
 *         owners move them; never holds funds.
 *
 * This contract is the successor to WoCoEventV2 with all payment handling
 * removed. Money lives in a separate, independently-audited and independently
 * replaceable contract (WoCoPayments). The split exists so that replacing the
 * money contract never puts the ticket ledger back in front of an auditor.
 *
 * Version 2 (EIP-712 domain version "2") adds, over the deployed version 1:
 * terms the ORGANISER holds from registration and can act on by signature
 * (supply it can lower and restore, never above the supply it registered; a
 * sales cutoff it can only move later, while still open and at most two years
 * ahead; cancellation), seated events, and a one-way off switch for bearer
 * (card) minting (`disableBearerMints`).
 *
 * Version 3 (domain version "3") changes, over version 2:
 *   - the platform's own `reissue` is GONE: only the organiser can replace a
 *     card ticket (`replace`, `replaceWithSignature`, or a delegate it
 *     approves within a budget, `replaceApproved`), and only before the end;
 *   - a card ticket's one-off key can never move it (the locked-key rule):
 *     an unheld bearer slot leaves that key only by a replacement before the
 *     end, or by the buyer's note after it (`handoverSlotWithSignature`), and
 *     the note delivers only to the holder the mint's fingerprint names;
 *   - every mint stores a fingerprint of its buyers' receipt values
 *     (`holdingRoot`, read through `getSlotHolding`), never zero;
 *   - every organiser action, seat moves and replacements included, has a
 *     direct form (the organiser's account or key sends it) beside the signed
 *     one, so an account can retire its key and still act itself; the one
 *     thing it then cannot do is name a delegate (`ReplaceApproval` is
 *     signed only);
 *   - one organiser key per ACCOUNT (`setAccountKey`) replaces version 2's
 *     per-event `setOrganiserKey`, and `termsNonces` is a view that adds the
 *     account's key epoch to the event's own counter;
 *   - signed windows are at most 6 hours, for the chain clock it targets.
 *
 * ── The guarantee this contract makes ────────────────────────────────────────
 *
 *   Sponsor authority grants exactly ONE power, within that sponsor's hourly
 *   mint cap, before `eventEndTs` and only while not cancelled: appending new
 *   slots, within the event's supply (and, on a seated event, into free
 *   seats).
 *
 * Sponsors cannot cancel an event, cannot alter its terms, cannot move a
 * seat, and cannot touch any slot that already exists. That statement is what
 * a payments contract — present or future, correct or buggy — is audited
 * against, and it holds for every sponsor without re-reading this contract.
 * The owner holds no power over an event's supply, cutoff, seats or tickets
 * either: it appoints and caps sponsors, sets the dispute authority (the one
 * address besides the organiser that can cancel, through `forceCancelEvent`;
 * the owner by default), can retire a replacement delegate (`retireDelegate`,
 * which only removes power), and can end bearer minting for good (audit 1152
 * I-11). Each of those levers acts at once and reaches every event, and what
 * it leads to cannot be undone (a mint, a forced cancel, a retirement, the
 * bearer switch), so the owner belongs on a multisig, with the dispute
 * authority on a separate signer set
 * and a standby delegate address kept ready (audit 1286 I-12). The
 * constructor puts the dispute authority on the owner: the separation exists
 * only once the owner hands it over with `setDisputeAuthority`, and until then
 * one signer set holds every lever (audit 1290 I-3).
 *
 * The platform keeps two powers in all: minting, within a sponsor's cap, and
 * `forceCancelEvent` through the dispute authority, which only stops sales,
 * opens refunds and stops notes. Replacing a ticket is the ORGANISER'S power;
 * a platform delegate holds it only as far as an organiser's signed approval
 * reaches (see "Replacement").
 *
 * ── Terms: the organiser and its key ─────────────────────────────────────────
 *
 * An event's terms are its supply (`setSupply`), its sales cutoff
 * (`extendSalesEnd`) and its cancellation (`cancelEvent`). They belong to the
 * ORGANISER from registration: no button to take them, and nobody else holds
 * them on its behalf. Two addresses act for it:
 *   - `organiser`, its account (a smart account in production), which
 *     may act directly and is the ONLY address that can move the key
 *     (`setAccountKey`, once for all its events);
 *   - `organiserKey`, a plain key the organiser derives from its current
 *     account secret, which may act directly or, as in production, SIGN each
 *     action (`setSupplyWithSignature`, `extendSalesEndWithSignature`,
 *     `cancelEventWithSignature`) for anyone to submit and pay for. The
 *     platform relays and can change nothing on its own. A signed action
 *     names every field, commits to `termsNonces(eventId)` and names its own
 *     window, `issuedAt` to `deadline`, at most `MAX_TERMS_SIGNATURE_TTL`
 *     long: usable only inside it, and never later (audit 1152 L-2).
 *
 * Every organiser signature, terms or seat move, also dies on the organiser's
 * next write to the event: a terms change, a key move, or `revokeSignatures`,
 * which changes nothing else and is the organiser's way to cancel what it has
 * signed but not yet seen land (audit 1153 L-1).
 *
 * Where the key lives: a registration names a key for its event, and it signs
 * until the organiser account sets its own ACCOUNT KEY (`setAccountKey`), which
 * from then on is the key of every event naming that account, registered
 * before or after (version 3). Only the account writes its account key, never
 * a registration: registration is permissionless, so a per-organiser key set
 * at registration would let anyone name the key of an organiser that has not
 * registered yet. A key on a junk registration controls only that
 * registration, and only until the named account sets an account key.
 *
 * Rotation: when a passkey is removed the account's secret changes, and the
 * account moves its account key (`setAccountKey`) in the same operation that
 * moves its key ring, so the removed device's key loses every event at once,
 * with no list of events to find or carry (version 2 moved the key event by
 * event, which needed one). An account that is lost leaves its events' terms as they are: sales run to the
 * cutoff, and the dispute authority can still stop them and open refunds.
 * There is deliberately no owner lever to move an organiser's key: that would
 * be the platform control this design removes.
 *
 * A LEAKED organiser key, until the account moves it, can do exactly what the
 * organiser can and nothing more: cancel before the end (one-way,
 * buyer-protective; from the end only the dispute authority cancels), set
 * supply anywhere from what is minted up to `registeredSupply` (so it can also
 * undo a reduction), move the cutoff later within `MAX_SALES_EXTENSION`, move
 * or empty (`NO_SEAT`) the seat of any bearer ticket nobody has moved, until
 * `disableBearerMints`, with a holder's signature, move that holder's
 * ticket, and void its own pending signatures (`revokeSignatures`). Before the
 * end it can also REPLACE any bearer ticket that has not been handed over, and
 * name a delegate to do so within a budget (see "Replacement"): the same power
 * the organiser holds over its card sales, visible as `SlotReplaced`, and a
 * swap the account can undo with another before the end. None of it
 * moves money toward anyone, and it cannot move the key: only the account can.
 * The platform never names the account as its own key; an EOA organiser that
 * registers itself may, and then its key IS the account, so a leak of it is a
 * leak of the account (audit 1155 I-1).
 *
 * Not all of it can be undone after the account moves the key (audit 1152
 * L-3). A cutoff it extends stays extended, by the monotonic rule below: up to
 * `MAX_SALES_EXTENSION` per move, it keeps the sales window open and delays
 * whatever keys on `eventEndTs`. The new key can seat bearer tickets again,
 * but not into a seat the leaked key's holder has since taken: a key holder
 * who also holds tickets can empty bearer tickets out of seats and `reseat`
 * its own (direct) tickets into them. A direct ticket moves seat only with its
 * holder's signature, so those are beyond the new key (audit 1290 I-2: the
 * `held` a `reseat` writes decides nothing on a direct slot, since every
 * check of `held` first requires `bearer`). A seat it empties is also free for sale until
 * the new key restores the ticket. Accepted, not engineered out: a lever over
 * tickets a holder keeps the key to is the power the holder's signature
 * withholds, and every remedy left
 * is off chain: a leak is met by moving the key at once, a seat picker must
 * not sell a seat an organiser-only move freed until the account confirms it,
 * and the last resort is cancellation (`cancelEvent` or `forceCancelEvent`)
 * with refunds. Nor can a replacement the leaked key lands before the end be
 * undone after it: from `eventEndTs` nothing moves an unheld bearer slot but
 * its note, so the ticket stays on the key it was swapped to, under the leaf
 * the swap set. A delegate whose key leaks can do the same within its
 * ceiling, until it is retired (`retireDelegate`).
 *
 * ── Seats ────────────────────────────────────────────────────────────────────
 *
 * A seated event (`registerSeatedEvent`) has `supply` seats, indices
 * `0 .. registeredSupply - 1`, whose labels `manifestRef` commits off chain.
 * Slots stay SEQUENTIAL exactly as on a general-admission event; each ticket's
 * seat is recorded beside its slot (`seatOf`) and one bit per seat records
 * that a ticket holds it (`seatWord`), so no seat is ever sold twice. Each
 * kind refuses the other's mint paths, so a seated event never MINTS a
 * seatless ticket and a general-admission event never has a seat. The one
 * seatless ticket a seated event can hold is one moved to `NO_SEAT`, which the
 * door must refuse (see `seatOf`).
 *
 * A seat moves only with the organiser's consent, given directly (its account
 * or key sends the call) or as its key's signature: `reseatBearer` alone for a
 * bearer ticket nobody holds the key to (until `disableBearerMints`), `reseat`
 * with the holder's signature as well for a direct mint (a card ticket's
 * note lands only after the end, when no seat moves, so a handed-over card
 * ticket keeps its seat for good). No sponsor and no owner can move a
 * seat. The ticket's QR is
 * unchanged by a move (it binds the edition, not the seat), and a move to
 * `NO_SEAT` empties the seat for a move to another band, which is another
 * event. Seats cannot be added after registration (a new registration is
 * another band), and a seat is one event's: a season is one ticket per event.
 *
 * A seat a band move empties is NOT sold by minting (audit 1152 L-4): a seated
 * event's supply is its seat count, so once it has sold out no new slot
 * exists for it, and `seatWord` then shows the seat free while `remaining()`
 * is 0. It is refilled by seating the seatless ticket that left it: for a
 * card (bearer) ticket, the organiser replaces that slot to the next buyer's
 * fresh key and `reseatBearer`s it into the seat (before the cutoff, while not
 * cancelled and until `disableBearerMints`; after that the seat stays empty);
 * for a `held` ticket, only its holder can hand the slot on (`transferSlot`),
 * and a `reseat` then seats it. A refilled slot keeps the ORIGINAL sale's
 * claimer, `orderRef` and fingerprint, so the next buyer's order is keyed on
 * `SlotReplaced`, never on the slot's `orderRef`. A seat picker reads
 * `remaining()` with `seatWord`, and never offers a seat it cannot fill.
 *
 * ── The locked-key rule: card tickets ────────────────────────────────────────
 *
 * Card tickets are minted BEARER (`batchClaimBearer`, `batchClaimSeatsBearer`)
 * to a one-off key that signs the ticket, its receipt and its note, and is
 * then discarded. Nothing legitimate uses that key again, so the ledger gives
 * it no power: a bearer slot that is not `held` refuses `transferSlot`,
 * `transferSlotWithSignature` and the holder's half of `reseat`
 * (`BearerSlotLocked`). Such a slot leaves its one-off key only by:
 *   - a REPLACEMENT, the organiser's, before the end (see "Replacement"), to
 *     another one-off key, so the rule holds for that key too; or
 *   - its NOTE, after the end (`handoverSlotWithSignature`): the one-off key's
 *     signature, and delivery only to the holder the mint's fingerprint names
 *     (see "Fingerprint"). That sets `held`.
 * So a copy of a one-off key kept by anyone gains nothing: it can sign more
 * copies of the same door QR (the door admits once), a second receipt (fails
 * the fingerprint) and a second note (fails the fingerprint), and nothing
 * moves. THE INVARIANT: a bearer slot is `held` if and only if it was handed
 * over. What stays trusted is whoever chooses the fingerprint: the platform at
 * mint, the organiser per replacement, a delegate within its budget.
 *
 * ── Replacement: the organiser swapping a card ticket ────────────────────────
 *
 * When a card ticket is emailed to a mistyped address that exists, a stranger
 * holds a ticket the door accepts. A replacement points that slot at a fresh
 * one-off key: the old ticket's signature then recovers to a key that no longer
 * owns the slot, so a door that verifies against the chain refuses it, and
 * the ticket the fresh key signs takes its place. It is the ORGANISER'S power
 * (version 2's sponsor `reissue` is removed):
 *   - `replace`: its account or key sends it;
 *   - `replaceWithSignature`: one swap on its key's signature (`ReplaceSlot`),
 *     anyone may submit, inside a window of at most `MAX_TERMS_SIGNATURE_TTL`;
 *   - `replaceApproved`: a DELEGATE it named (`ReplaceApproval`, at most
 *     `MAX_REPLACE_APPROVAL_TTL`, dead on any terms write or key move, NOT on
 *     the organiser's own swaps or seat moves) sends swaps,
 *     counted cumulatively per event and delegate against the signed budget
 *     and a ceiling of `REPLACE_CEILING_PERCENT`% of the card tickets minted
 *     (at least 1). `retireDelegate` ends a delegate everywhere, for good; an
 *     address ever made a sponsor can never be one.
 * Each reaches only a claimed bearer slot that is not `held`, before
 * `eventEndTs`, while not cancelled and until `disableBearerMints`; no buyer
 * is asked, because a swap is needed exactly when the buyer cannot be reached.
 * A swap may store a new fingerprint leaf for that one slot (a corrected
 * buyer's receipt values, `getSlotHolding`'s `slotLeaf`); zero keeps the
 * slot's CURRENT fingerprint: an earlier swap's stored leaf if there is one,
 * else the order's (audit 1286 L-1). To return to the order's, pass its leaf
 * explicitly; read `getSlotHolding` back after every swap, since a wrong
 * stored leaf cannot be repaired after the end. It never sets `held`, so the
 * locked-key rule applies to the new key. Every swap is a `SlotReplaced` log.
 *
 * WHY IN PLACE, NOT REVOKE-AND-MINT. The slot index is the ticket's edition
 * number off chain (edition = slot + 1), and the manifest committed by
 * `manifestRef` holds exactly one leaf per edition up to the supply it was
 * registered with. A replacement appended at `nextSlot` would be an edition
 * the manifest never committed, refused at the door as out of range on a
 * sold-out event. Keeping the index keeps the edition (and any seat), uses no
 * supply, and keeps every off-chain record keyed by slot valid.
 *
 * CALLERS MUST NEVER REPLACE A SLOT TO AN ADDRESS THAT HAS HELD IT. Only
 * `to == current owner` is refused here; pointing it back at an earlier holder
 * makes that holder's ticket verify at the door again, because the door checks
 * the ticket's signer against `slotOwner`. Mint every replacement to a freshly
 * generated key.
 *
 * Refunds and chargebacks are NOT replacements: they can be reversed (a refund
 * that fails, a dispute that is won), so they stay off chain.
 *
 * ── The note: the buyer taking the ticket after the end ──────────────────────
 *
 * Before its key is discarded, a card ticket's one-off key signs a
 * `HandoverSlot` naming the buyer's own holder key, kept in the buyer's sealed
 * receipt. After `eventEndTs`, anyone may submit it
 * (`handoverSlotWithSignature`): the ticket moves to that holder, `held` is
 * set, and the holder may move it freely from then on. It is refused while
 * the event is cancelled, and it lands only on the holder the fingerprint
 * names (`HoldingMismatch`). It commits to `slotEpochs`, which moves on every
 * OWNERSHIP change (transfer, handover, replacement) but not on a seat move,
 * so a replacement kills the old note and a wheelchair move does not. No
 * deadline: after the end nothing else can move an unheld bearer slot. When
 * the slot already sits on the named holder (a mint or replacement straight
 * onto the holder key), the note lands in place: same owner, now `held`
 * (audit 1286 L-2). A card ticket's owner must be a plain key: a contract
 * owner could never sign its note (EOA signatures only), and the slot would
 * stay locked for good.
 *
 * ── The fingerprint ──────────────────────────────────────────────────────────
 *
 * Every mint stores one `holdingRoot` per batch, beside its `orderRef`:
 * `keccak256(abi.encodePacked(leaves))`, leaf `i` being
 * `keccak256(abi.encode(HOLDING_LEAF_TAG, holder_i, answerKey_i, nkCommit))`
 * for slot `firstSlot + i`. Zero is refused (`ZeroHoldingRoot`); a sale
 * without receipts stores a random value, which nothing matches. A receipt
 * for a slot counts only when its leaf is the stored one, so the platform can
 * no longer sign two receipts for one ticket that both verify.
 *
 * ── What bounds a sponsor (audit 959 M-1) ────────────────────────────────────
 *
 * "Can only append" is not "harmless": appending is the valuable act. A slot
 * is a ticket the door accepts, and supply once allocated never comes back.
 * A card sponsor is a hot key that must be online around the clock, and the
 * chain cannot check the Stripe payment it acts on. So every sponsor is also
 * bounded by an hourly mint cap the owner sets per sponsor: a leaked key takes
 * at most its cap per window, and at most twice it across a window boundary
 * (see `MintAllowance`), until the owner calls `removeSponsor` or
 * `setSponsorMintCap(sponsor, 0)`. Either lever withdraws all of it. It can
 * register junk events of its own, which control only themselves and which
 * the platform never sells.
 *
 * `UNLIMITED_MINTS` is for a sponsor whose mints the chain CAN check — a
 * payments contract that mints only in the transaction that takes the money.
 * Caps are per sponsor, not shared, so one rail's leak or on-sale can never
 * exhaust another's allowance. Scoping sponsors to events was rejected: one
 * platform key registers AND mints every event, so it would bound nothing.
 * The flip side (audit 960 L-7): one sponsor's cap is shared by every event it
 * mints into, so a busy on-sale can use an hour that another event's buyers
 * then wait out. That is watched off chain (`sponsorMintAllowance`) and met by
 * raising the cap, not by partitioning it here.
 *
 * ── The trust boundary with WoCoPayments ─────────────────────────────────────
 *
 * The dependency is one-directional: payments reads this ledger, this ledger
 * never reads or calls payments. Payments live-reads `cancelled` and
 * `eventEndTs` rather than stamping copies, because this contract is deployed
 * once and never replaced — its immutability is enforced by its own bytecode,
 * so a live read cannot drift while a stamped copy can.
 *
 * The direction that must hold: NO state transition here may ever make
 * payments less conservative. Every bit payments can read may only close sales
 * or open refunds — never accelerate, enlarge, or redirect a payout.
 *   - `cancelled` is one-way (false → true). It only stops mints and opens
 *     refunds.
 *   - `eventEndTs` only ever moves LATER (`extendSalesEnd`, the organiser
 *     only), only while it has not passed, and never more than
 *     `MAX_SALES_EXTENSION` ahead of the moment it moves. Release time
 *     downstream is `eventEndTs + releaseDelay`, so it can never be pulled
 *     earlier than buyers agreed to. The bound is per move, not in total
 *     (audit 1060 L-1): the organiser can move it again before each cutoff,
 *     without limit, and so can delay its own event's release indefinitely.
 *     Anything off chain that keys a deadline on this value must bound it
 *     itself. Payments must still do its release arithmetic in uint256 (a
 *     registered `eventEndTs` itself is unbounded, below).
 *   - Supply is not read across the boundary: changing it (`setSupply`)
 *     decides how many tickets may still be sold, never who is paid or when.
 *     It never passes the edition commitment: `manifestRef` has no setter and
 *     commits the editions the event was registered with, and supply can go
 *     down and back up to that number (`registeredSupply`), never above it.
 *     More seats than that is a new registration.
 *
 * `registerEvent` leaves the cutoff unbounded on purpose: registration sets an
 * event's terms before any buyer exists (collectables register a cutoff a
 * century out), while an extension changes terms that money was taken under.
 * The cost (audit 1290 I-5): the cutoff also opens the note, so a card ticket
 * on such an event can be neither transferred nor handed over until then, and
 * one registered with a cutoff in milliseconds never can be. No mint path
 * checks how far off the cutoff is: before any card sale, the registering
 * server checks it is in seconds and within a horizon it sets.
 *
 * WHY THE CUTOFF IS MONOTONIC-INCREASE-ONLY (#294): extending it delays
 * release, which is conservative. Shortening it would pull the organiser's
 * withdrawal forward, which is the rug this rule exists to prevent. Any later
 * change to `extendSalesEnd` must keep that.
 *
 * NOTE FOR THE PAYMENTS SPEC: WoCoEventV2 ordered cancel-before-withdraw
 * inside one contract (`cancelEvent` reverted `AlreadyWithdrawn`). Split
 * apart, this ledger cannot see whether payments has paid out, so the state
 * (cancelled = true, withdrawn = true) is reachable: release comes after the
 * end, and the dispute authority may cancel after it (`forceCancelEvent`; the
 * organiser's own cancels end at `eventEndTs`, audit 1286 I-3). A refund the
 * organiser wants after the end is payments' business, or the dispute
 * authority's. Payments MUST therefore treat
 * `cancelled` as NECESSARY BUT NOT SUFFICIENT for a refund and gate on its own
 * withdrawn/balance state. `cancelled` opens refunds only out of escrow that
 * payments still holds.
 *
 * ALSO FOR THE PAYMENTS SPEC — newly load-bearing since `transferSlot`: a
 * refund MUST bind to payments' OWN record of who paid, NEVER to a slot's
 * CURRENT owner. `owner` used to be immutable, so keying on it was merely
 * unusual; now a holder can move it, and a payments contract that read
 * `getSlotData(...).owner` to pick a payee would let a ledger transition
 * redirect money — the one thing the rule above forbids. Nor is the batch's
 * `claimer` (`getSlotData`) a payee: here it is the MINTING SPONSOR, which for
 * every card sale is the same platform wallet whoever paid (audit 960 I-6).
 * WoCoEventV2 paid its claimer (WoCoEventV2.sol:537) because there the claimer
 * was the payer; on this ledger that is true only of a payments contract
 * minting its own sales, and even then its own record of who paid is the key.
 *
 * ── Why there is no drop gate ────────────────────────────────────────────────
 *
 * WoCoEventV2 carried a `dropGate` whose only two call sites were on the
 * payment paths; the sponsor paths never consulted it. Rather than wire an
 * organiser-chosen external call into the middle of card fulfilment — where a
 * reverting gate would fail a mint for a payment already taken — mint
 * eligibility is decided BEFORE money moves, by whichever sponsor is calling.
 * A gate belongs in the sponsor contract, not here: this ledger has no
 * permissionless mint path, so it has nothing to gate.
 *
 * ── Identity ─────────────────────────────────────────────────────────────────
 *
 * `organiser` and `organiserKey` are stamped explicitly and are NOT the
 * caller. In production the registering address is the platform's sponsor
 * wallet acting on the organiser's behalf, so `msg.sender` identifies the
 * platform, not the event's owner; it is recorded (`Registered.registrant`)
 * and holds no power over the event. A self-registration passes its own
 * addresses.
 *
 * WARNING — `organiser` AND `organiserKey` ARE ASSERTIONS, NOT PROOFS.
 * Registration is permissionless and both parameters are unauthenticated: any
 * caller may register an event naming any addresses, and `Registered` will
 * carry the organiser in its indexed topic. Indexers and any future consumer
 * MUST NOT treat a `Registered` log as evidence that the named organiser
 * consented; filter on `registrant` (the authenticated `msg.sender`), or
 * require a signature at a higher layer, as the platform does before it
 * registers (it checks the organiser holds the key). The consequence inside
 * this contract is contained: the named key controls only the event that
 * named it, and only until the named organiser sets an account key
 * (`setAccountKey`). From then the organiser's own key holds that event, as
 * it holds every event naming the organiser, so a junk event naming an
 * account follows that account's key, which harms the account in nothing.
 * The named organiser itself may act on it directly from registration, as on
 * any event naming it. Cancelling such an event is buyer-protective and
 * one-way.
 *
 * `registrantNonce` is keyed by the registering address (`msg.sender`), not
 * by `organiser` — it is the eventId derivation counter. Renamed from V1/V2's
 * `organiserNonce`, which became a misnomer the moment `organiser` stopped
 * being `msg.sender`.
 *
 * ── No reentrancy guard, deliberately ────────────────────────────────────────
 *
 * This contract never calls another contract — no token transfers, no gate
 * callback, no hook. Nothing here can re-enter, so there is no guard, and its
 * absence is the accurate signal. WoCoEventV2 needed `ReentrancyGuard` because
 * it moved ERC-20 and invoked an organiser-supplied gate; both are gone.
 * Carrying the guard anyway would cost gas on the hottest path and imply a
 * hazard an auditor would then waste time hunting for.
 *
 * The one call of any kind is the `ecrecover` precompile inside the
 * signature checks (`transferSlotWithSignature`, the note, the signed terms
 * actions, seat moves and replacements, a delegate's approval). A precompile
 * runs no contract code and cannot re-enter. Keeping it that way is why they
 * accept plain (EOA) signatures only: an ERC-1271 path would have to call the
 * signer's contract, and would be the first call out of this ledger. A
 * smart-account organiser acts through its key, or calls the direct paths
 * itself: every organiser action has one, so an account may retire its key
 * (`setAccountKey` to its own address) and still act itself. The one thing
 * it then cannot do is name a delegate (`ReplaceApproval` is signed only).
 *
 * Slot indices are 0-based (matches v1 and V2).
 */
contract WoCoTicketLedger is Ownable2Step, EIP712 {
    /// Packed layout — 4 storage slots (V2 used 5).
    ///
    /// Slot 0: totalSupply(64) + nextSlot(64) + eventEndTs(64) + exists(8) + cancelled(8) + seated(8) + bearerMinted(40)
    /// Slot 1: organiser(160) + registeredSupply(64)
    /// Slot 2: manifestRef(256)
    /// Slot 3: organiserKey(160)
    struct Event {
        // ---- slot 0 ----
        uint64 totalSupply;
        uint64 nextSlot;
        uint64 eventEndTs;
        bool   exists;
        bool   cancelled;
        /// Fixed at registration (`registerSeatedEvent`): every ticket has a
        /// seat, minted through the seat paths only. See "Seats".
        bool   seated;
        /// Card (bearer) tickets minted, the base of a delegate's ceiling
        /// (`REPLACE_CEILING_PERCENT`): only they can be replaced. Rides the
        /// slot-0 write every mint makes.
        uint40 bearerMinted;
        // ---- slot 1 ----
        address organiser;
        /// The supply at registration, written once: the editions `manifestRef`
        /// commits, and so the ceiling `setSupply` can never pass. On a seated
        /// event also the number of seats, so a seat index is below it.
        uint64  registeredSupply;
        // ---- slot 2 ----
        bytes32 manifestRef;
        // ---- slot 3 ----
        /// The key the registration named (see "Terms"). Never written after
        /// registration; it signs for the event until `organiser` sets an
        /// account key (`setAccountKey`), which then replaces it (`_keyOf`),
        /// or never, when the organiser already has one.
        address organiserKey;
    }

    /// Packed: address (20) + uint64 (8) + 2 bools = 30 bytes, one SSTORE per slot.
    ///
    /// `bearer` is set at mint and never changes: true only through
    /// `batchClaimBearer` and `batchClaimSeatsBearer`, for a ticket whose key
    /// is not kept. Only a bearer slot can be replaced or handed over. `held`
    /// is never cleared, and means a key someone keeps holds the slot: on a
    /// bearer slot it is set ONLY by the note (`handoverSlotWithSignature`),
    /// since the locked-key rule refuses every other holder move first; on a
    /// direct slot by the first holder-authorised move (`_transfer`, `reseat`).
    /// A held slot is beyond replacement and the note. A replacement never sets
    /// it.
    struct Slot {
        address owner;
        uint64  batchFirstSlot;
        bool    bearer;
        bool    held;
    }

    // ── Storage ───────────────────────────────────────────────────────────────

    /// Address allowed to `forceCancelEvent`. Initially the owner, and moves
    /// with an ownership handover whenever it equals the outgoing owner
    /// (`_transferOwnership`); while it is a different address, a handover
    /// leaves it where it is. Deliberately NOT the payments contract:
    /// keeping this a human-controlled address is what keeps the dependency
    /// one-directional.
    address public disputeAuthority;

    mapping(bytes32 => Event) private _events;
    // Private (audit 959 L-2): public getters here returned another batch's
    // claimer and orderRef for an unclaimed slot. `getSlotData` and `slotOwner`
    // are the reads, and the only ones that get unclaimed slots right.
    mapping(bytes32 => mapping(uint256 => Slot)) private _slots;
    mapping(bytes32 => mapping(uint64 => bytes32)) private _batchOrderRef;
    mapping(bytes32 => mapping(uint64 => address)) private _batchClaimer;

    /// Seat + 1 per slot of a seated event; 0 = no seat (a GA event, an
    /// unclaimed slot, or a ticket moved to another band, `NO_SEAT`). Read
    /// through `seatOf`.
    mapping(bytes32 => mapping(uint256 => uint64)) private _seatOf;
    /// One bit per seat, set while a ticket holds it. Read through `seatWord`.
    mapping(bytes32 => mapping(uint256 => uint256)) private _seatTaken;

    /// eventId derivation counter, keyed by the REGISTERING address
    /// (`msg.sender`). See the note above.
    mapping(address => uint256) public registrantNonce;

    /// Addresses permitted to mint. The Stripe webhook's sponsor wallet today;
    /// WoCoPayments once it ships; any future sponsor contract after that.
    mapping(address => bool) public authorisedSponsors;

    /// The per-event half of `termsNonces`: consumed by every ORGANISER write
    /// to the event's terms, on either path, direct or signed: `setSupply`,
    /// `extendSalesEnd`, `cancelEvent` and `revokeSignatures`. The other half
    /// is the organiser's account-key epoch (`setAccountKey`). Every
    /// organiser-signed action, terms AND seat moves, commits to `termsNonces`,
    /// so a signature is dead once used (a seat move by its slot's
    /// `transferNonces`) and dead once any other organiser write or key move
    /// lands first (audit 1153 L-1). An ACCOUNT key moved away from never
    /// returns, so its signatures stay dead, even ones it made for a value
    /// ahead of the chain (audit 1286 L-4; `setAccountKey` names the two keys
    /// this does not cover: the account's own address, and a registration key
    /// never set as an account key). Seat moves do not consume it,
    /// so several can be signed at once. `forceCancelEvent` leaves it: once
    /// cancelled, every terms and seat path refuses anyway (audit 1152 I-2).
    mapping(bytes32 => uint256) private _termsNonces;

    /// One-way: once true, `batchClaimBearer`, `batchClaimSeatsBearer`, every
    /// replacement and `reseatBearer` revert for good. Set by
    /// `disableBearerMints` (owner only); nothing clears it. The note is not
    /// stopped: it moves a card ticket to its buyer, the direction the switch
    /// is for.
    bool public bearerMintsDisabled;

    /// @notice A sponsor's hourly mint accounting. One slot.
    /// @dev `perHour` is `UNLIMITED_MINTS` (no accounting at all), 0 (the
    ///      sponsor stays authorised but mints nothing), or a cap. The window's
    ///      END is stored, not its start, and a retune between finite caps
    ///      writes only `perHour`, so it never re-anchors an open window or hands
    ///      back spent allowance (the registrar's audit 937 F6). Fixed window, opened
    ///      by the first mint after the last one ended: across a boundary a
    ///      sponsor can mint up to twice its cap in a few seconds, accepted for
    ///      a backstop in exchange for one slot and no loops. The window runs on
    ///      the chain's `block.timestamp` (audit 960 L-5), under the chain-time
    ///      rule stated on `registerEvent`'s `eventEndTs`. So the bound is "cap
    ///      per window of chain time", not per wall-clock hour.
    ///
    ///      Moving into or out of `UNLIMITED_MINTS` closes the open window
    ///      (audit 960 M-2): unlimited mints are never counted, so a count from
    ///      before an unlimited spell is stale, not spent allowance.
    struct MintAllowance {
        uint32 perHour;
        uint32 used;
        uint64 windowEnd;
    }

    mapping(address => MintAllowance) private _mintAllowance;

    /// @notice `perHour` meaning "no cap".
    uint32 public constant UNLIMITED_MINTS = LEDGER_UNLIMITED_MINTS;

    /// @notice Every capped sponsor's window. Fixed, not owner-tunable: the
    ///         cap is the one knob, and a tunable window is what let the
    ///         registrar's owner brick minting by overflow (audit 925 F3).
    uint64 public constant MINT_WINDOW = 1 hours;

    /// @notice How far ahead of now `extendSalesEnd` may move a cutoff. Absolute
    ///         from now, not a step per call, which a loop in one block would
    ///         multiply (audit 1059 M-1). Two festival cycles.
    uint64 public constant MAX_SALES_EXTENSION = 730 days;

    /// Per-slot counter consumed by EVERY ownership change and seat move: both
    /// transfer paths, the note (also one landing in place, where the owner
    /// stays), a replacement and `_reseat` (audit 1155 I-3). A signed
    /// transfer or seat move commits to its current value, so a signature is
    /// dead once used and dead once the slot moves any other way — including a
    /// round trip back to the signer, after which (from, to, deadline) alone
    /// would validate again. A seat move therefore also kills the holder's
    /// pending signed transfer of that slot; the holder signs again.
    mapping(bytes32 => mapping(uint256 => uint256)) public transferNonces;

    /// Per-seat counter bumped each time the seat is FREED (`_freeSeat`). A seat
    /// move commits to its target seat's value, so a signed move that reverted
    /// `SeatTaken` is dead once that seat changes hands, rather than landing
    /// later when it frees (audit 1155 L-1). A take needs no bump: the move
    /// cannot land while the seat is held, and the free that follows bumps it.
    /// `NO_SEAT` is never freed, so a move out of a seat always reads 0.
    mapping(bytes32 => mapping(uint256 => uint256)) public seatNonces;

    // New in version 3, declared after every version 2 variable so the layout
    // above is unchanged.

    /// The receipt fingerprint of each batch, beside its `orderRef`, keyed by
    /// the batch's first slot. Never zero for a minted batch. Read through
    /// `getSlotHolding`.
    mapping(bytes32 => mapping(uint64 => bytes32)) private _batchHoldingRoot;

    /// A corrected buyer's fingerprint leaf for ONE slot, stored by a
    /// replacement with a non-zero `leaf`; it supersedes the batch root for that
    /// slot from then on (a later replacement with zero keeps it). Read through
    /// `getSlotHolding`.
    mapping(bytes32 => mapping(uint256 => bytes32)) private _slotLeaf;

    /// Per-slot counter consumed by every OWNERSHIP change: both transfer
    /// paths, the note (also one landing in place) and a replacement, never a
    /// seat move. A note commits to
    /// it, so a replacement or a round trip kills a note and a wheelchair
    /// `reseatBearer` does not (`transferNonces` moves on seat moves too).
    mapping(bytes32 => mapping(uint256 => uint256)) public slotEpochs;

    /// Replacements a delegate has made on an event, over every approval it
    /// ever used there: an approval's `budget` bounds this total, so a re-signed
    /// approval can raise the limit but never refills what was used.
    mapping(bytes32 => mapping(address => uint256)) public replacementsUsed;

    /// One-way: a retired delegate's approvals are dead on every event
    /// (`retireDelegate`). Every address ever made a sponsor is retired too
    /// (`_addSponsor`), so no key is ever both.
    mapping(address => bool) public retiredDelegates;

    /// An organiser ACCOUNT's own key, and how many times it has moved it.
    /// Written only by the account itself (`setAccountKey`), never at
    /// registration, so nobody can name another account's key.
    struct AccountKey {
        address key;
        uint64  epoch;
    }
    mapping(address => AccountKey) private _accountKeys;

    /// Every key an account has set as its account key, for good: a key moved
    /// away from never comes back (`setAccountKey` refuses it), since a
    /// returning key would re-arm every device that kept it. The account's
    /// own address is not recorded (see `setAccountKey`).
    mapping(address => mapping(address => bool)) private _usedAccountKeys;

    /// EIP-712 type a holder signs to move a slot (domain: "WoCoTicketLedger",
    /// version "3", this chain, this contract). `from` and `nonce` are read from
    /// storage at submission, never supplied by the submitter.
    bytes32 public constant TRANSFER_SLOT_TYPEHASH = keccak256(
        "TransferSlot(bytes32 eventId,uint256 slot,address from,address to,uint256 nonce,uint256 deadline)"
    );

    /// EIP-712 types the organiser key signs (same domain). `nonce` is
    /// `termsNonces(eventId)`, read from storage at submission. `issuedAt` and
    /// `deadline` are the window the signer names (see `MAX_TERMS_SIGNATURE_TTL`).
    bytes32 public constant SET_SUPPLY_TYPEHASH = keccak256(
        "SetSupply(bytes32 eventId,uint64 supply,uint256 nonce,uint256 issuedAt,uint256 deadline)"
    );
    bytes32 public constant EXTEND_SALES_END_TYPEHASH = keccak256(
        "ExtendSalesEnd(bytes32 eventId,uint64 eventEndTs,uint256 nonce,uint256 issuedAt,uint256 deadline)"
    );
    bytes32 public constant CANCEL_EVENT_TYPEHASH = keccak256(
        "CancelEvent(bytes32 eventId,uint256 nonce,uint256 issuedAt,uint256 deadline)"
    );
    bytes32 public constant REVOKE_SIGNATURES_TYPEHASH = keccak256(
        "RevokeSignatures(bytes32 eventId,uint256 nonce,uint256 issuedAt,uint256 deadline)"
    );

    /// EIP-712 types of a seat move. `holder` and `nonce` are the slot's current
    /// owner and `transferNonces[eventId][slot]`, `termsNonce` is
    /// `termsNonces(eventId)`, and `seatNonce` is `seatNonces[eventId][toSeat]`,
    /// all read from storage at submission: a consent dies when the slot moves
    /// by any path, on a terms write or key move (`revokeSignatures`
    /// included), and when its target seat changes hands; moves on
    /// different slots never collide. One type per path (audit 1152 L-1):
    /// `Reseat` is the two-party move, signed by the holder and consented to by
    /// the organiser (its key's signature over the same digest, or its direct
    /// call), and sets `held`; `ReseatBearer` is the organiser key alone on a
    /// bearer ticket. So a consent given for one path can never be submitted
    /// through the other, and a holder's signed move always sets `held`.
    ///
    /// Each move is signed and lands on its own, so a rearrangement of several
    /// dependent moves - a swap is `a` to `NO_SEAT`, `b` into `a`'s seat, `a`
    /// into `b`'s, each signed against the nonces the moves before it leave -
    /// can be landed part-way by whoever holds the signatures, leaving a ticket
    /// seatless until the organiser revokes and re-signs (audit 1156 L-1). Such
    /// a sequence is submitted atomically: the organiser's own account sends
    /// all of it in one transaction, all or nothing, rather than handing the
    /// signatures to a relayer.
    bytes32 public constant RESEAT_TYPEHASH = keccak256(
        "Reseat(bytes32 eventId,uint256 slot,uint256 toSeat,address holder,uint256 nonce,uint256 termsNonce,uint256 seatNonce,uint256 issuedAt,uint256 deadline)"
    );
    bytes32 public constant RESEAT_BEARER_TYPEHASH = keccak256(
        "ReseatBearer(bytes32 eventId,uint256 slot,uint256 toSeat,address holder,uint256 nonce,uint256 termsNonce,uint256 seatNonce,uint256 issuedAt,uint256 deadline)"
    );

    /// EIP-712 type of the note, signed by a card ticket's one-off key before it
    /// is discarded. `from` is the slot's owner and `epoch` its `slotEpochs`,
    /// both read from storage at submission. No date: the event's end is read
    /// live, so a postponement moves the note's date with it.
    bytes32 public constant HANDOVER_SLOT_TYPEHASH = keccak256(
        "HandoverSlot(bytes32 eventId,uint256 slot,address from,address to,uint256 epoch)"
    );

    /// EIP-712 type of one replacement, signed by the organiser key. `from`,
    /// `epoch` (`slotEpochs`) and `termsNonce` are read from storage at
    /// submission. `leaf` zero keeps the slot's fingerprint; non-zero stores it
    /// as the slot's own leaf (a corrected buyer).
    bytes32 public constant REPLACE_SLOT_TYPEHASH = keccak256(
        "ReplaceSlot(bytes32 eventId,uint256 slot,address from,address to,bytes32 leaf,uint256 epoch,uint256 termsNonce,uint256 issuedAt,uint256 deadline)"
    );

    /// EIP-712 type of a standing approval, signed by the organiser key: the
    /// `delegate` (who must send `replaceApproved`) may replace up to `budget`
    /// slots of the event in all, inside the window. `termsNonce` is read from
    /// storage at submission, so a terms write (`setSupply`, `extendSalesEnd`,
    /// `cancelEvent`, `revokeSignatures`) or a key move ends the approval; the
    /// organiser's own replacements and seat moves do not.
    bytes32 public constant REPLACE_APPROVAL_TYPEHASH = keccak256(
        "ReplaceApproval(bytes32 eventId,address delegate,uint32 budget,uint256 termsNonce,uint256 issuedAt,uint256 deadline)"
    );

    /// @notice The domain tag of a fingerprint leaf, `keccak256("woco/holding/v1/leaf")`
    ///         (WoCo-Event-App `packages/shared/src/holding/`, FROZEN).
    bytes32 public constant HOLDING_LEAF_TAG = keccak256("woco/holding/v1/leaf");

    /// @notice The longest window a standing replacement approval may name. It
    ///         bounds an approval the organiser forgets: an event can be
    ///         postponed again and again, so its end alone would not. No limit
    ///         on how far ahead events go: the app re-signs within it. It bounds
    ///         ONE approval: windows signed back to back at one `termsNonce`
    ///         chain, and a terms write, key move or `revokeSignatures` ends
    ///         them all.
    uint256 public constant MAX_REPLACE_APPROVAL_TTL = 400 days;

    /// @notice A delegate's replacements on an event never exceed this share of
    ///         the CARD tickets minted on it so far (`bearerMinted`), rounded
    ///         down, at least 1, whatever its approval's budget: only they can
    ///         be replaced, so direct tickets do not raise it (audit 1286 L-3).
    ///         Relative, so it fits every event; minted, not registered, since
    ///         supply is often registered high. Per delegate: each approved
    ///         delegate has its own. A sponsor's mints raise it, which is why
    ///         no sponsor can ever be a delegate (`_addSponsor`).
    uint256 public constant REPLACE_CEILING_PERCENT = 10;

    /// @notice The most slots one call may name: a batch mint, a replacement
    ///         list, a note's leaf list.
    uint256 public constant MAX_BATCH = 100;

    /// @notice The longest window a signed terms action or seat move may name.
    ///         Each signature names its window, `issuedAt` to `deadline`, at
    ///         most this long, and is usable only inside it (the registrar's
    ///         ceiling, `WoCoRegistrar.sol`). The window is part of what is
    ///         signed, so a signature asking for longer is refused for good,
    ///         not merely until its deadline comes near (audit 1152 L-2). The
    ///         chain cannot tell a post-dated `issuedAt` from an honest one: a
    ///         window set in the future is a standing option until it opens,
    ///         and is what the signer signed. So clients stamp `issuedAt` from
    ///         their clock, never ahead of it, and the relayer refuses anything
    ///         whose `issuedAt` is ahead of the latest block. CHAIN time, under
    ///         the rule stated on `registerEvent`'s `eventEndTs` (audit 961
    ///         L-2): backdate `issuedAt` by about 15 minutes, since a lagging
    ///         chain clock only delays a signature (`SignatureNotYetValid`
    ///         until chain time reaches it), and every minute backdated comes
    ///         off the window's usable span. Version 2 allowed 48 hours for
    ///         Arbitrum, whose clock may sit ~24h off; on Base, which version 3
    ///         targets, chain time is at most 30 minutes ahead of its L1, so 6
    ///         hours is a generous backstop. The app names a far
    ///         shorter window. Re-read this before deploying to another chain.
    ///         Behind is unbounded: while the sequencer is down and catching
    ///         up, chain time trails the wall clock by the outage, and a
    ///         deadline already past by the clock still holds on chain until
    ///         chain time reaches it. The remedy is the usual one:
    ///         `revokeSignatures`, or moving the slot.
    ///
    ///         Operating on an OP Stack chain (audit 1290 I-7):
    ///         - While the chain catches up after a sequencer outage, chain
    ///           time trails the wall clock and runs faster than it until
    ///           level again. A sponsor gets a full
    ///           `MINT_WINDOW` allowance per CHAIN hour, organiser paths stay
    ///           open past the real end, and notes stay shut until chain time
    ///           reaches `eventEndTs`.
    ///         - Blocks not yet derived from L1 (the unsafe head) can be
    ///           reorged away. Treat a `setAccountKey`, `replace` or cancel
    ///           as settled only once its block is at the chain's `safe` head
    ///           (derived from data on L1); only `finalized` survives an L1
    ///           reorg. Do not leave them to the last hours before
    ///           `eventEndTs`: after the end, a lost replacement cannot be
    ///           redone, and the earlier key's note is valid again; a lost
    ///           cancel only the dispute authority can redo
    ///           (`forceCancelEvent`).
    ///         - A chain-id change rebuilds the EIP-712 domain, so nothing
    ///           replays across a fork; every note signed before it stops
    ///           matching, and on an ended event those tickets stay locked.
    ///         - An organiser named as an L1 contract acts here only from its
    ///           aliased address, so it can never act directly or move its
    ///           key; an organiser address with no code here belongs to
    ///           whoever can deploy there; an ERC-1271 wallet named as
    ///           organiser key can never sign terms. The registering server
    ///           checks these off chain.
    uint256 public constant MAX_TERMS_SIGNATURE_TTL = 6 hours;

    /// @notice `seatOf` for a slot with no seat, and the `toSeat` that moves a
    ///         ticket out of its seat (to another band, a separate event).
    uint256 public constant NO_SEAT = type(uint64).max;

    // ── Events ────────────────────────────────────────────────────────────────

    /// @dev `registrant` is the address that registered (`msg.sender`). It
    ///      holds no power over the event; the organiser key does
    ///      (`getOrganiserKey`: the organiser's `AccountKeySet` once it has
    ///      one, else this event's `OrganiserKeySet`). Unchanged from version 1, so the server's
    ///      registration walk reads both versions.
    event Registered(
        bytes32 indexed eventId,
        address indexed organiser,
        address indexed registrant,
        uint64  supply,
        bytes32 manifestRef,
        uint64  eventEndTs
    );

    /// @notice A slot was minted. Every mint path emits it alike: whether the
    ///         slot is a card ticket (`bearer`), its batch's first slot and the
    ///         batch's holding root are not in the log; read them from
    ///         `getSlotFlags` and `getSlotHolding` (fixed at mint).
    event SlotClaimed(
        bytes32 indexed eventId,
        uint256 indexed slot,
        address indexed owner,
        address claimer,
        bytes32 orderRef
    );

    /// @notice A claimed slot changed hands. Emitted by the two transfer paths,
    ///         `transferSlot` and `transferSlotWithSignature`, identically, and
    ///         by the note (`handoverSlotWithSignature`) when it changes the
    ///         owner, which emits `SlotHandedOver` straight after it (a note
    ///         landing in place emits only `SlotHandedOver`). Never by a
    ///         replacement (`SlotReplaced`).
    /// @dev Indexers MUST fold this over `SlotClaimed`: after a transfer the
    ///      current holder is no longer the address in the original claim log.
    ///      It is also the invalidation signal for anything holding a SNAPSHOT
    ///      of slot owners — the offline check-in pack above all, which is
    ///      sound only as of the block it was built at.
    ///
    ///      `to` is indexed rather than `slot` (audit 959 I-4, #562): "what did
    ///      wallet X receive" is what a wallet, passport or door asks, and only
    ///      an indexed field can be filtered by the node. `slot` decodes from
    ///      data.
    event SlotTransferred(
        bytes32 indexed eventId,
        uint256 slot,
        address indexed from,
        address indexed to
    );

    /// @dev `forced` is true for `forceCancelEvent`, false for the organiser's
    ///      own `cancelEvent` (audit 960 L-4): `by` alone cannot tell them apart
    ///      when the dispute authority is also an event's organiser.
    event EventCancelled(bytes32 indexed eventId, address indexed by, bool forced);

    event SponsorAdded(address indexed sponsor);
    event SponsorRemoved(address indexed sponsor);
    event SponsorMintCapSet(address indexed sponsor, uint32 perHour);
    event DisputeAuthorityUpdated(address indexed authority);

    /// @notice The organiser set the event's supply (`setSupply`).
    event SupplySet(bytes32 indexed eventId, uint64 previous, uint64 supply);

    /// @notice The organiser moved the sales cutoff later (`extendSalesEnd`).
    event SalesEndExtended(bytes32 indexed eventId, uint64 previous, uint64 eventEndTs);

    /// @notice The event is seated (`registerSeatedEvent`). Emitted once, after
    ///         `Registered`.
    event Seated(bytes32 indexed eventId);

    /// @notice A seat mint gave `slot` the seat `seat`.
    event SeatAssigned(bytes32 indexed eventId, uint256 indexed slot, uint256 seat);

    /// @notice A ticket moved seat. `toSeat` is `NO_SEAT` when it left its
    ///         seat for another band.
    /// @dev Like `SlotTransferred`, it invalidates any snapshot of seats (the
    ///      check-in pack). The QR is unchanged: the ticket message binds the
    ///      edition, not the seat.
    event SlotReseated(bytes32 indexed eventId, uint256 indexed slot, uint256 fromSeat, uint256 toSeat);

    /// @notice The key a registration named, emitted at registration only
    ///         (`previous` is always address(0)). It signs for the event until
    ///         its organiser sets an account key (`AccountKeySet`), or never,
    ///         when the organiser already has one.
    event OrganiserKeySet(bytes32 indexed eventId, address indexed previous, address indexed key);

    /// @notice `account` moved its organiser key: it is now the key of EVERY
    ///         event naming the account as organiser, registered before or after.
    /// @dev An event's current key is its organiser's latest `AccountKeySet`
    ///      if there is one, else its registration's `OrganiserKeySet`;
    ///      `getOrganiserKey` reads it.
    event AccountKeySet(address indexed account, address indexed previous, address indexed key);

    /// @notice The organiser voided every signed action and seat move it had
    ///         not yet seen land (`revokeSignatures`). `by` is the caller on the
    ///         direct path, the organiser key on the signed one.
    event SignaturesRevoked(bytes32 indexed eventId, address indexed by);

    /// @notice The organiser replaced a bearer slot's key (see "Replacement").
    ///         `by` is who consented: the caller on the direct path, the
    ///         organiser key on a signed swap or approval (never the
    ///         submitter). `delegate` is the approved sender on
    ///         `replaceApproved`, else zero. `leaf` is the fingerprint leaf the
    ///         swap stored for the slot, zero when it kept the slot's own. The
    ///         leaf that governs a slot's note is the last non-zero `leaf`
    ///         logged for it, else its batch's root.
    /// @dev Indexers MUST fold this over `SlotClaimed` as they fold
    ///      `SlotTransferred`: after it the holder is no longer the address in
    ///      the claim log. A separate event, not `SlotTransferred`, so an
    ///      organiser's swap is never mistaken for a holder's own move. Like
    ///      that event, it invalidates any snapshot of slot owners (the offline
    ///      check-in pack): a pack built before it still accepts the old ticket
    ///      until refreshed. Receipt verifiers read earlier owners' leaves from
    ///      these logs. `slot` is indexed: "what happened to this ticket" is the
    ///      question, and the new key is one nobody looks up.
    event SlotReplaced(
        bytes32 indexed eventId,
        uint256 indexed slot,
        address indexed from,
        address to,
        address by,
        address delegate,
        bytes32 leaf
    );

    /// @notice A card ticket's note landed: the slot is `holder`'s now, and
    ///         `held`. Emitted after the `SlotTransferred` of the same move, or
    ///         alone when the holder already owned the slot (the note landed in
    ///         place). `holder` is indexed so this log alone answers "which
    ///         card tickets were handed to key X".
    event SlotHandedOver(bytes32 indexed eventId, uint256 indexed slot, address indexed holder);

    /// @notice `delegate` can use no replacement approval again: `retireDelegate`,
    ///         or the address was made a sponsor (`by` is the owner, or the
    ///         deployer for the constructor's sponsor).
    event DelegateRetired(address indexed delegate, address indexed by);

    /// @notice The owner ended bearer minting, replacement and `reseatBearer`, for good.
    event BearerMintsDisabled(address indexed by);

    // ── Errors ────────────────────────────────────────────────────────────────

    error EventNotFound();
    error BatchEmpty();
    error BatchTooLarge();
    error InsufficientSupply();
    error ZeroAddress();
    error NotAuthorised();
    error NotOrganiser();
    error NotDisputeAuthority();
    error AlreadyCancelled();
    error InvalidEventEnd();
    error SalesClosed();
    error SlotUnclaimed();
    error NotSlotOwner();
    error TransferToSelf();
    error SignatureExpired();
    error EmptyManifestRef();
    error RenounceDisabled();
    error NotSponsor();
    /// @dev `windowResetsAt` is when the sponsor's window ends. If its cap is 0
    ///      the reset lifts nothing: read `sponsorMintAllowance(sponsor).perHour`
    ///      before retrying. If the last window had already ended, the call
    ///      opened a new one only in memory and reverted with it (audit 961
    ///      I-4): the value is when a window opened by that call would end, and
    ///      nothing was stored, so the next mint opens its own window.
    error MintCapExceeded(address sponsor, uint64 windowResetsAt);
    error TransferToLedger();
    /// @dev A signed terms action or seat move whose signature does not
    ///      recover to the event's organiser key: a wrong field, domain, stale
    ///      nonce or another key all land here, as in `NotSlotOwner`.
    error NotOrganiserKey();
    error SupplyUnchanged();
    error LengthMismatch();
    /// @dev A replacement list's slots must be strictly ascending, so none
    ///      appears twice.
    error SlotsNotAscending();
    error NotBearer();
    /// @dev A key someone keeps holds the slot (`held`), so it is beyond
    ///      replacement and the note.
    error SlotHeld();
    /// @dev The locked-key rule: a bearer slot that is not `held` cannot be
    ///      moved by its one-off key (see the header).
    error BearerSlotLocked();
    /// @dev A note submitted before the event's end.
    error NotYetEnded();
    /// @dev A note whose recipient is not the holder the fingerprint names, or
    ///      whose leaf list does not hash to the stored root.
    error HoldingMismatch();
    /// @dev A mint whose `holdingRoot` is zero.
    error ZeroHoldingRoot();
    /// @dev A replacement list entry whose `from` or `epoch` is not the slot's
    ///      now: the slot moved since the caller read it.
    error StaleReplacement();
    /// @dev A delegate's replacements would pass its approval's `budget` or the
    ///      event's ceiling (`REPLACE_CEILING_PERCENT`).
    error ReplacementBudgetExceeded();
    /// @dev The sender of `replaceApproved` was retired (`retireDelegate`), or
    ///      is or was a sponsor.
    error DelegateIsRetired();
    /// @dev `setAccountKey` naming a key the account has moved away from.
    error KeyAlreadyUsed();
    error BearerMintsOff();
    error AlreadyDisabled();
    /// @dev Never above the supply the event was registered with: more seats
    ///      than that is a new registration (a new ticket type).
    error SupplyAboveRegistered();
    /// @dev Later than `block.timestamp + MAX_SALES_EXTENSION`.
    error SalesEndTooFar();
    /// @dev A signed window (`deadline - issuedAt`) longer than
    ///      `MAX_TERMS_SIGNATURE_TTL`. Final: the window is signed.
    error DeadlineTooFar();
    /// @dev A signature whose `issuedAt` is still ahead of chain time.
    error SignatureNotYetValid();
    /// @dev A general-admission mint path called on a seated event.
    error SeatedEvent();
    /// @dev A seat path called on a general-admission event.
    error NotSeated();
    /// @dev A seat at or above the registered supply (`NO_SEAT` aside, where a
    ///      move accepts it).
    error InvalidSeat();
    /// @dev Another ticket holds the seat.
    error SeatTaken();
    /// @dev A seat move to the seat the ticket already has.
    error SeatUnchanged();

    // ── Modifiers ─────────────────────────────────────────────────────────────

    modifier onlyAuthorised() {
        _onlyAuthorised();
        _;
    }

    /// @dev Out of the modifier so its five uses share one copy (code size).
    function _onlyAuthorised() private view {
        if (!authorisedSponsors[msg.sender]) revert NotAuthorised();
    }

    modifier onlyDisputeAuthority() {
        if (msg.sender != disputeAuthority) revert NotDisputeAuthority();
        _;
    }

    // ── Constructor ───────────────────────────────────────────────────────────

    constructor(address initialOwner, address initialSponsor, uint32 initialSponsorPerHour)
        Ownable(initialOwner)
        EIP712("WoCoTicketLedger", "3")
    {
        disputeAuthority = initialOwner;

        _addSponsor(initialSponsor, initialSponsorPerHour);
        emit DisputeAuthorityUpdated(initialOwner);
    }

    // ── Event lifecycle ───────────────────────────────────────────────────────

    /**
     * @notice Register a new general-admission event. `registerSeatedEvent`
     *         registers a seated one.
     * @param organiser    The event's owner of record: the account that may
     *                     act on its terms directly and set the key of all its
     *                     events (`setAccountKey`). NOT the caller: in production
     *                     the caller is the platform's sponsor wallet
     *                     registering on the organiser's behalf.
     * @param organiserKey The key that signs the event's terms for the
     *                     organiser (see "Terms") until the organiser sets an
     *                     account key, which then replaces it on this event
     *                     too, even one registered after the move. Non-zero, never this
     *                     contract. The platform checks off chain that the
     *                     organiser holds it before registering; here it is an
     *                     assertion, like `organiser`.
     * @param supply       Total tickets. Must fit in uint64 and be non-zero.
     * @param manifestRef  Off-chain ticket-manifest commit. Must be non-zero.
     *                     Refused with its own `EmptyManifestRef`, not the
     *                     `ZeroAddress` a zero organiser gets, so a caller can
     *                     tell which argument was wrong.
     * @param eventEndTs   UNIX seconds; the on-chain sales cutoff. `claimFor`
     *                     reverts `SalesClosed` at or after this. Only ever
     *                     moves later (`extendSalesEnd`, while it has not
     *                     passed) — see the monotonicity note above.
     *                     It is CHAIN time (audit 961 M-2). Version 3 targets
     *                     Base, whose own stack keeps the OP Stack's rule (Base
     *                     derivation spec): block timestamps are whole seconds
     *                     and never go back, never below the L1 origin
     *                     block's time, and past origin + 1800 s only empty
     *                     blocks are valid (the max sequencer drift, a
     *                     constant since the Fjord upgrade). That is all this
     *                     contract relies on: it never reads `block.number`
     *                     and assumes no block interval (audit 1286 I-8).
     *                     So chain time runs at most 30 minutes ahead of
     *                     L1, and behind real time only while the chain itself
     *                     is behind: this cutoff can arrive up to 30 minutes
     *                     early, or late while the chain lags. (Version 2's
     *                     Arbitrum clock could sit ~24h off.) The platform
     *                     enforces the real cutoff off chain, before any charge;
     *                     this is the backstop. Nothing that moves money may
     *                     rely on this value finer than hours: release delays
     *                     belong in days. A late clock only delays a release,
     *                     which is safe. Re-read this before deploying to a
     *                     chain with another clock rule.
     */
    function registerEvent(
        address organiser,
        address organiserKey,
        uint64  supply,
        bytes32 manifestRef,
        uint64  eventEndTs
    ) external returns (bytes32 eventId) {
        eventId = _register(organiser, organiserKey, supply, manifestRef, eventEndTs, false);
    }

    /**
     * @notice Register a new SEATED event: `supply` seats, indices
     *         `0 .. supply - 1`, every ticket minted with one
     *         (`batchClaimSeats`, `batchClaimSeatsBearer`). The labels are
     *         committed off chain by `manifestRef`. Same arguments and checks
     *         as `registerEvent`, which stays byte-identical, so the server's
     *         registration walk and `Registered` read both kinds alike.
     */
    function registerSeatedEvent(
        address organiser,
        address organiserKey,
        uint64  supply,
        bytes32 manifestRef,
        uint64  eventEndTs
    ) external returns (bytes32 eventId) {
        eventId = _register(organiser, organiserKey, supply, manifestRef, eventEndTs, true);
        emit Seated(eventId);
    }

    function _register(
        address organiser,
        address organiserKey,
        uint64  supply,
        bytes32 manifestRef,
        uint64  eventEndTs,
        bool    seated
    ) private returns (bytes32 eventId) {
        if (organiser == address(0))       revert ZeroAddress();
        if (organiserKey == address(0))    revert ZeroAddress();
        // The ledger signs nothing and never calls itself, so a key or an
        // organiser set to it could never act (audit 1155 I-8).
        if (organiserKey == address(this)) revert TransferToLedger();
        if (organiser == address(this))    revert TransferToLedger();
        if (supply == 0)                   revert InsufficientSupply();
        if (manifestRef == bytes32(0))     revert EmptyManifestRef();
        if (eventEndTs <= block.timestamp) revert InvalidEventEnd();

        // DOMAIN-SEPARATED by chain and contract, then keyed by the registrant.
        //
        // WoCoEventV2 hashed only (msg.sender, nonce). That makes an id
        // ambiguous about WHICH deployment it belongs to, and two concrete
        // collisions follow from it:
        //   · A successor contract registering from the same sponsor wallet
        //     reproduces the predecessor's ids exactly, because its nonce
        //     starts at 0 again. Ids stored off chain (Swarm feeds outlive any
        //     migration) would then resolve against the new contract and, once
        //     its count passed them, silently return a DIFFERENT event.
        //   · The same contract deployed to two chains yields identical ids —
        //     already true of V1 on Base Sepolia and Arbitrum Sepolia.
        //
        // Including `block.chainid` and `address(this)` makes an id unique per
        // (chain, contract, registrant, nonce), so those collisions are not
        // merely unlikely but unrepresentable. This is the same discipline as
        // the EIP-712 domain separators used elsewhere in the platform, and it
        // is why the fix is structural rather than a rule about never reusing
        // a sponsor wallet — a rule that holds only until someone forgets it.
        //
        // The off-chain mirror of this formula lives in the server's
        // `deriveEventId` (lib/event/onchain-registry.ts). Changing one without
        // the other makes the registration walk silently find nothing, which
        // reads as "never registered" and re-broadcasts a duplicate. Both kinds
        // share the one counter, so a seated id never collides with a GA one.
        eventId = keccak256(
            abi.encode(block.chainid, address(this), msg.sender, registrantNonce[msg.sender]++)
        );

        _events[eventId] = Event({
            totalSupply:  supply,
            nextSlot:     0,
            eventEndTs:   eventEndTs,
            exists:       true,
            cancelled:    false,
            seated:       seated,
            bearerMinted: 0,
            organiser:    organiser,
            registeredSupply: supply,
            manifestRef:  manifestRef,
            organiserKey: organiserKey
        });

        emit Registered(eventId, organiser, msg.sender, supply, manifestRef, eventEndTs);
        emit OrganiserKeySet(eventId, address(0), organiserKey);
    }

    // ── Mint paths (authorised sponsors only) ─────────────────────────────────

    /**
     * @notice Mint a single slot. Authorised sponsors only. No funds move here
     *         — whoever called has already settled payment on their own side.
     * @param eventId  The event to mint in.
     * @param to       The slot's first holder. Cannot be zero: `owner ==
     *                 address(0)` is how this contract encodes "never claimed".
     *                 Named `to`, not `owner`, so it cannot shadow
     *                 `Ownable.owner()` — under that name a later edit reaching
     *                 for the contract's owner in this body would silently get
     *                 the buyer instead.
     * @param orderRef Off-chain order commit, stored once for the batch and
     *                 returned by `getSlotData`.
     * @param holdingRoot The batch's receipt fingerprint (see "The
     *                 fingerprint"): one leaf, the buyer's. Never zero; a sale
     *                 without receipts passes a random value.
     */
    function claimFor(bytes32 eventId, address to, bytes32 orderRef, bytes32 holdingRoot)
        external
        onlyAuthorised
        returns (uint256 slot)
    {
        if (holdingRoot == bytes32(0)) revert ZeroHoldingRoot();
        if (to == address(0)) revert ZeroAddress();
        // Same sink as `_transfer` refuses, by the mint road (audit 960 M-1).
        if (to == address(this)) revert TransferToLedger();
        Event storage ev = _events[eventId];
        if (!ev.exists)                       revert EventNotFound();
        // A seatless ticket must never exist on a seated event.
        if (ev.seated)                        revert SeatedEvent();
        if (ev.cancelled)                     revert AlreadyCancelled();
        if (block.timestamp >= ev.eventEndTs) revert SalesClosed();
        if (ev.nextSlot >= ev.totalSupply)    revert InsufficientSupply();
        _consumeMintAllowance(1);

        uint64 first = ev.nextSlot;
        slot = uint256(first);
        // safe: first < totalSupply ≤ uint64.max
        unchecked { ev.nextSlot = first + 1; }

        _slots[eventId][slot] = Slot({owner: to, batchFirstSlot: first, bearer: false, held: false});
        _batchOrderRef[eventId][first] = orderRef;
        _batchClaimer[eventId][first]  = msg.sender;
        _batchHoldingRoot[eventId][first] = holdingRoot;

        emit SlotClaimed(eventId, slot, to, msg.sender, orderRef);
    }

    /**
     * @notice Mint N contiguous slots in one call. Authorised sponsors only.
     * @param eventId  The event to mint in.
     * @param owners   One first holder per slot, in slot order; none may be
     *                 zero. The loop binds each to `to`, not `owner`, for the
     *                 shadowing reason given on `claimFor`.
     * @param orderRef Stored once for the whole batch: every slot in it
     *                 resolves to this ref, and to the calling sponsor as
     *                 `claimer`.
     * @param holdingRoot The batch's receipt fingerprint: leaf `i` is slot
     *                 `firstSlot + i`'s buyer values, one per owner. Never zero.
     */
    function batchClaimFor(
        bytes32 eventId,
        address[] calldata owners,
        bytes32 orderRef,
        bytes32 holdingRoot
    ) external onlyAuthorised returns (uint256 firstSlot) {
        firstSlot = _claimBatch(eventId, owners, orderRef, holdingRoot, false, false);
    }

    /**
     * @notice Mint N contiguous BEARER slots: tickets whose key the platform
     *         does not keep (the card checkout's one-off keys). Only bearer
     *         slots can be replaced or handed over, and their one-off keys can
     *         move nothing (the locked-key rule). Card sales mint ONLY here or
     *         through `batchClaimSeatsBearer`. Authorised sponsors only, until
     *         `disableBearerMints`.
     * @dev Same checks and logs as `batchClaimFor`; the only difference is the
     *      `bearer` bit, read back through `getSlotFlags`.
     */
    function batchClaimBearer(
        bytes32 eventId,
        address[] calldata owners,
        bytes32 orderRef,
        bytes32 holdingRoot
    ) external onlyAuthorised returns (uint256 firstSlot) {
        if (bearerMintsDisabled) revert BearerMintsOff();
        firstSlot = _claimBatch(eventId, owners, orderRef, holdingRoot, true, false);
    }

    /**
     * @notice Mint N contiguous slots of a SEATED event, slot `firstSlot + i`
     *         to `owners[i]` in seat `seats[i]`. Authorised sponsors only.
     * @dev Slots stay sequential, exactly as on a general-admission event; the
     *      seat is recorded beside the slot. Each seat must be below the
     *      registered supply and free (`SeatTaken`), including against an
     *      earlier entry of the same batch. Below the REGISTERED supply, not
     *      the current one: a lowered supply caps how many tickets sell, never
     *      which seats may be chosen.
     */
    function batchClaimSeats(
        bytes32 eventId,
        address[] calldata owners,
        uint256[] calldata seats,
        bytes32 orderRef,
        bytes32 holdingRoot
    ) external onlyAuthorised returns (uint256 firstSlot) {
        firstSlot = _claimSeats(eventId, owners, seats, orderRef, holdingRoot, false);
    }

    /// @notice `batchClaimSeats` minting BEARER slots, as `batchClaimBearer`.
    ///         Until `disableBearerMints`.
    function batchClaimSeatsBearer(
        bytes32 eventId,
        address[] calldata owners,
        uint256[] calldata seats,
        bytes32 orderRef,
        bytes32 holdingRoot
    ) external onlyAuthorised returns (uint256 firstSlot) {
        if (bearerMintsDisabled) revert BearerMintsOff();
        firstSlot = _claimSeats(eventId, owners, seats, orderRef, holdingRoot, true);
    }

    function _claimSeats(
        bytes32 eventId,
        address[] calldata owners,
        uint256[] calldata seats,
        bytes32 orderRef,
        bytes32 holdingRoot,
        bool bearer
    ) private returns (uint256 firstSlot) {
        if (seats.length != owners.length) revert LengthMismatch();
        firstSlot = _claimBatch(eventId, owners, orderRef, holdingRoot, bearer, true);
        _assignSeats(eventId, seats, firstSlot);
    }

    /// @dev Slot `firstSlot + i` takes seat `seats[i]`; each must be a seat of
    ///      the event and free, including against an earlier entry.
    function _assignSeats(bytes32 eventId, uint256[] calldata seats, uint256 firstSlot) private {
        uint256 n = seats.length;
        uint64 seatCount = _events[eventId].registeredSupply;
        for (uint256 i; i < n;) {
            uint256 seat = seats[i];
            if (seat >= seatCount) revert InvalidSeat();
            _takeSeat(eventId, seat);
            uint256 s;
            // safe: firstSlot + i < totalSupply < 2^64, checked in _claimBatch
            unchecked { s = firstSlot + i; }
            // forge-lint: disable-next-line(unsafe-typecast)
            _seatOf[eventId][s] = uint64(seat) + 1; // safe: seat < registeredSupply <= 2^64 - 1
            emit SeatAssigned(eventId, s, seat);
            // safe: i < n <= 100
            unchecked { ++i; }
        }
    }

    /// @dev Sets the seat's bit, refusing one already set.
    function _takeSeat(bytes32 eventId, uint256 seat) private {
        uint256 bit = uint256(1) << (seat & 255);
        uint256 word = _seatTaken[eventId][seat >> 8];
        if (word & bit != 0) revert SeatTaken();
        _seatTaken[eventId][seat >> 8] = word | bit;
    }

    /// @dev Clears the seat's bit and bumps its `seatNonces`, so a signed move
    ///      into it made while it was held stays dead. Only called for a seat a
    ///      ticket holds.
    function _freeSeat(bytes32 eventId, uint256 seat) private {
        _seatTaken[eventId][seat >> 8] &= ~(uint256(1) << (seat & 255));
        unchecked { ++seatNonces[eventId][seat]; }
    }

    /// @dev The checks every batch mint shares, the supply bound aside. Charges
    ///      `n` to the caller's hourly cap.
    function _openForMint(bytes32 eventId, uint256 n) private returns (Event storage ev) {
        if (n == 0)  revert BatchEmpty();
        if (n > MAX_BATCH) revert BatchTooLarge();
        ev = _events[eventId];
        if (!ev.exists)                       revert EventNotFound();
        if (ev.cancelled)                     revert AlreadyCancelled();
        if (block.timestamp >= ev.eventEndTs) revert SalesClosed();
        _consumeMintAllowance(n);
    }

    /// @dev `seatPath` is true for the seat mints only: each path refuses the
    ///      other kind of event, so no seatless ticket exists on a seated event
    ///      and no seat on a general-admission one.
    function _claimBatch(
        bytes32 eventId,
        address[] calldata owners,
        bytes32 orderRef,
        bytes32 holdingRoot,
        bool bearer,
        bool seatPath
    ) private returns (uint256 firstSlot) {
        if (holdingRoot == bytes32(0)) revert ZeroHoldingRoot();
        uint256 n = owners.length;
        Event storage ev = _openForMint(eventId, n);
        if (ev.seated != seatPath) {
            if (seatPath) revert NotSeated();
            revert SeatedEvent();
        }
        uint64 first = ev.nextSlot;
        firstSlot = uint256(first);
        // safe: first < 2^64 and n <= 100, so the uint256 sum cannot overflow
        unchecked {
            if (firstSlot + n > ev.totalSupply) revert InsufficientSupply();
        }

        _batchOrderRef[eventId][first] = orderRef;
        _batchClaimer[eventId][first]  = msg.sender;
        _batchHoldingRoot[eventId][first] = holdingRoot;

        _writeSlots(eventId, owners, first, orderRef, bearer);

        // safe: first + n <= totalSupply <= uint64.max, checked above; n <= 100 fits uint64
        // forge-lint: disable-next-line(unsafe-typecast)
        unchecked { ev.nextSlot = first + uint64(n); }
        // Checked: 2^40 card tickets on one event is out of reach, and reverts.
        // forge-lint: disable-next-line(unsafe-typecast)
        if (bearer) ev.bearerMinted += uint40(n);
    }

    /// @dev Slot `first + i` to `owners[i]`, in batch `first`.
    function _writeSlots(
        bytes32 eventId,
        address[] calldata owners,
        uint64 first,
        bytes32 orderRef,
        bool bearer
    ) private {
        uint256 n = owners.length;
        for (uint256 i; i < n;) {
            address to = owners[i];
            if (to == address(0)) revert ZeroAddress();
            if (to == address(this)) revert TransferToLedger();
            uint256 s;
            // safe: first + i < first + n <= totalSupply < 2^64
            unchecked { s = uint256(first) + i; }
            _slots[eventId][s] = Slot({owner: to, batchFirstSlot: first, bearer: bearer, held: false});
            emit SlotClaimed(eventId, s, to, msg.sender, orderRef);
            // safe: i < n <= 100
            unchecked { ++i; }
        }
    }

    // ── Terms: supply, sales cutoff, cancellation, the organiser key ──────────

    /**
     * @notice Set the event's supply: fewer tickets for a smaller venue, and
     *         back up again, never above the supply it was registered with.
     *         The ORGANISER only: its account (`organiser`) or its organiser
     *         key, sending this call. `setSupplyWithSignature` takes the key's
     *         signature instead, so anyone can submit it.
     * @dev An absolute value, not a delta, so a retried transaction changes
     *      nothing twice. Never below the slots minted (a sold ticket is never
     *      taken back), never 0, and never above `registeredSupply`: the
     *      edition commitment (`manifestRef`) has a leaf for exactly that many,
     *      so a ticket past it is one the door has no edition for (audit 1059
     *      L-1). More than that is a new registration. Refused once cancelled
     *      (terminal) or past the sales cutoff. On a seated event it caps how
     *      many seats sell, never which.
     */
    function setSupply(bytes32 eventId, uint64 supply) external {
        _setSupply(_directTerms(eventId), eventId, supply);
    }

    /// @notice `setSupply` on the organiser key's EIP-712 signature over
    ///         `setSupplyDigest(eventId, supply, issuedAt, deadline)`. Anyone
    ///         may submit.
    function setSupplyWithSignature(
        bytes32 eventId,
        uint64 supply,
        uint256 issuedAt,
        uint256 deadline,
        bytes calldata signature
    ) external {
        _checkWindow(issuedAt, deadline);
        Event storage ev = _signedTerms(eventId, setSupplyDigest(eventId, supply, issuedAt, deadline), signature);
        _setSupply(ev, eventId, supply);
    }

    function _setSupply(Event storage ev, bytes32 eventId, uint64 supply) private {
        if (ev.cancelled)                     revert AlreadyCancelled();
        if (block.timestamp >= ev.eventEndTs) revert SalesClosed();
        if (supply == ev.totalSupply)         revert SupplyUnchanged();
        if (supply == 0 || supply < ev.nextSlot) revert InsufficientSupply();
        if (supply > ev.registeredSupply)     revert SupplyAboveRegistered();

        unchecked { ++_termsNonces[eventId]; }
        uint64 previous = ev.totalSupply;
        ev.totalSupply = supply;
        emit SupplySet(eventId, previous, supply);
    }

    /**
     * @notice Move the sales cutoff LATER, for a postponed event, while it is
     *         still open. The ORGANISER only, as `setSupply`;
     *         `extendSalesEndWithSignature` takes the key's signature. Never
     *         earlier: see the monotonicity note in the header.
     * @dev Refused once the cutoff has passed (audit 1059 L-4): the cutoff is
     *      the event's real end, so a postponement is known before it, and an
     *      event that is over is registered again rather than reopened. At most
     *      `MAX_SALES_EXTENSION` ahead of now (audit 1059 M-1), per call: the
     *      organiser can call again (audit 1060 L-1, see the header). Ask for
     *      it with margin: chain time can run ahead of or behind the wall clock
     *      (see `registerEvent`'s `eventEndTs`), and `SalesClosed` is final.
     */
    function extendSalesEnd(bytes32 eventId, uint64 eventEndTs) external {
        _extendSalesEnd(_directTerms(eventId), eventId, eventEndTs);
    }

    /// @notice `extendSalesEnd` on the organiser key's EIP-712 signature over
    ///         `extendSalesEndDigest(eventId, eventEndTs, issuedAt, deadline)`.
    function extendSalesEndWithSignature(
        bytes32 eventId,
        uint64 eventEndTs,
        uint256 issuedAt,
        uint256 deadline,
        bytes calldata signature
    ) external {
        _checkWindow(issuedAt, deadline);
        Event storage ev =
            _signedTerms(eventId, extendSalesEndDigest(eventId, eventEndTs, issuedAt, deadline), signature);
        _extendSalesEnd(ev, eventId, eventEndTs);
    }

    function _extendSalesEnd(Event storage ev, bytes32 eventId, uint64 eventEndTs) private {
        if (ev.cancelled)                     revert AlreadyCancelled();
        if (block.timestamp >= ev.eventEndTs) revert SalesClosed();
        // With the cutoff still ahead, later than it is later than now.
        if (eventEndTs <= ev.eventEndTs)      revert InvalidEventEnd();
        if (eventEndTs > block.timestamp + MAX_SALES_EXTENSION) revert SalesEndTooFar();

        unchecked { ++_termsNonces[eventId]; }
        uint64 previous = ev.eventEndTs;
        ev.eventEndTs = eventEndTs;
        emit SalesEndExtended(eventId, previous, eventEndTs);
    }

    /**
     * @notice Set the caller's ACCOUNT KEY: from now on the organiser key of
     *         EVERY event naming the caller as organiser, registered before
     *         this call or after it. Only an account sets its own; the key
     *         itself cannot move the key.
     * @dev The rotation at a passkey removal: the account adds this one call
     *      to the same operation that moves its key ring, so the old key and
     *      the new one swap with nothing in between, on every event at once,
     *      with nothing to find or list. Bumps the account's epoch, which is
     *      part of every one of its events' `termsNonces`, so every signature
     *      the old key made, terms, seat move, replacement or approval, is
     *      dead. A key moved away from can never be set again
     *      (`KeyAlreadyUsed`, audit 1286 L-4): rotation is revocation, and a
     *      returning key would re-arm every device that kept it, and every
     *      signature it made for a value ahead of the chain. The account's
     *      own address is exempt (retiring the key to it is a lever the
     *      account may pull more than once; it names no other party). Not
     *      covered: a REGISTRATION key never set as an account key (audit 1290
     *      L-1). An account must not set one it has moved away from. The app
     *      sets its first key before its first move, which records that one
     *      key only: an account whose events named several registration keys
     *      would leave the others unrecorded, so the app registers every event
     *      under the account's current key. Recording at registration is not
     *      an option: anyone may register, so a stranger could then burn an
     *      account's keys. The FIRST call spends an epoch even when it names
     *      the key the registrations already use, since the stored account
     *      key is still zero (audit 1290 I-4): every pending organiser
     *      signature and approval of the account dies with it, so the app
     *      makes it before issuing any, or inside a key move. A call naming the
     *      current account key is a no-op (no epoch spent), never a revert:
     *      this call rides inside the passkey-removal operation (audit 960
     *      I-3's rule for an emergency lever), which must be atomic, so a
     *      refusal here undoes the key-ring move with it. For a real key, the
     *      one revert that remains is `KeyAlreadyUsed` (audit 1290 L-2), and it undoes
     *      the move in the same way: a client must derive each new key from
     *      fresh entropy, never from anything an earlier key came from, and
     *      must simulate the operation before sending it. Once set, an account
     *      key is never cleared, so an account never falls back to the keys
     *      its registrations named. `revokeSignatures` does not cure a leaked
     *      CURRENT key: only a move does.
     */
    function setAccountKey(address key) external {
        if (key == address(0))      revert ZeroAddress();
        if (key == address(this))   revert TransferToLedger();
        AccountKey storage a = _accountKeys[msg.sender];
        address previous = a.key;
        if (previous == key) return;
        if (key != msg.sender) {
            if (_usedAccountKeys[msg.sender][key]) revert KeyAlreadyUsed();
            _usedAccountKeys[msg.sender][key] = true;
        }
        a.key = key;
        // safe: 2^64 moves, each a transaction by the account itself
        unchecked { ++a.epoch; }
        emit AccountKeySet(msg.sender, previous, key);
    }

    /// @notice `account`'s account key (zero if it never set one) and how many
    ///         times it has moved it.
    function accountKey(address account) external view returns (address key, uint64 epoch) {
        AccountKey storage a = _accountKeys[account];
        return (a.key, a.epoch);
    }

    /// @notice What an organiser signature for `eventId` commits to: the
    ///         event's own counter (each terms write, `revokeSignatures`) plus
    ///         its organiser's account-key epoch (each `setAccountKey`). Both
    ///         only rise, so a value once passed never returns. The guarantee
    ///         is for a signature made at the value current when it was
    ///         signed, as the app always does: one signed for a value ahead
    ///         stands until the chain reaches it, by whichever writes.
    function termsNonces(bytes32 eventId) public view returns (uint256) {
        // safe: two counters each bumped by one per paid transaction
        unchecked { return _termsNonces[eventId] + _accountKeys[_events[eventId].organiser].epoch; }
    }

    /// @dev An event's organiser key: its organiser's account key once set,
    ///      else the key its registration named.
    function _keyOf(Event storage ev) private view returns (address key) {
        key = _accountKeys[ev.organiser].key;
        if (key == address(0)) key = ev.organiserKey;
    }

    /**
     * @notice Void every organiser-signed action and seat move for the event
     *         that has not landed yet, and change nothing else. The ORGANISER
     *         only, as `setSupply`; `revokeSignaturesWithSignature` takes the
     *         key's signature. The app's "cancel" on a change still being saved.
     * @dev Consumes `termsNonces` (audit 1153 L-1), the bulk cancel signed
     *      approvals carry elsewhere (a counter, as an order book's). A holder's
     *      own signed `transferSlot` is untouched: it is the holder's, not the
     *      organiser's. Not refused once cancelled or past the cutoff: it can
     *      only take power away, so it never fails on an old event.
     */
    function revokeSignatures(bytes32 eventId) external {
        _directTerms(eventId);
        _revoke(eventId, msg.sender);
    }

    /// @notice `revokeSignatures` on the organiser key's EIP-712 signature over
    ///         `revokeSignaturesDigest(eventId, issuedAt, deadline)`. Anyone may
    ///         submit.
    function revokeSignaturesWithSignature(
        bytes32 eventId,
        uint256 issuedAt,
        uint256 deadline,
        bytes calldata signature
    ) external {
        _checkWindow(issuedAt, deadline);
        Event storage ev =
            _signedTerms(eventId, revokeSignaturesDigest(eventId, issuedAt, deadline), signature);
        _revoke(eventId, _keyOf(ev));
    }

    /// @dev `by` is who revoked: the caller on the direct path, the organiser
    ///      key on the signed one (never the submitter).
    function _revoke(bytes32 eventId, address by) private {
        unchecked { ++_termsNonces[eventId]; }
        emit SignaturesRevoked(eventId, by);
    }

    /// @dev The direct terms path: the organiser's account, or its key, sends
    ///      the call.
    function _directTerms(bytes32 eventId) private view returns (Event storage ev) {
        ev = _events[eventId];
        if (!ev.exists) revert EventNotFound();
        if (msg.sender != ev.organiser && msg.sender != _keyOf(ev)) revert NotOrganiser();
    }

    /// @dev The signed terms path: the signature must recover to the event's
    ///      organiser key. EOA signatures only (see "No reentrancy guard").
    function _signedTerms(bytes32 eventId, bytes32 digest, bytes calldata signature)
        private
        view
        returns (Event storage ev)
    {
        ev = _events[eventId];
        if (!ev.exists) revert EventNotFound();
        if (ECDSA.recoverCalldata(digest, signature) != _keyOf(ev)) revert NotOrganiserKey();
    }

    /// @dev Every signed terms action, seat move and one-off replacement:
    ///      inside the window it names, and that window no longer than
    ///      `MAX_TERMS_SIGNATURE_TTL`.
    function _checkWindow(uint256 issuedAt, uint256 deadline) private view {
        _checkWindowWithin(issuedAt, deadline, MAX_TERMS_SIGNATURE_TTL);
    }

    /// @dev In this order, so `deadline - issuedAt` cannot underflow.
    function _checkWindowWithin(uint256 issuedAt, uint256 deadline, uint256 maxWindow) private view {
        if (block.timestamp > deadline) revert SignatureExpired();
        if (issuedAt > block.timestamp) revert SignatureNotYetValid();
        if (deadline - issuedAt > maxWindow) revert DeadlineTooFar();
    }

    // ── Seats ─────────────────────────────────────────────────────────────────

    /**
     * @notice Move a BEARER ticket of a seated event to seat `toSeat`. For a
     *         card ticket, whose key nobody holds: a wheelchair space, a broken
     *         seat. The ORGANISER only, its account or key sending this call;
     *         `reseatBearerWithSignature` takes the key's signature instead, so
     *         anyone can submit it. Until `disableBearerMints`.
     * @dev The slot must be bearer and not handed over (`held`): a card ticket
     *      the organiser may also replace. No sponsor can move a seat. `toSeat`
     *      is a free seat, or `NO_SEAT` to empty it for a move to another band
     *      (a separate event: mint the new ticket there). The QR is unchanged.
     *      Consumes the slot's transfer nonce, not its `slotEpochs`, so the
     *      buyer's note survives. No cap charge: it appends nothing. Refused
     *      once cancelled or past the cutoff.
     */
    function reseatBearer(bytes32 eventId, uint256 slot, uint256 toSeat) external {
        if (bearerMintsDisabled) revert BearerMintsOff();
        _reseatBearer(_directTerms(eventId), eventId, slot, toSeat);
    }

    /// @notice `reseatBearer` on the organiser key's signature over
    ///         `reseatBearerDigest(eventId, slot, toSeat, issuedAt, deadline)`.
    ///         Anyone may submit.
    function reseatBearerWithSignature(
        bytes32 eventId,
        uint256 slot,
        uint256 toSeat,
        uint256 issuedAt,
        uint256 deadline,
        bytes calldata organiserSig
    ) external {
        if (bearerMintsDisabled) revert BearerMintsOff();
        _checkWindow(issuedAt, deadline);
        bytes32 digest = reseatBearerDigest(eventId, slot, toSeat, issuedAt, deadline);
        _reseatBearer(_signedTerms(eventId, digest, organiserSig), eventId, slot, toSeat);
    }

    function _reseatBearer(Event storage ev, bytes32 eventId, uint256 slot, uint256 toSeat) private {
        Slot storage sd = _slots[eventId][slot];
        if (sd.owner == address(0)) revert SlotUnclaimed();
        if (!sd.bearer) revert NotBearer();
        if (sd.held) revert SlotHeld();
        _reseat(ev, eventId, slot, toSeat);
    }

    /**
     * @notice Move a ticket a holder keeps to seat `toSeat`: the holder signs
     *         `reseatDigest(eventId, slot, toSeat, issuedAt, deadline)` (the
     *         ticket is theirs), and the ORGANISER consents by sending this
     *         call, its account or key (the seat map is the organiser's).
     *         `reseatWithSignature` takes the organiser key's signature over the
     *         same digest instead, so anyone can submit it.
     * @dev Two-party on purpose: a holder alone could take any free seat,
     *      including ones the organiser holds back off chain, and an organiser
     *      alone could move a ticket someone holds the key to. Refused for a
     *      bearer slot not yet handed over (`BearerSlotLocked`, the locked-key
     *      rule, before the holder's signature is read): its one-off key
     *      consents to nothing, and the organiser moves it with `reseatBearer`.
     *      Sets `held`. A card ticket never gets through: refused until its
     *      note, which lands only after the end, when seats no longer move
     *      (`_reseat`'s `SalesClosed`). The digest is this
     *      path's own type, so an organiser's signature for it cannot be
     *      submitted through `reseatBearerWithSignature` (audit 1152 L-1).
     *      Survives `disableBearerMints`. EOA holders only, as
     *      `transferSlotWithSignature`.
     */
    function reseat(
        bytes32 eventId,
        uint256 slot,
        uint256 toSeat,
        uint256 issuedAt,
        uint256 deadline,
        bytes calldata holderSig
    ) external {
        _checkWindow(issuedAt, deadline);
        Event storage ev = _directTerms(eventId);
        _reseatHeld(ev, eventId, slot, toSeat, reseatDigest(eventId, slot, toSeat, issuedAt, deadline), holderSig);
    }

    /// @notice `reseat` on the organiser key's signature over the same
    ///         `reseatDigest` the holder signs. Anyone may submit.
    function reseatWithSignature(
        bytes32 eventId,
        uint256 slot,
        uint256 toSeat,
        uint256 issuedAt,
        uint256 deadline,
        bytes calldata organiserSig,
        bytes calldata holderSig
    ) external {
        _checkWindow(issuedAt, deadline);
        bytes32 digest = reseatDigest(eventId, slot, toSeat, issuedAt, deadline);
        Event storage ev = _signedTerms(eventId, digest, organiserSig);
        _reseatHeld(ev, eventId, slot, toSeat, digest, holderSig);
    }

    function _reseatHeld(
        Event storage ev,
        bytes32 eventId,
        uint256 slot,
        uint256 toSeat,
        bytes32 digest,
        bytes calldata holderSig
    ) private {
        Slot storage sd = _lockedKeyCheck(eventId, slot);
        if (ECDSA.recoverCalldata(digest, holderSig) != sd.owner) revert NotSlotOwner();
        sd.held = true;
        _reseat(ev, eventId, slot, toSeat);
    }

    /// @dev A claimed slot whose holder may consent: refused, before the
    ///      holder's signature is read, for a bearer slot not handed over
    ///      (the locked-key rule).
    function _lockedKeyCheck(bytes32 eventId, uint256 slot) private view returns (Slot storage sd) {
        sd = _slots[eventId][slot];
        if (sd.owner == address(0)) revert SlotUnclaimed();
        if (sd.bearer && !sd.held) revert BearerSlotLocked();
    }

    /// @dev The move both seat paths share, after their authorisation.
    function _reseat(Event storage ev, bytes32 eventId, uint256 slot, uint256 toSeat) private {
        if (!ev.seated)                       revert NotSeated();
        if (ev.cancelled)                     revert AlreadyCancelled();
        if (block.timestamp >= ev.eventEndTs) revert SalesClosed();

        uint64 stored = _seatOf[eventId][slot];
        uint256 fromSeat = stored == 0 ? NO_SEAT : uint256(stored) - 1;
        if (toSeat == fromSeat) revert SeatUnchanged();

        if (fromSeat != NO_SEAT) _freeSeat(eventId, fromSeat);
        if (toSeat == NO_SEAT) {
            _seatOf[eventId][slot] = 0;
        } else {
            if (toSeat >= ev.registeredSupply) revert InvalidSeat();
            _takeSeat(eventId, toSeat);
            // forge-lint: disable-next-line(unsafe-typecast)
            _seatOf[eventId][slot] = uint64(toSeat) + 1; // safe: toSeat < registeredSupply <= 2^64 - 1
        }
        unchecked { ++transferNonces[eventId][slot]; }

        emit SlotReseated(eventId, slot, fromSeat, toSeat);
    }

    // ── Replacement: the organiser's (see "Replacement" in the header) ────────

    /// @notice One entry of a replacement list (`replace`, `replaceApproved`):
    ///         slot `slot` goes to `to`. `from` and `epoch` are the slot's owner
    ///         and `slotEpochs` as the caller read them, so a call raced by any
    ///         other move reverts `StaleReplacement` rather than swap a ticket
    ///         it did not mean to. `leaf` as on `ReplaceSlot`: zero keeps the
    ///         slot's CURRENT fingerprint (an earlier replacement's leaf if one
    ///         was stored, else the order's), non-zero stores a corrected
    ///         buyer's; to return to the order's, pass its leaf. `to` must be a
    ///         plain key (see "The note").
    struct Replacement {
        uint256 slot;
        address from;
        uint256 epoch;
        address to;
        bytes32 leaf;
    }

    /// @notice The standing approval as `replaceApproved` takes it: the fields
    ///         of `ReplaceApproval` the caller supplies. The event is the call's
    ///         and the delegate is its sender.
    struct ReplaceApprovalTerms {
        uint32  budget;
        uint256 issuedAt;
        uint256 deadline;
    }

    /**
     * @notice Replace bearer slots, all or nothing: `items[i].slot` goes to
     *         `items[i].to`, with `items[i].leaf`. The ORGANISER only, its
     *         account or key sending this call; `replaceWithSignature` takes the
     *         key's signature for one slot instead. Same index, so the same
     *         edition, the same seat, and no supply used.
     * @dev `items` strictly ascending by slot, at most `MAX_BATCH`. No budget:
     *      the organiser's own swaps are bounded only by the rules every swap
     *      shares (`_replaceOne`). `SlotReplaced.by` is the caller.
     */
    function replace(bytes32 eventId, Replacement[] calldata items) external {
        _replaceList(_directTerms(eventId), eventId, items, msg.sender, address(0));
    }

    /**
     * @notice Replace ONE bearer slot on the organiser key's EIP-712 signature
     *         over `replaceSlotDigest(eventId, slot, to, leaf, issuedAt,
     *         deadline)`: the organiser's one tap. Anyone may submit.
     * @dev The digest names the slot's owner and `slotEpochs` now, so the
     *      signature dies once the slot moves, and `termsNonces`, so it dies on
     *      a terms write or key move. Its window is at most `MAX_TERMS_SIGNATURE_TTL`.
     *      `SlotReplaced.by` is the organiser key.
     */
    function replaceWithSignature(
        bytes32 eventId,
        uint256 slot,
        address to,
        bytes32 leaf,
        uint256 issuedAt,
        uint256 deadline,
        bytes calldata signature
    ) external {
        _checkWindow(issuedAt, deadline);
        Event storage ev =
            _signedTerms(eventId, replaceSlotDigest(eventId, slot, to, leaf, issuedAt, deadline), signature);
        _openForReplace(ev);
        _replaceOne(eventId, slot, _slots[eventId][slot].owner, to, leaf, _keyOf(ev), address(0));
    }

    /**
     * @notice Replace bearer slots as the organiser's DELEGATE: the sender must
     *         be the delegate named in the organiser key's standing approval,
     *         signed over `replaceApprovalDigest(eventId, msg.sender, budget,
     *         issuedAt, deadline)`. Otherwise as `replace`.
     * @dev Counted CUMULATIVELY per event and delegate (`replacementsUsed`),
     *      never per approval, so a re-signed approval can raise the limit and
     *      never refills what was used. The total stays within the approval's
     *      `budget` and within `REPLACE_CEILING_PERCENT`% of the CARD tickets
     *      minted so far (`bearerMinted`), at least 1, per delegate. The
     *      approval's window is at most `MAX_REPLACE_APPROVAL_TTL`, refused
     *      while its `issuedAt` is still ahead, dead on a terms write or key
     *      move (`termsNonces`; the organiser's own replacements and seat moves
     *      do not end it) and once the delegate is retired (`retireDelegate`)
     *      or was ever a sponsor. `SlotReplaced.by` is the
     *      organiser key, `delegate` the sender. Signing a smaller budget does
     *      not lower a larger one still alive: to lower or end a delegate's
     *      budget, `revokeSignatures` first.
     */
    function replaceApproved(
        bytes32 eventId,
        Replacement[] calldata items,
        ReplaceApprovalTerms calldata approval,
        bytes calldata organiserSig
    ) external {
        if (retiredDelegates[msg.sender]) revert DelegateIsRetired();
        _checkWindowWithin(approval.issuedAt, approval.deadline, MAX_REPLACE_APPROVAL_TTL);
        Event storage ev = _signedTerms(
            eventId,
            replaceApprovalDigest(eventId, msg.sender, approval.budget, approval.issuedAt, approval.deadline),
            organiserSig
        );
        // safe: items.length is bounded by calldata, the count by MAX_BATCH per call
        uint256 used = replacementsUsed[eventId][msg.sender] + items.length;
        uint256 ceiling = uint256(ev.bearerMinted) * REPLACE_CEILING_PERCENT / 100;
        if (ceiling == 0) ceiling = 1;
        if (used > approval.budget || used > ceiling) revert ReplacementBudgetExceeded();
        replacementsUsed[eventId][msg.sender] = used;
        _replaceList(ev, eventId, items, _keyOf(ev), msg.sender);
    }

    /// @notice End `delegate`'s replacement approvals on every event, for good.
    ///         The delegate itself, or the ledger owner. It only removes power.
    /// @dev Succeeds, and emits, when already retired: an emergency lever must
    ///      not fail on a retry (audit 960 I-3's rule).
    function retireDelegate(address delegate) external {
        if (msg.sender != delegate && msg.sender != owner()) revert NotAuthorised();
        retiredDelegates[delegate] = true;
        emit DelegateRetired(delegate, msg.sender);
    }

    function _replaceList(
        Event storage ev,
        bytes32 eventId,
        Replacement[] calldata items,
        address by,
        address delegate
    ) private {
        uint256 n = items.length;
        if (n == 0)         revert BatchEmpty();
        if (n > MAX_BATCH)  revert BatchTooLarge();
        _openForReplace(ev);
        for (uint256 i; i < n;) {
            Replacement calldata it = items[i];
            if (i != 0 && it.slot <= items[i - 1].slot) revert SlotsNotAscending();
            if (it.epoch != slotEpochs[eventId][it.slot]) revert StaleReplacement();
            _replaceOne(eventId, it.slot, it.from, it.to, it.leaf, by, delegate);
            // safe: i < n <= MAX_BATCH
            unchecked { ++i; }
        }
    }

    /// @dev The event-level rules every replacement shares: before the end,
    ///      while not cancelled, until `disableBearerMints`.
    function _openForReplace(Event storage ev) private view {
        if (bearerMintsDisabled)              revert BearerMintsOff();
        if (ev.cancelled)                     revert AlreadyCancelled();
        if (block.timestamp >= ev.eventEndTs) revert SalesClosed();
    }

    /// @dev One replacement. `from` is the owner the caller bound it to: the
    ///      slot's owner now, or `StaleReplacement`. ONLY the owner moves:
    ///      `bearer` stays true and `held` false, so the locked-key rule holds
    ///      for the new key too, and the batch attribution stays the sale's.
    function _replaceOne(
        bytes32 eventId,
        uint256 slot,
        address from,
        address to,
        bytes32 leaf,
        address by,
        address delegate
    ) private {
        if (to == address(0))    revert ZeroAddress();
        if (to == address(this)) revert TransferToLedger();
        Slot storage sd = _slots[eventId][slot];
        address previous = sd.owner;
        // Mints are contiguous and nothing clears an owner, so owner 0 is
        // exactly "never claimed".
        if (previous == address(0)) revert SlotUnclaimed();
        if (!sd.bearer)             revert NotBearer();
        if (sd.held)                revert SlotHeld();
        if (from != previous)       revert StaleReplacement();
        // A phantom swap would still emit `SlotReplaced`; see `_transfer`.
        if (to == previous)         revert TransferToSelf();

        sd.owner = to;
        unchecked {
            ++transferNonces[eventId][slot];
            ++slotEpochs[eventId][slot];
        }
        if (leaf != bytes32(0)) _slotLeaf[eventId][slot] = leaf;

        emit SlotReplaced(eventId, slot, previous, to, by, delegate, leaf);
    }

    // ── The note (see "The note" in the header) ───────────────────────────────

    /**
     * @notice Hand a card ticket to its buyer after the event, on the note its
     *         one-off key signed over `handoverSlotDigest(eventId, slot, to)`
     *         before the key was discarded. Anyone may submit.
     * @dev In order: the event exists and is not cancelled; its end
     *      (`eventEndTs`, read live, so a postponement moves the note's date)
     *      has come; the slot is claimed, bearer and not `held`; the signature
     *      recovers to the slot's owner now; `to` is not zero or the ledger (it
     *      may be that owner: the note then lands in place, audit 1286 L-2);
     *      and `to` is the holder the fingerprint names
     *      (`HoldingMismatch`, see `_checkHolding`). `answerKey`, `nkCommit` and
     *      `leaves` are unsigned but bound to the signed `to` through the stored
     *      root or slot leaf, so a submitter can vary nothing. Sets `held`: the
     *      holder moves the ticket freely from then on, and no replacement or
     *      second note reaches it. Not stopped by `disableBearerMints`. No
     *      deadline. A cancellation stops notes not yet used; after the end
     *      only the dispute authority can cancel (`forceCancelEvent`).
     *
     *      This is the ONE flow in which a signature is held to be submitted
     *      later (the note waits in the buyer's sealed receipt): it is safe
     *      because its type is its own, and it can deliver only to the holder
     *      the fingerprint names.
     * @param to        The buyer's holder key from their receipt.
     * @param answerKey The ticket's answer key from the receipt.
     * @param nkCommit  The order's nullifier-key commitment from the receipt.
     * @param leaves    The order's fingerprint leaves, in slot order; ignored,
     *                  and may be empty, when the slot has its own leaf. At
     *                  most `MAX_BATCH`.
     */
    function handoverSlotWithSignature(
        bytes32 eventId,
        uint256 slot,
        address to,
        address answerKey,
        bytes32 nkCommit,
        bytes32[] calldata leaves,
        bytes calldata signature
    ) external {
        Event storage ev = _events[eventId];
        if (!ev.exists)                      revert EventNotFound();
        if (ev.cancelled)                    revert AlreadyCancelled();
        if (block.timestamp < ev.eventEndTs) revert NotYetEnded();

        Slot storage sd = _slots[eventId][slot];
        address from = sd.owner;
        if (from == address(0)) revert SlotUnclaimed();
        if (!sd.bearer)         revert NotBearer();
        if (sd.held)            revert SlotHeld();
        if (ECDSA.recoverCalldata(handoverSlotDigest(eventId, slot, to), signature) != from) revert NotSlotOwner();
        if (to == address(0))    revert ZeroAddress();
        if (to == address(this)) revert TransferToLedger();
        _checkHolding(eventId, slot, sd.batchFirstSlot, to, answerKey, nkCommit, leaves);

        // `to == from` lands in place: the slot is already on the holder's own
        // key (a mint or replacement straight onto it), and refusing would
        // strand it locked for good (audit 1286 L-2). Both counters still
        // move by one, so a transfer signed while the slot was locked, at the
        // nonce then current, dies here. One the same key signed for the next
        // nonce becomes valid instead (audit 1290 I-1): it is the holder's own,
        // who could call `transferSlot` after the note anyway.
        sd.owner = to;
        sd.held = true;
        unchecked {
            ++transferNonces[eventId][slot];
            ++slotEpochs[eventId][slot];
        }

        if (to != from) emit SlotTransferred(eventId, slot, from, to);
        emit SlotHandedOver(eventId, slot, to);
    }

    /// @dev `holder` is the fingerprinted holder of `slot`. The slot's own leaf
    ///      (a corrected buyer's) decides when there is one; otherwise `leaves`
    ///      must hash to the batch's root and hold the leaf at the slot's
    ///      position. A random root (a sale without receipts) matches no list.
    function _checkHolding(
        bytes32 eventId,
        uint256 slot,
        uint64 batchFirst,
        address holder,
        address answerKey,
        bytes32 nkCommit,
        bytes32[] calldata leaves
    ) private view {
        uint256 n = leaves.length;
        if (n > MAX_BATCH) revert BatchTooLarge();
        bytes32 leaf = keccak256(abi.encode(HOLDING_LEAF_TAG, holder, answerKey, nkCommit));

        bytes32 own = _slotLeaf[eventId][slot];
        if (own != bytes32(0)) {
            if (leaf != own) revert HoldingMismatch();
            return;
        }
        // safe: a claimed slot is never below its batch's first slot
        uint256 pos;
        unchecked { pos = slot - batchFirst; }
        if (pos >= n)          revert HoldingMismatch();
        if (leaves[pos] != leaf) revert HoldingMismatch();
        if (keccak256(abi.encodePacked(leaves)) != _batchHoldingRoot[eventId][batchFirst]) revert HoldingMismatch();
    }

    // ── Holder transfers ──────────────────────────────────────────────────────

    /**
     * @notice Move a claimed slot to a new owner. THE SLOT'S OWNER ONLY — who
     *         either sends this call, or signs a message naming the recipient
     *         that anyone may submit (`transferSlotWithSignature`).
     *
     * @dev Without this a slot's owner is permanent, so a ticket can never
     *      change hands — no resale, no gifting, no correcting a mis-delivered
     *      ticket — and this contract cannot be upgraded after deploy. That is
     *      why it is here rather than in a successor.
     *
     *      HOLDER-AUTHORISED, AND THAT IS THE POINT. No sponsor path, no
     *      operator/approval model, no batch form. The sponsor is a hot key
     *      that mints on every sale, and the guarantee this contract is built
     *      to keep is that such a key can only ever APPEND. A transfer the
     *      current owner authorises does not touch that. The holder is the only
     *      authority either path consults — here as `msg.sender`; in
     *      `transferSlotWithSignature` as the signer of a message that NAMES
     *      the recipient — so whoever submits gains nothing: it cannot choose
     *      the recipient, reuse the signature, or act without one. A "to
     *      whoever pays" form, in which the submitter picks the recipient, is
     *      the approval model this contract deliberately omits.
     *
     *      A PLATFORM-AUTHORISED TRANSFER WAS CONSIDERED AND REJECTED. It would
     *      let the platform move a ticket for a buyer whose key it had
     *      discarded — convenient, and the reason it was raised — but it grants
     *      custody of every ticket ever minted to the most exposed key in the
     *      system, permanently and unrevokeably. Retaining buyers' keys to reach
     *      the same outcome off chain was rejected too (WoCo-Event-App #298,
     *      owner decision 2026-09-13): a ticket minted to a key nobody holds
     *      stays where it is. Tickets meant to move must be minted to a key
     *      their holder controls.
     *
     *      Version 2's sponsor `reissue` was a narrow exception; version 3
     *      removes it. A card ticket is moved by its ORGANISER (a replacement,
     *      before the end) or by its buyer's note (after it), and by nothing
     *      else: its one-off key cannot use this function (`BearerSlotLocked`,
     *      the locked-key rule) until the note has handed the slot over. A
     *      ticket minted to, or moved to, a key someone keeps moves only here.
     *
     *      ⚠️ THIS SHRINKS THE OFFLINE CHECK-IN PACK'S SOUNDNESS WINDOW, and
     *      the door is the consumer that assumed permanence. The pack snapshots
     *      slot owners and verifies offline against that snapshot, so a slot
     *      transferred AFTER a pack was built still passes the door with the
     *      seller's old QR. `SlotTransferred` exists to be subscribed to for
     *      exactly this: a resale surface MUST invalidate or refresh affected
     *      packs. The contract cannot enforce that; the door is off chain.
     *
     *      PROVENANCE IS NOT REWRITTEN. `getSlotData` keeps returning the
     *      original `claimer` and `orderRef` for the batch this slot was minted
     *      in; only `owner` moves. Anything asking "who holds this now" must
     *      read `owner`/`slotOwner`, never `claimer`.
     *
     *      NOT BLOCKED BY CANCELLATION OR BY `eventEndTs`. Those govern
     *      CLAIMING — whether new slots may be handed out. A slot already
     *      claimed is the holder's, and a ticket outlives its event as a record
     *      of attendance. Blocking either would make cancellation reach into
     *      existing slots' capabilities, which is exactly the coupling this
     *      split removed. A cancelled event's slot conveys nothing claimable;
     *      whether it is worth having is visible on chain and is the resale
     *      surface's problem, not this contract's.
     *
     *      NOTE ON CONTRACT RECIPIENTS: door verification is plain `ecrecover`
     *      with no ERC-1271 path, so a slot transferred to a smart-contract
     *      address cannot pass the door under the current scheme. Not blocked
     *      here — that is a scheme limitation, and the ledger should not encode
     *      it — but callers should warn.
     *
     * @param eventId  The event the slot belongs to.
     * @param slot     Zero-based slot index.
     * @param newOwner The address that will hold it. Cannot be zero: `owner ==
     *                 address(0)` is how this contract encodes "never claimed"
     *                 (see `getSlotData`), so burning would make a sold slot
     *                 read as available to every consumer. Burn is deliberately
     *                 impossible.
     */
    function transferSlot(bytes32 eventId, uint256 slot, address newOwner) external {
        _transfer(eventId, slot, msg.sender, newOwner);
    }

    /**
     * @notice Move a claimed slot on its owner's SIGNATURE, so that whoever
     *         submits the transaction — the platform, or anyone — pays the gas.
     *
     * @dev WHY IT EXISTS. `transferSlot` authorises by `msg.sender`, so the
     *      holder must send it and pay for it. Ticket-holding keys are plain
     *      EOAs — the door verifies with `ecrecover`, which a smart account
     *      cannot satisfy — and a paymaster sponsors smart-account operations,
     *      not a plain key's transaction. A holder with no gas could therefore
     *      never move a ticket. Same reason as `L2Registry.releaseWithSignature`
     *      (WoCo-Event-App #464). This contract is immutable, so it had to
     *      exist before deploy or never.
     *
     *      WHAT IT DOES NOT ADD: power for the submitter. The signed message
     *      names the recipient; a submitter can deliver exactly what the holder
     *      signed or decline to, never redirect it. See `transferSlot` for why
     *      there is no form in which the submitter picks the recipient.
     *
     *      WHAT THE SIGNATURE COMMITS TO: `TransferSlot(eventId, slot, from, to,
     *      nonce, deadline)` under the EIP-712 domain ("WoCoTicketLedger", "3",
     *      chain id, this contract). `from` and `nonce` come from storage, so a
     *      signature counts only while its signer holds the slot, and only
     *      until the slot next moves by any path or changes seat
     *      (`transferNonces`). The domain stops it being replayed on another
     *      chain or deployment. A `TransferSlot` a card ticket's one-off key
     *      signed at mint, at the nonce then current, is refused while the
     *      locked-key rule holds, and dead by then: the note moves the nonce
     *      by one. One it signed for a later nonce survives a note that lands
     *      in place, on that same key (audit 1290 I-1), which is why that key
     *      signs its note and nothing else.
     *
     *      EOA SIGNATURES ONLY, deliberately — see "No reentrancy guard" in the
     *      contract header. A slot held by a contract account moves through
     *      `transferSlot`, called by that account. OpenZeppelin's
     *      `ECDSA.recoverCalldata` (reads the signature straight from calldata,
     *      no memory copy) rejects malformed and malleable (high-s) signatures
     *      and never returns address(0), which no slot owner can be.
     *
     *      ERRORS. A wrong field, a wrong domain, a stale nonce or a non-holder's
     *      key all recover to some other address and revert `NotSlotOwner`; there
     *      is no separate invalid-signature error. A client can check before
     *      submitting by recovering its signature locally against
     *      `transferSlotDigest`. Malformed and high-s signatures revert with
     *      OpenZeppelin's `ECDSAInvalidSignature*` errors.
     *
     *      NO REVOCATION, deliberately (owner decision 2026-09-13). An unsubmitted
     *      signature cannot be cancelled on chain except by moving the slot, which
     *      consumes the nonce. Signatures are meant to be created at the moment of
     *      use, submitted straight away, and given short deadlines, so an unused
     *      one simply lapses. Do not build a flow in which someone holds a
     *      `TransferSlot` signature to submit later. The note
     *      (`handoverSlotWithSignature`) is the one held-signature flow, under
     *      its own type and bound to the fingerprint.
     *
     *      `deadline` is CHAIN time (audit 961 L-2), under the rule stated on
     *      `registerEvent`'s `eventEndTs`: a signature can stay valid past the
     *      wall-clock deadline for as long as the chain lags (see
     *      `MAX_TERMS_SIGNATURE_TTL`), or lapse up to 30
     *      minutes early. To void one for certain, move the slot, which
     *      consumes the nonce.
     *
     *      The digest names `from` and the nonce as read at SUBMISSION (audit
     *      961 L-4). A message naming the signer as `from` for a slot it does
     *      not yet hold becomes valid once the slot is minted, or later moved,
     *      to it while the nonce still equals the one it signed.
     *      Wallets and the platform must never ask a holder to sign a transfer
     *      for a slot it does not hold now.
     *
     *      Everything `transferSlot` documents — the check-in pack window,
     *      provenance, cancellation and `eventEndTs`, contract recipients —
     *      applies unchanged: both paths share `_transfer`.
     *
     * @param eventId   The event the slot belongs to.
     * @param slot      Zero-based slot index.
     * @param newOwner  The recipient named in the signed message.
     * @param deadline  Unix seconds; the signature is void after it.
     * @param signature The holder's signature over
     *                  `transferSlotDigest(eventId, slot, newOwner, deadline)`.
     */
    function transferSlotWithSignature(
        bytes32 eventId,
        uint256 slot,
        address newOwner,
        uint256 deadline,
        bytes calldata signature
    ) external {
        if (block.timestamp > deadline) revert SignatureExpired();
        address signer = ECDSA.recoverCalldata(transferSlotDigest(eventId, slot, newOwner, deadline), signature);
        _transfer(eventId, slot, signer, newOwner);
    }

    /**
     * @notice The EIP-712 digest a holder signs to authorise
     *         `transferSlotWithSignature(eventId, slot, newOwner, deadline, …)`.
     * @dev Bound to the slot's CURRENT owner and nonce, so it changes whenever
     *      the slot moves. Wallets that sign typed data build the same struct
     *      themselves; this view serves signers of a raw digest and lets tests
     *      pin the encoding.
     */
    function transferSlotDigest(bytes32 eventId, uint256 slot, address newOwner, uint256 deadline)
        public
        view
        returns (bytes32)
    {
        return _hashTypedDataV4(
            keccak256(
                abi.encode(
                    TRANSFER_SLOT_TYPEHASH,
                    eventId,
                    slot,
                    _slots[eventId][slot].owner,
                    newOwner,
                    transferNonces[eventId][slot],
                    deadline
                )
            )
        );
    }

    /// @dev The move both transfer paths share. `authority` is what the calling
    ///      path proved: `msg.sender` for `transferSlot`, the recovered signer
    ///      for `transferSlotWithSignature`. Neither can be address(0).
    function _transfer(bytes32 eventId, uint256 slot, address authority, address newOwner) internal {
        if (newOwner == address(0)) revert ZeroAddress();
        // The ledger holds no key and never calls itself, so a slot sent here
        // could never move again: the burn this contract forbids, by another
        // road (audit 959 I-8). Its own error, so the guard is killable alone.
        if (newOwner == address(this)) revert TransferToLedger();

        Slot storage sd = _slots[eventId][slot];
        address previousOwner = sd.owner;

        // Distinct selector from NotSlotOwner on purpose. Holder-only auth
        // already subsumes this (address(0) is never an authority), but a
        // guard no test can tell apart from another is a guard that reads as
        // deletable. Separate errors keep each one independently killable.
        if (previousOwner == address(0)) revert SlotUnclaimed();
        // The locked-key rule (see the header): a card ticket's one-off key
        // moves nothing until the note hands the slot to its buyer. The one
        // place both transfer paths pass.
        if (sd.bearer && !sd.held) revert BearerSlotLocked();
        if (authority != previousOwner) revert NotSlotOwner();

        // `from == to` writes nothing yet would still emit SlotTransferred —
        // and the log shape IS the API here, so a phantom transfer is something
        // indexers and the resale surface would act on. (The sibling registry
        // in this repo shipped this same shape as a real defect, where a
        // self-"transfer" moved nothing but still bumped record versions. The
        // harm differs — there it wiped state, here it is a false event — but
        // the omission is identical, so it is refused rather than tolerated.)
        if (newOwner == previousOwner) revert TransferToSelf();

        // ONLY these fields. Never reconstruct the struct: writing
        // `Slot({owner: newOwner, batchFirstSlot: 0, ...})` compiles and silently
        // re-points this slot's claimer/orderRef at batch 0's real data — a
        // live misattribution, not zero values.
        sd.owner = newOwner;
        // A key someone keeps holds it now. On a bearer slot it already is:
        // only the note gets one here (the invariant on `Slot`).
        sd.held = true;
        // Consumed by every move — see `transferNonces` and `slotEpochs`.
        unchecked {
            ++transferNonces[eventId][slot];
            ++slotEpochs[eventId][slot];
        }

        emit SlotTransferred(eventId, slot, previousOwner, newOwner);
    }

    // ── Cancellation ──────────────────────────────────────────────────────────

    /**
     * @notice Cancel an event. One-way. Stops all further minting, and lets a
     *         payments contract open refunds for whatever it still holds.
     *
     *         The ORGANISER only: its account or its organiser key, sending
     *         this call; `cancelEventWithSignature` takes the key's signature.
     *         Sponsors deliberately CANNOT cancel — that is what keeps the
     *         sponsor capability to "append slots" and nothing more. The
     *         platform cancels through `forceCancelEvent`, which is a
     *         separate, separately-visible power.
     *
     *         Only before `eventEndTs` (`SalesClosed` from then, every form),
     *         like every other organiser term (audit 1286 I-3): after the end
     *         a cancel on this ledger stops only the notes not yet landed, for
     *         good (on payments it would also open refunds; losing that after
     *         the end is the cost this rule accepts), so an
     *         organiser key, current or leaked, could void the card tickets
     *         of every past event. An ended event is beyond its organiser
     *         key; the dispute authority can still cancel it.
     */
    function cancelEvent(bytes32 eventId) external {
        _cancel(_directTerms(eventId), eventId, msg.sender);
    }

    /// @notice `cancelEvent` on the organiser key's EIP-712 signature over
    ///         `cancelEventDigest(eventId, issuedAt, deadline)`. Anyone may
    ///         submit; the signed window (`MAX_TERMS_SIGNATURE_TTL`) keeps a
    ///         held signature from being a standing option to cancel.
    function cancelEventWithSignature(
        bytes32 eventId,
        uint256 issuedAt,
        uint256 deadline,
        bytes calldata signature
    ) external {
        _checkWindow(issuedAt, deadline);
        Event storage ev = _signedTerms(eventId, cancelEventDigest(eventId, issuedAt, deadline), signature);
        _cancel(ev, eventId, _keyOf(ev));
    }

    /// @dev `by` is who cancelled: the caller on the direct path, the
    ///      organiser key on the signed one (never the submitter).
    function _cancel(Event storage ev, bytes32 eventId, address by) private {
        if (ev.cancelled)                     revert AlreadyCancelled();
        if (block.timestamp >= ev.eventEndTs) revert SalesClosed();
        unchecked { ++_termsNonces[eventId]; }
        ev.cancelled = true;
        emit EventCancelled(eventId, by, false);
    }

    /**
     * @notice Cancel an event when the organiser will not — or cannot. Dispute
     *         authority only. Same one-way flag as `cancelEvent`; separate
     *         entrypoint so the power is distinguishable on chain from an
     *         organiser's own cancellation (`EventCancelled.forced`).
     *
     *         "or cannot" is load-bearing: until an organiser-facing cancel is
     *         wired (the platform relaying `cancelEventWithSignature`), every
     *         real cancellation arrives here; and an organiser whose account
     *         is lost can no longer cancel at all.
     *
     *         From the event's end it is the only cancel: the organiser's own
     *         forms refuse it (`SalesClosed`, audit 1286 I-3).
     *
     *         This is buyer-protective and one-way: it can only stop minting,
     *         open refunds and, after the end, stop notes not yet landed;
     *         never move money toward the organiser. A
     *         compromised dispute-authority key can grief (stop sales, force
     *         refunds to original payers); it cannot steal.
     */
    function forceCancelEvent(bytes32 eventId) external onlyDisputeAuthority {
        Event storage ev = _events[eventId];
        if (!ev.exists)   revert EventNotFound();
        if (ev.cancelled) revert AlreadyCancelled();

        ev.cancelled = true;
        emit EventCancelled(eventId, msg.sender, true);
    }

    // ── Views ─────────────────────────────────────────────────────────────────

    /// @notice Core event params. `totalSupply` is the CURRENT supply
    ///         (`setSupply` moves it, never above `getRegisteredSupply`);
    ///         `manifestRef` is the one registered.
    /// @dev Same signature as version 1, so a reader written for it works here.
    function getEvent(bytes32 eventId)
        external
        view
        returns (
            uint64 totalSupply,
            uint64 nextSlot,
            address organiser,
            bytes32 manifestRef
        )
    {
        Event memory ev = _events[eventId];
        if (!ev.exists) revert EventNotFound();
        return (ev.totalSupply, ev.nextSlot, ev.organiser, ev.manifestRef);
    }

    /// @notice Card (bearer) tickets minted on the event: the base of a
    ///         delegate's ceiling (`REPLACE_CEILING_PERCENT`). Logs cannot give
    ///         it (`SlotClaimed` does not say card or direct).
    function bearerMinted(bytes32 eventId) external view returns (uint256) {
        Event storage ev = _events[eventId];
        if (!ev.exists) revert EventNotFound();
        return ev.bearerMinted;
    }

    /// @notice Sales cutoff + cancellation state. These are the two bits a
    ///         payments contract live-reads across the boundary.
    function getEventStatus(bytes32 eventId)
        external
        view
        returns (uint64 eventEndTs, bool cancelled)
    {
        Event memory ev = _events[eventId];
        if (!ev.exists) revert EventNotFound();
        return (ev.eventEndTs, ev.cancelled);
    }

    /// @notice Slot owner plus the batch attribution it was minted under. All
    ///         three are zero for a slot that was never claimed.
    /// @dev The unclaimed zeroes are returned explicitly, not read. Such a slot
    ///      has no batch, so its `batchFirstSlot` reads as the default 0, and
    ///      reading through would return the claimer and orderRef of the batch
    ///      at slot 0 — real data belonging to a different slot. V2 returned
    ///      exactly that and told callers to check `owner` first; payments will
    ///      read this view, and a rule every caller must remember is one some
    ///      caller forgets. `owner == address(0)` is still THE test for
    ///      "unclaimed".
    ///
    ///      Same signature and meaning as version 1. After a replacement, a note
    ///      or a transfer, `holder` is the new key and `claimer`/`orderRef` stay
    ///      the sale's.
    function getSlotData(bytes32 eventId, uint256 slot)
        external
        view
        returns (address holder, address claimer, bytes32 orderRef)
    {
        Slot memory sd = _slots[eventId][slot];
        if (sd.owner == address(0)) return (address(0), address(0), bytes32(0));
        return (
            sd.owner,
            _batchClaimer[eventId][sd.batchFirstSlot],
            _batchOrderRef[eventId][sd.batchFirstSlot]
        );
    }

    /// @notice address(0) for a slot that was never claimed.
    function slotOwner(bytes32 eventId, uint256 slot) external view returns (address) {
        return _slots[eventId][slot].owner;
    }

    /// @notice Whether a slot was minted bearer, and whether a key someone keeps
    ///         holds it (`held`; for a bearer slot, whether its note landed).
    ///         A replacement, `reseatBearer` and the note reach a slot only
    ///         while it is bearer and not held. Both false for an unclaimed slot.
    function getSlotFlags(bytes32 eventId, uint256 slot) external view returns (bool bearer, bool held) {
        Slot memory sd = _slots[eventId][slot];
        return (sd.bearer, sd.held);
    }

    /// @notice The slot's receipt fingerprint: the first slot of the batch it
    ///         was minted in, that batch's `holdingRoot`, and the slot's own
    ///         leaf if a replacement stored one (a corrected buyer's), else
    ///         zero. A non-zero `slotLeaf` decides for the slot's current
    ///         receipt; otherwise leaf `slot - batchFirstSlot` of the list that
    ///         hashes to `holdingRoot` does. All zero for an unclaimed slot.
    /// @dev The unclaimed zeroes are returned explicitly, as in `getSlotData`:
    ///      such a slot's `batchFirstSlot` reads 0, and reading through would
    ///      return batch 0's root.
    function getSlotHolding(bytes32 eventId, uint256 slot)
        external
        view
        returns (uint64 batchFirstSlot, bytes32 holdingRoot, bytes32 slotLeaf)
    {
        Slot memory sd = _slots[eventId][slot];
        if (sd.owner == address(0)) return (0, bytes32(0), bytes32(0));
        return (sd.batchFirstSlot, _batchHoldingRoot[eventId][sd.batchFirstSlot], _slotLeaf[eventId][slot]);
    }

    /// @notice The key that signs the event's terms and seat moves for the
    ///         organiser: its organiser's account key once set
    ///         (`AccountKeySet`), else the key its registration named
    ///         (`OrganiserKeySet`).
    function getOrganiserKey(bytes32 eventId) external view returns (address) {
        Event storage ev = _events[eventId];
        if (!ev.exists) revert EventNotFound();
        return _keyOf(ev);
    }

    /// @notice Whether the event was registered seated (`registerSeatedEvent`).
    function isSeated(bytes32 eventId) external view returns (bool) {
        Event storage ev = _events[eventId];
        if (!ev.exists) revert EventNotFound();
        return ev.seated;
    }

    /// @notice The slot's seat, or `NO_SEAT`: on a general-admission event, for
    ///         an unclaimed slot, and for a ticket moved out of its seat. A
    ///         door refuses a seated event's ticket that reads `NO_SEAT`.
    function seatOf(bytes32 eventId, uint256 slot) external view returns (uint256) {
        uint64 stored = _seatOf[eventId][slot];
        return stored == 0 ? NO_SEAT : uint256(stored) - 1;
    }

    /// @notice Seats `256 * word .. 256 * word + 255` as a bitmap, bit set =
    ///         taken: a seat picker reads 256 seats per call.
    function seatWord(bytes32 eventId, uint256 word) external view returns (uint256) {
        return _seatTaken[eventId][word];
    }

    /// @notice What the organiser key signs for `setSupplyWithSignature`.
    /// @dev Bound to the CURRENT `termsNonces`, so it changes after every
    ///      terms write. Wallets that sign typed data build the same struct.
    function setSupplyDigest(bytes32 eventId, uint64 supply, uint256 issuedAt, uint256 deadline)
        public
        view
        returns (bytes32)
    {
        return _hashTypedDataV4(
            keccak256(abi.encode(SET_SUPPLY_TYPEHASH, eventId, supply, termsNonces(eventId), issuedAt, deadline))
        );
    }

    /// @notice What the organiser key signs for `extendSalesEndWithSignature`.
    function extendSalesEndDigest(bytes32 eventId, uint64 eventEndTs, uint256 issuedAt, uint256 deadline)
        public
        view
        returns (bytes32)
    {
        return _hashTypedDataV4(
            keccak256(
                abi.encode(EXTEND_SALES_END_TYPEHASH, eventId, eventEndTs, termsNonces(eventId), issuedAt, deadline)
            )
        );
    }

    /// @notice What the organiser key signs for `cancelEventWithSignature`.
    function cancelEventDigest(bytes32 eventId, uint256 issuedAt, uint256 deadline) public view returns (bytes32) {
        return _hashTypedDataV4(
            keccak256(abi.encode(CANCEL_EVENT_TYPEHASH, eventId, termsNonces(eventId), issuedAt, deadline))
        );
    }

    /// @notice What the organiser key signs for `revokeSignaturesWithSignature`.
    function revokeSignaturesDigest(bytes32 eventId, uint256 issuedAt, uint256 deadline)
        public
        view
        returns (bytes32)
    {
        return _hashTypedDataV4(
            keccak256(abi.encode(REVOKE_SIGNATURES_TYPEHASH, eventId, termsNonces(eventId), issuedAt, deadline))
        );
    }

    /// @notice What the holder signs for `reseat` and `reseatWithSignature`,
    ///         and the organiser key too for the latter. Bound to the slot's
    ///         CURRENT owner and transfer nonce, the event's CURRENT
    ///         `termsNonces` and the target seat's CURRENT `seatNonces`, so it
    ///         changes whenever the slot moves or reseats, on every terms write
    ///         or key move, and whenever the target seat is freed.
    function reseatDigest(bytes32 eventId, uint256 slot, uint256 toSeat, uint256 issuedAt, uint256 deadline)
        public
        view
        returns (bytes32)
    {
        return _seatMoveDigest(RESEAT_TYPEHASH, eventId, slot, toSeat, issuedAt, deadline);
    }

    /// @notice What the organiser key signs for `reseatBearerWithSignature`.
    ///         Bound as `reseatDigest`, under its own type (audit 1152 L-1).
    function reseatBearerDigest(bytes32 eventId, uint256 slot, uint256 toSeat, uint256 issuedAt, uint256 deadline)
        public
        view
        returns (bytes32)
    {
        return _seatMoveDigest(RESEAT_BEARER_TYPEHASH, eventId, slot, toSeat, issuedAt, deadline);
    }

    function _seatMoveDigest(
        bytes32 typehash,
        bytes32 eventId,
        uint256 slot,
        uint256 toSeat,
        uint256 issuedAt,
        uint256 deadline
    ) private view returns (bytes32) {
        return _hashTypedDataV4(
            keccak256(
                abi.encode(
                    typehash,
                    eventId,
                    slot,
                    toSeat,
                    _slots[eventId][slot].owner,
                    transferNonces[eventId][slot],
                    termsNonces(eventId),
                    seatNonces[eventId][toSeat],
                    issuedAt,
                    deadline
                )
            )
        );
    }

    /// @notice What a card ticket's one-off key signs as its note, for
    ///         `handoverSlotWithSignature`. Bound to the slot's CURRENT owner
    ///         and `slotEpochs`, so it changes whenever the slot changes owner,
    ///         never on a seat move.
    function handoverSlotDigest(bytes32 eventId, uint256 slot, address to) public view returns (bytes32) {
        return _hashTypedDataV4(
            keccak256(
                abi.encode(
                    HANDOVER_SLOT_TYPEHASH,
                    eventId,
                    slot,
                    _slots[eventId][slot].owner,
                    to,
                    slotEpochs[eventId][slot]
                )
            )
        );
    }

    /// @notice What the organiser key signs for `replaceWithSignature`. Bound
    ///         to the slot's CURRENT owner and `slotEpochs` and the event's
    ///         CURRENT `termsNonces`.
    function replaceSlotDigest(
        bytes32 eventId,
        uint256 slot,
        address to,
        bytes32 leaf,
        uint256 issuedAt,
        uint256 deadline
    ) public view returns (bytes32) {
        // Two halves, for the stack: every field is a static type, so the two
        // `abi.encode`s concatenated are exactly the one encoding of all ten
        // (pinned against viem in WoCoTicketLedgerTermsVectors.t.sol).
        bytes memory head = abi.encode(REPLACE_SLOT_TYPEHASH, eventId, slot, _slots[eventId][slot].owner, to);
        bytes memory tail = abi.encode(leaf, slotEpochs[eventId][slot], termsNonces(eventId), issuedAt, deadline);
        return _hashTypedDataV4(keccak256(bytes.concat(head, tail)));
    }

    /// @notice What the organiser key signs to approve `delegate` for
    ///         `replaceApproved`. Bound to the event's CURRENT `termsNonces`.
    function replaceApprovalDigest(
        bytes32 eventId,
        address delegate,
        uint32 budget,
        uint256 issuedAt,
        uint256 deadline
    ) public view returns (bytes32) {
        return _hashTypedDataV4(
            keccak256(
                abi.encode(
                    REPLACE_APPROVAL_TYPEHASH,
                    eventId,
                    delegate,
                    budget,
                    termsNonces(eventId),
                    issuedAt,
                    deadline
                )
            )
        );
    }

    /// @notice The supply the event was registered with: the editions its
    ///         `manifestRef` commits, and the most `setSupply` can set.
    function getRegisteredSupply(bytes32 eventId) external view returns (uint64) {
        Event storage ev = _events[eventId];
        if (!ev.exists) revert EventNotFound();
        return ev.registeredSupply;
    }

    /// @notice Slots remaining to be sold now: zero once the event is cancelled
    ///         or past its sales cutoff, whatever stamped supply is left. On a
    ///         seated event the figure is for the seat mint paths only: the
    ///         general mint paths refuse it (`SeatedEvent`, audit 1290 I-6).
    /// @dev The two zero cases copy the mint paths' guards exactly — `cancelled`
    ///      and `block.timestamp >= eventEndTs` — so a non-zero answer means
    ///      `claimFor`, in the same state and block, will not revert
    ///      `AlreadyCancelled` or `SalesClosed`. Change those guards and these
    ///      must change with them. Reporting stamped supply instead would show
    ///      a cancelled or closed event as on sale; that figure, regardless of
    ///      state, is `getEvent`'s `totalSupply - nextSlot`.
    ///
    ///      It says nothing about any sponsor's hourly cap, nor whether a batch
    ///      of a given size fits (audit 960 I-8): those are
    ///      `sponsorMintAllowance` and this figure read together.
    ///
    ///      Reverts `EventNotFound` for an unknown id, like `getEvent` and
    ///      `getEventStatus`: returning 0 made a mistyped id indistinguishable
    ///      from a sold-out event.
    function remaining(bytes32 eventId) external view returns (uint256) {
        Event memory ev = _events[eventId];
        if (!ev.exists)                       revert EventNotFound();
        if (ev.cancelled)                     return 0;
        if (block.timestamp >= ev.eventEndTs) return 0;
        // safe: every path keeps nextSlot <= totalSupply (mint bounds, setSupply's floor)
        unchecked { return ev.totalSupply - ev.nextSlot; }
    }

    // ── Admin ─────────────────────────────────────────────────────────────────

    /// @notice Authorise `sponsor` to mint, at most `perHour` slots per hour.
    /// @dev The cap is required, never defaulted: choosing it is the decision
    ///      that bounds a leaked key. `UNLIMITED_MINTS` for a sponsor the chain
    ///      can check. Re-adding a removed sponsor keeps its open window
    ///      unless the new cap crosses the unlimited boundary (see
    ///      `MintAllowance`). One-way: the address can never act as a
    ///      replacement delegate again, even after `removeSponsor` (audit 1286
    ///      L-3).
    function addSponsor(address sponsor, uint32 perHour) external onlyOwner {
        _addSponsor(sponsor, perHour);
    }

    /// @dev Succeeds, and emits, for an address that is not a sponsor, on
    ///      purpose (audit 960 I-3, 961 L-1): the emergency lever must stay
    ///      idempotent, so a Safe batch never reverts because a key was
    ///      already removed. `authorisedSponsors` is the state; the event is
    ///      not proof a sponsor existed. A sponsor holds no event's terms, so
    ///      removing one ends its minting and nothing else.
    function removeSponsor(address sponsor) external onlyOwner {
        authorisedSponsors[sponsor] = false;
        emit SponsorRemoved(sponsor);
    }

    /// @notice Retune an authorised sponsor's hourly cap. Takes effect on its
    ///         next mint; raising it lifts a refusal at once, and 0 stops the
    ///         sponsor minting without de-authorising it.
    /// @dev Between finite caps it writes `perHour` only: the open window keeps
    ///      its end and its count. Into or out of `UNLIMITED_MINTS` it closes the
    ///      window (audit 960 M-2).
    function setSponsorMintCap(address sponsor, uint32 perHour) external onlyOwner {
        if (!authorisedSponsors[sponsor]) revert NotSponsor();
        _setMintCap(sponsor, perHour);
    }

    /// @notice A sponsor's cap, what it may still mint now, and when its window
    ///         ends. For `/api/health` to report "mint cap reached until <time>"
    ///         before a sale fails, rather than after.
    /// @dev No open window: `mintable` is the whole cap and `windowResetsAt`
    ///      is when a window opened now would end. Unlimited: `mintable` is
    ///      `UNLIMITED_MINTS` and `windowResetsAt` 0. Says nothing about
    ///      authorisation; that is `authorisedSponsors`.
    function sponsorMintAllowance(address sponsor)
        external
        view
        returns (uint32 perHour, uint32 mintable, uint64 windowResetsAt)
    {
        MintAllowance memory a = _mintAllowance[sponsor];
        perHour = a.perHour;
        if (perHour == UNLIMITED_MINTS) return (perHour, UNLIMITED_MINTS, 0);
        uint64 nowTs = uint64(block.timestamp);
        if (nowTs >= a.windowEnd) return (perHour, perHour, nowTs + MINT_WINDOW);
        // A lowered cap can sit below what the window already spent.
        mintable = a.used >= perHour ? 0 : perHour - a.used;
        windowResetsAt = a.windowEnd;
    }

    /// @notice End bearer minting (`batchClaimBearer`, `batchClaimSeatsBearer`),
    ///         every replacement and `reseatBearer`, for good. One-way: there is
    ///         no function that turns them back on, so once it is called anyone
    ///         can read on chain that no card ticket can be minted or replaced.
    ///         Sales through `batchClaimFor`/`claimFor`/`batchClaimSeats`, the
    ///         organiser's terms, `reseat`, notes and transfers carry on.
    /// @dev The off-ramp for the day tickets are minted to keys their holders
    ///      control (WoCo-Event-App #298): call it once the last bearer sale's
    ///      event is over. Notes are not stopped: they move a card ticket to
    ///      its buyer.
    function disableBearerMints() external onlyOwner {
        if (bearerMintsDisabled) revert AlreadyDisabled();
        bearerMintsDisabled = true;
        emit BearerMintsDisabled(msg.sender);
    }

    function setDisputeAuthority(address authority) external onlyOwner {
        if (authority == address(0)) revert ZeroAddress();
        // The ledger never calls itself, so this would brick force-cancel (audit 960 I-9).
        if (authority == address(this)) revert TransferToLedger();
        disputeAuthority = authority;
        emit DisputeAuthorityUpdated(authority);
    }

    /// @dev Moves `disputeAuthority` with ownership while the two are the same
    ///      address (audit 959 L-1). A handover is often made BECAUSE the old
    ///      owner's signers are suspect, and without this the old owner kept
    ///      `forceCancelEvent` over every event, one-way, until a second call
    ///      caught it. THE RULE: at a handover, if the dispute authority IS the
    ///      outgoing owner it moves to the new owner; otherwise it stays where
    ///      it is. It is keyed on the address, not on a "set apart" flag, on
    ///      purpose (audit
    ///      960 L-1): after `setDisputeAuthority(D)` and a handover to D, D holds
    ///      both roles, and a flag would let a later handover away from D leave
    ///      the retiring D with force-cancel, which is exactly the defect above.
    ///      `previous == address(0)` is the constructor's call, whose body sets
    ///      the authority itself.
    ///
    ///      A convenience for an honest owner, not a control against a
    ///      malicious one (audit 961 I-2): the owner can set the authority
    ///      anywhere but zero and this contract, with `setDisputeAuthority`, at
    ///      any time.
    function _transferOwnership(address newOwner) internal override {
        address previous = owner();
        super._transferOwnership(newOwner);
        if (previous != address(0) && disputeAuthority == previous) {
            disputeAuthority = newOwner;
            emit DisputeAuthorityUpdated(newOwner);
        }
    }

    /// @dev Retires the address as a delegate, for good (audit 1286 L-3): a
    ///      sponsor's mints raise a delegate's ceiling, so one key must never
    ///      hold both roles, now or after `removeSponsor`. Here, not in
    ///      `removeSponsor`, because sponsor status begins only here, and
    ///      `removeSponsor` takes any address: a mistyped incident call there
    ///      would retire the real delegate. Adding the delegate by mistake
    ///      retires it; organisers then re-sign for a standby delegate.
    function _addSponsor(address sponsor, uint32 perHour) private {
        if (sponsor == address(0)) revert ZeroAddress();
        authorisedSponsors[sponsor] = true;
        retiredDelegates[sponsor] = true;
        emit SponsorAdded(sponsor);
        emit DelegateRetired(sponsor, msg.sender);
        _setMintCap(sponsor, perHour);
    }

    function _setMintCap(address sponsor, uint32 perHour) private {
        MintAllowance storage a = _mintAllowance[sponsor];
        // Crossing the unlimited boundary closes the window; see `MintAllowance`.
        if ((a.perHour == UNLIMITED_MINTS) != (perHour == UNLIMITED_MINTS)) {
            a.used = 0;
            a.windowEnd = 0;
        }
        a.perHour = perHour;
        emit SponsorMintCapSet(sponsor, perHour);
    }

    /// @dev Charges `n` slots to the calling sponsor's window, opening a fresh
    ///      window if the last one has ended. Reverts with the reset time so the
    ///      server can report it. Unlimited sponsors skip it without a write.
    function _consumeMintAllowance(uint256 n) internal {
        MintAllowance memory a = _mintAllowance[msg.sender];
        if (a.perHour == UNLIMITED_MINTS) return;
        uint64 nowTs = uint64(block.timestamp);
        if (nowTs >= a.windowEnd) {
            a.windowEnd = nowTs + MINT_WINDOW;
            a.used = 0;
        }
        if (uint256(a.used) + n > a.perHour) revert MintCapExceeded(msg.sender, a.windowEnd);
        // safe: used + n <= perHour < 2^32 by the check above
        // forge-lint: disable-next-line(unsafe-typecast)
        a.used += uint32(n);
        _mintAllowance[msg.sender] = a;
    }

    /// @notice Disabled: always reverts `RenounceDisabled`.
    /// @dev Renouncing would set `owner` to address(0) for good, and every
    ///      `onlyOwner` power would go with it — `addSponsor`, `removeSponsor`,
    ///      `setSponsorMintCap`, `setDisputeAuthority`. A leaked sponsor key could then never be
    ///      removed, nor a lost dispute authority replaced, on a contract that
    ///      is deployed once. `Ownable2Step` makes transfers two-step but leaves
    ///      renounce a single call, and renounce is the only road to a zero
    ///      owner: a transfer takes effect only when its recipient accepts,
    ///      which address(0) cannot do. Hand ownership on with
    ///      `transferOwnership` + `acceptOwnership` instead.
    ///
    ///      `pure` and unguarded: there is nothing left to authorise, so every
    ///      caller gets the same answer. The selector is unchanged.
    function renounceOwnership() public pure override {
        revert RenounceDisabled();
    }
}
