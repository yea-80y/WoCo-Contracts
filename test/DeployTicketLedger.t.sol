// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ScriptEnvFixture} from "./ScriptEnvFixture.sol";
import {DeployWoCoTicketLedger} from "../script/DeployTicketLedger.s.sol";
import {WoCoTicketLedger} from "../src/WoCoTicketLedger.sol";

/**
 * Tests for the WoCoTicketLedger deploy script. Each `require` gets a test that
 * makes it the one that trips, and the happy path reads every role back.
 *
 * Per `ScriptEnvFixture`, only the shared keys touch the process environment;
 * every other input goes through `TestableDeployTicketLedger`'s stored `Config`.
 */
contract DeployTicketLedgerTest is ScriptEnvFixture {
    address owner   = address(uint160(0x5AFE));
    address sponsor = SCRIPT_SPONSOR;

    function setUp() public {
        _setSharedScriptEnv();
    }

    function _script(address owner_, address sponsor_, uint256 perHour) internal returns (TestableDeployTicketLedger) {
        return new TestableDeployTicketLedger(SCRIPT_DEPLOYER_PK, owner_, sponsor_, perHour);
    }

    function test_Run_StampsEveryRoleAndReadsThemBack() public {
        WoCoTicketLedger ledger = _script(owner, sponsor, 1_000).run();
        assertEq(ledger.owner(), owner);
        assertEq(ledger.disputeAuthority(), owner);
        assertTrue(ledger.authorisedSponsors(sponsor));
        (uint32 perHour, , ) = ledger.sponsorMintAllowance(sponsor);
        assertEq(perHour, 1_000);
        assertFalse(ledger.authorisedSponsors(vm.addr(SCRIPT_DEPLOYER_PK)), "the deployer holds no role");
        // The app takes its domain from the deployment record and checks it
        // against this: version 3's, never version 2's.
        (, string memory name, string memory version,,,,) = ledger.eip712Domain();
        assertEq(name, "WoCoTicketLedger");
        assertEq(version, "3");
    }

    function test_Refuses_UnlimitedForTheFirstSponsor() public {
        TestableDeployTicketLedger s = _script(owner, sponsor, type(uint32).max);
        vm.expectRevert(
            bytes("INITIAL_SPONSOR must have a finite cap: UNLIMITED_MINTS is for a sponsor the chain can check, added later")
        );
        s.run();
    }

    function test_Refuses_ZeroOwner() public {
        TestableDeployTicketLedger s = _script(address(0), sponsor, 1_000);
        vm.expectRevert(bytes("INITIAL_OWNER must not be the zero address"));
        s.run();
    }

    function test_Refuses_ZeroSponsor() public {
        TestableDeployTicketLedger s = _script(owner, address(0), 1_000);
        vm.expectRevert(bytes("INITIAL_SPONSOR must not be the zero address"));
        s.run();
    }

    bytes constant CAP_TOO_HIGH =
        "INITIAL_SPONSOR_MINTS_PER_HOUR above 100000: a cap that high bounds nothing, raise it later with setSponsorMintCap if a sale needs it";

    /// Just under UNLIMITED_MINTS is effectively unlimited (audit 1059 L-8).
    function test_Refuses_CapJustUnderUnlimited() public {
        TestableDeployTicketLedger s = _script(owner, sponsor, uint256(type(uint32).max) - 1);
        vm.expectRevert(CAP_TOO_HIGH);
        s.run();
    }

    function test_Refuses_CapAboveUint32() public {
        TestableDeployTicketLedger s = _script(owner, sponsor, uint256(type(uint32).max) + 1);
        vm.expectRevert(CAP_TOO_HIGH);
        s.run();
    }

    function test_CapCeiling_Boundary() public {
        TestableDeployTicketLedger s = _script(owner, sponsor, 100_001);
        vm.expectRevert(CAP_TOO_HIGH);
        s.run();
        WoCoTicketLedger ledger = _script(owner, sponsor, 100_000).run();
        (uint32 perHour, , ) = ledger.sponsorMintAllowance(sponsor);
        assertEq(perHour, 100_000);
    }

    function test_Refuses_ZeroCap() public {
        TestableDeployTicketLedger s = _script(owner, sponsor, 0);
        vm.expectRevert(
            bytes("INITIAL_SPONSOR_MINTS_PER_HOUR must not be 0: that is the stopped state, set it later with setSponsorMintCap")
        );
        s.run();
    }

    /// The live owner Safe's singleton (SafeL2 1.4.1) and address.
    address constant SAFE_L2_141 = 0x29fcB43b46531BcA003ddC8FCB67FFE91900C762;
    address constant WOCO_SAFE   = 0xD26abFb5fBd37eFBD876e87cB169286eF0f14BA2;

    /// Runtime code of the live owner Safe (SafeProxy 1.4.1), read with
    /// `cast code` on Arbitrum One 2026-09-24; keccak256 = the script's 1.4.1 constant.
    bytes constant PROXY_141 = hex"608060405273ffffffffffffffffffffffffffffffffffffffff600054167fa619486e0000000000000000000000000000000000000000000000000000000060003514156050578060005260206000f35b3660008037600080366000845af43d6000803e60008114156070573d6000fd5b3d6000f3fea264697066735822122003d1488ee65e08fa41e58e888a9865554c535f2c77126a82cb4c0f917f31441364736f6c63430007060033";

    /// A chain the script does not know: every production check applies, but
    /// not the Arbitrum One address pin, so each check can be tripped alone.
    uint256 constant OTHER_PROD_CHAIN = 999_999;

    /// A real Safe proxy at `a`: the official proxy code, an official singleton
    /// in slot 0, and MockSafe's getters at that singleton for the delegatecall.
    function _etchSafe(address a) internal {
        vm.etch(a, PROXY_141);
        vm.store(a, bytes32(0), bytes32(uint256(uint160(SAFE_L2_141))));
        vm.etch(SAFE_L2_141, address(new MockSafe()).code);
    }

    function test_Fixture_IsTheOfficialProxyCode() public pure {
        assertEq(keccak256(PROXY_141), 0xd7d408ebcd99b2b70be43e20253d6d92a8ea8fab29bd3be7f55b10032331fb4c);
    }

    function test_Production_RefusesAnOwnerWithoutCode() public {
        vm.chainId(OTHER_PROD_CHAIN);
        TestableDeployTicketLedger s = _script(owner, sponsor, 1_000);
        vm.expectRevert(bytes("INITIAL_OWNER must be a Safe deployed on this chain"));
        s.run();
    }

    /// The audit's FakeSafe: answers the getters and even stores an official
    /// singleton in slot 0, but is not the official proxy code (audit 961 M-1, Fable F1/F2).
    function test_Production_RefusesAFakeSafeEvenWithAnOfficialSlot0() public {
        vm.chainId(OTHER_PROD_CHAIN);
        vm.etch(owner, address(new MockSafe()).code);
        vm.store(owner, bytes32(0), bytes32(uint256(uint160(SAFE_L2_141))));
        TestableDeployTicketLedger s = _script(owner, sponsor, 1_000);
        vm.expectRevert(bytes("INITIAL_OWNER is not an official Safe proxy"));
        s.run();
    }

    /// The official proxy code pointing at a singleton that is not an official release.
    function test_Production_RefusesAnOfficialProxyOfAnUnofficialSingleton() public {
        vm.chainId(OTHER_PROD_CHAIN);
        address rogue = address(0xB0605);
        vm.etch(owner, PROXY_141);
        vm.store(owner, bytes32(0), bytes32(uint256(uint160(rogue))));
        vm.etch(rogue, address(new MockSafe()).code);
        TestableDeployTicketLedger s = _script(owner, sponsor, 1_000);
        vm.expectRevert(bytes("INITIAL_OWNER is not a proxy of an official Safe singleton"));
        s.run();
    }

    /// An official proxy and singleton that does not answer getThreshold() (audit 960 L-6).
    function test_Production_RefusesASafeThatDoesNotAnswerGetThreshold() public {
        vm.chainId(OTHER_PROD_CHAIN);
        vm.etch(owner, PROXY_141);
        vm.store(owner, bytes32(0), bytes32(uint256(uint160(SAFE_L2_141))));
        vm.etch(SAFE_L2_141, hex"00");
        TestableDeployTicketLedger s = _script(owner, sponsor, 1_000);
        vm.expectRevert(bytes("INITIAL_OWNER does not answer getThreshold() like a Safe"));
        s.run();
    }

    function test_Production_RefusesAMissingOwnerSigner() public {
        vm.chainId(OTHER_PROD_CHAIN);
        _etchSafe(owner);
        TestableDeployTicketLedger s = _script(owner, sponsor, 1_000);
        s.setOwnerSigner(address(0));
        vm.expectRevert(bytes("INITIAL_OWNER_SIGNER must be set to a signer of the owner Safe"));
        s.run();
    }

    /// A Safe, but not ours: the named signer is not one of its owners (Fable 960 N5).
    function test_Production_RefusesASafeThatDoesNotListTheSigner() public {
        vm.chainId(OTHER_PROD_CHAIN);
        _etchSafe(owner);
        TestableDeployTicketLedger s = _script(owner, sponsor, 1_000);
        s.setOwnerSigner(address(0xBAD));
        vm.expectRevert(bytes("INITIAL_OWNER_SIGNER is not an owner of INITIAL_OWNER"));
        s.run();
    }

    function test_Production_RefusesTheSponsorAsOwner() public {
        vm.chainId(OTHER_PROD_CHAIN);
        _etchSafe(sponsor);
        TestableDeployTicketLedger s = _script(sponsor, sponsor, 1_000);
        vm.expectRevert(bytes("INITIAL_OWNER must not be the sponsor"));
        s.run();
    }

    /// The Safe signer's key is not the hot card key (audit 1059 L-8). The
    /// sponsor here is the one signer MockSafe lists, so only this check trips.
    function test_Production_RefusesTheSignerAsSponsor() public {
        vm.chainId(OTHER_PROD_CHAIN);
        _etchSafe(owner);
        TestableDeployTicketLedger s = _script(owner, address(uint160(0x5165)), 1_000);
        vm.expectRevert(bytes("INITIAL_OWNER_SIGNER must not be the sponsor"));
        s.run();
    }

    /// An EIP-7702 deployer has code; it must still not be the owner (audit 960 I-4).
    function test_Production_RefusesTheDeployerAsOwner() public {
        vm.chainId(OTHER_PROD_CHAIN);
        address deployer = vm.addr(SCRIPT_DEPLOYER_PK);
        _etchSafe(deployer);
        TestableDeployTicketLedger s = _script(deployer, sponsor, 1_000);
        vm.expectRevert(bytes("INITIAL_OWNER must not be the deployer"));
        s.run();
    }

    /// The gas-only deployer must never double as the hot sponsor (audit 961 L-3).
    function test_Production_RefusesTheDeployerAsSponsor() public {
        vm.chainId(OTHER_PROD_CHAIN);
        _etchSafe(owner);
        TestableDeployTicketLedger s = _script(owner, vm.addr(SCRIPT_DEPLOYER_PK), 1_000);
        vm.expectRevert(bytes("INITIAL_SPONSOR must not be the deployer"));
        s.run();
    }

    /// The gas key sits in a file for the deploy; it must never be the key that
    /// signs for the Safe. The Safe here lists every address, the deployer
    /// included, so only this check trips.
    function test_Production_RefusesTheDeployerAsOwnerSigner() public {
        vm.chainId(OTHER_PROD_CHAIN);
        _etchSafe(owner);
        vm.etch(SAFE_L2_141, address(new ListsEverySigner()).code);
        TestableDeployTicketLedger s = _script(owner, sponsor, 1_000);
        s.setOwnerSigner(vm.addr(SCRIPT_DEPLOYER_PK));
        vm.expectRevert(bytes("INITIAL_OWNER_SIGNER must not be the deployer"));
        s.run();
    }

    /// Every owner of an m-of-n Safe signs for it, not only the named signer:
    /// the gas key is none of them. This Safe lists every address.
    function test_Production_RefusesTheDeployerAsAnOwner() public {
        vm.chainId(OTHER_PROD_CHAIN);
        _etchSafe(owner);
        vm.etch(SAFE_L2_141, address(new ListsEverySigner()).code);
        TestableDeployTicketLedger s = _script(owner, sponsor, 1_000);
        vm.expectRevert(bytes("the deployer must not be an owner of INITIAL_OWNER"));
        s.run();
    }

    /// Nor is the hot card key. This Safe lists the signer, the sponsor and
    /// both delegates, but not the deployer.
    function test_Production_RefusesTheSponsorAsAnOwner() public {
        vm.chainId(OTHER_PROD_CHAIN);
        _etchSafe(owner);
        vm.etch(SAFE_L2_141, address(new ListsSomeKeys()).code);
        TestableDeployTicketLedger s = _script(owner, sponsor, 1_000);
        vm.expectRevert(bytes("INITIAL_SPONSOR must not be an owner of INITIAL_OWNER"));
        s.run();
    }

    /// Nor the delegate keys (a sponsor the Safe does not list, so these are reached).
    function test_Production_RefusesTheDelegateAsAnOwner() public {
        vm.chainId(OTHER_PROD_CHAIN);
        _etchSafe(owner);
        vm.etch(SAFE_L2_141, address(new ListsSomeKeys()).code);
        TestableDeployTicketLedger s = _script(owner, OTHER_SPONSOR, 1_000);
        s.setDelegates(DELEGATE, address(0));
        vm.expectRevert(bytes("PLANNED_DELEGATE must not be an owner of INITIAL_OWNER"));
        s.run();
    }

    function test_Production_RefusesTheStandbyAsAnOwner() public {
        vm.chainId(OTHER_PROD_CHAIN);
        _etchSafe(owner);
        vm.etch(SAFE_L2_141, address(new ListsSomeKeys()).code);
        TestableDeployTicketLedger s = _script(owner, OTHER_SPONSOR, 1_000);
        s.setDelegates(OTHER_DELEGATE, STANDBY);
        vm.expectRevert(bytes("STANDBY_DELEGATE must not be an owner of INITIAL_OWNER"));
        s.run();
    }

    function test_Production_AcceptsARealSafeOwner() public {
        vm.chainId(OTHER_PROD_CHAIN);
        _etchSafe(owner);
        WoCoTicketLedger ledger = _script(owner, sponsor, 1_000).run();
        assertEq(ledger.owner(), owner);
        assertEq(ledger.disputeAuthority(), owner);
    }

    /// Version 3's time rules are argued for Base's clock (audit 1290 L-3): no
    /// Arbitrum One deploy, even with WoCo's Safe there and the confirmation set.
    /// (Arbitrum One's pin and confirmation stay tested by the sub-ENS script's
    /// production tests, which share them.)
    function test_ArbitrumOne_RefusedForVersion3() public {
        vm.chainId(42161);
        _etchSafe(WOCO_SAFE);
        TestableDeployTicketLedger s = _script(WOCO_SAFE, sponsor, 1_000);
        s.setConfirmArbitrumOne(true);
        vm.expectRevert(bytes(NOT_ON_ARBITRUM));
        s.run();
    }

    /// The chain refusal comes first: it does not depend on any other input.
    function test_ArbitrumOne_RefusedBeforeAnyOtherCheck() public {
        vm.chainId(42161);
        TestableDeployTicketLedger s = _script(owner, sponsor, 1_000);
        vm.expectRevert(bytes(NOT_ON_ARBITRUM));
        s.run();
    }

    /// Nor any other production chain nobody has read the clock notes for
    /// (OP Mainnet here), whatever Safe and confirmations it is given.
    function test_UnreviewedChain_Refused() public {
        vm.chainId(10);
        _etchSafe(owner);
        TestableDeployTicketLedger s = _script(owner, sponsor, 1_000);
        s.setConfirmArbitrumOne(true);
        s.setConfirmBase(true);
        vm.expectRevert(bytes(NOT_ON_ARBITRUM));
        s.run();
    }

    /// The production script itself lists Base and nothing else (the harness
    /// adds a stand-in chain for the Safe-check tests).
    function test_V3Chains_BaseOnly() public {
        V3ChainsProbe p = new V3ChainsProbe();
        assertTrue(p.reviewed(8453));
        assertFalse(p.reviewed(42161));
        assertFalse(p.reviewed(10));
        assertFalse(p.reviewed(OTHER_PROD_CHAIN));
    }

    /// The stand-in chain is the tests' alone: the script itself treats no
    /// chain as one.
    function test_StandInChain_OffOutsideTests() public {
        V3ChainsProbe p = new V3ChainsProbe();
        assertFalse(p.standIn(OTHER_PROD_CHAIN));
        assertFalse(p.standIn(10));
    }

    string constant NOT_ON_ARBITRUM =
        "ledger v3's time rules are written for Base: it deploys on Base (8453) or a testnet only";

    /// Other chains never need it.
    function test_OtherChains_NeedNoConfirmation() public {
        vm.chainId(OTHER_PROD_CHAIN);
        _etchSafe(owner);
        WoCoTicketLedger ledger = _script(owner, sponsor, 1_000).run();
        assertEq(ledger.owner(), owner);
    }

    /// Testnet rehearsals (here the local chain) may use an EOA owner.
    function test_Testnets_AllowAnEoaOwner() public {
        WoCoTicketLedger ledger = _script(owner, sponsor, 1_000).run();
        assertEq(owner.code.length, 0);
        assertEq(ledger.owner(), owner);
    }

    // ── Base: pinned like Arbitrum One, behind its own confirmation ──────────

    function test_Base_RefusesWithoutTheConfirmation() public {
        vm.chainId(8453);
        _etchSafe(owner);
        TestableDeployTicketLedger s = _script(owner, sponsor, 1_000);
        vm.expectRevert(bytes("Set CONFIRM_BASE_DEPLOY=true to deploy on Base"));
        s.run();
    }

    /// A confirmation names its chain: Arbitrum One's never confirms Base.
    function test_Base_AnArbitrumConfirmationDoesNotCount() public {
        vm.chainId(8453);
        _etchSafe(owner);
        TestableDeployTicketLedger s = _script(owner, sponsor, 1_000);
        s.setConfirmArbitrumOne(true);
        vm.expectRevert(bytes("Set CONFIRM_BASE_DEPLOY=true to deploy on Base"));
        s.run();
    }

    /// Any genuine Safe that lists our signer is still not ours: on Base only
    /// the pinned owner Safe is.
    function test_Base_RefusesAnyOtherGenuineSafe() public {
        vm.chainId(8453);
        _etchSafe(owner);
        TestableDeployTicketLedger s = _script(owner, sponsor, 1_000);
        s.setConfirmBase(true);
        vm.expectRevert(bytes("INITIAL_OWNER is not the WoCo owner Safe"));
        s.run();
    }

    /// The deploy this file exists for: Base, confirmed, the pinned owner Safe,
    /// the real records (which must name the Arbitrum One Safe, and do).
    function test_Base_AcceptsTheWoCoOwnerSafe() public {
        vm.chainId(8453);
        _etchSafe(WOCO_SAFE);
        TestableDeployTicketLedger s = _script(WOCO_SAFE, sponsor, 1_000);
        s.setConfirmBase(true);
        WoCoTicketLedger ledger = s.run();
        assertEq(ledger.owner(), WOCO_SAFE);
        assertEq(ledger.disputeAuthority(), WOCO_SAFE);
    }

    // ── The replacement delegate: chosen before the deploy ───────────────────
    // Any address ever made a sponsor, the constructor's included, is retired as
    // a delegate for good (audit 1286 L-3), so the delegate is picked first and
    // checked against every role this deploy hands out.

    /// Delegates are not registered on chain and swaps are off by default
    /// (owner 2026-11-23), so a production deploy needs none: a delegate key
    /// made later only has to be one that was never a sponsor.
    function test_Production_DeploysWithNoDelegate() public {
        vm.chainId(OTHER_PROD_CHAIN);
        _etchSafe(owner);
        TestableDeployTicketLedger s = _script(owner, sponsor, 1_000);
        s.setDelegates(address(0), address(0));
        assertEq(s.run().owner(), owner);
    }

    function test_Production_DeploysWithADelegateAndNoStandby() public {
        vm.chainId(OTHER_PROD_CHAIN);
        _etchSafe(owner);
        TestableDeployTicketLedger s = _script(owner, sponsor, 1_000);
        s.setDelegates(DELEGATE, address(0));
        WoCoTicketLedger ledger = s.run();
        assertFalse(ledger.retiredDelegates(DELEGATE));
    }

    /// A standby with nothing to stand in for is an input mistake (the two
    /// were likely swapped), on every chain.
    function test_Refuses_AStandbyWithoutADelegate() public {
        TestableDeployTicketLedger s = _script(owner, sponsor, 1_000);
        s.setDelegates(address(0), STANDBY);
        vm.expectRevert(bytes(STANDBY_WITHOUT_DELEGATE));
        s.run();
    }

    function test_Production_RefusesAStandbyWithoutADelegate() public {
        vm.chainId(OTHER_PROD_CHAIN);
        _etchSafe(owner);
        TestableDeployTicketLedger s = _script(owner, sponsor, 1_000);
        s.setDelegates(address(0), STANDBY);
        vm.expectRevert(bytes(STANDBY_WITHOUT_DELEGATE));
        s.run();
    }

    function test_Testnets_NeedNoDelegate() public {
        TestableDeployTicketLedger s = _script(owner, sponsor, 1_000);
        s.setDelegates(address(0), address(0));
        assertEq(s.run().owner(), owner);
    }

    /// A rehearsal with an EOA owner names no Safe signer either: an unset
    /// delegate is not compared with an unset signer.
    function test_Testnets_NeedNoDelegateNorSigner() public {
        TestableDeployTicketLedger s = _script(owner, sponsor, 1_000);
        s.setDelegates(address(0), address(0));
        s.setOwnerSigner(address(0));
        assertEq(s.run().owner(), owner);
    }

    function test_Refuses_TheSponsorAsDelegate() public {
        _refusesDelegate(sponsor, STANDBY, "PLANNED_DELEGATE must not be the sponsor: an address ever made a sponsor can never be a delegate");
    }

    function test_Refuses_TheSponsorAsStandby() public {
        _refusesDelegate(DELEGATE, sponsor, "STANDBY_DELEGATE must not be the sponsor: an address ever made a sponsor can never be a delegate");
    }

    function test_Refuses_TheDeployerAsDelegate() public {
        _refusesDelegate(vm.addr(SCRIPT_DEPLOYER_PK), STANDBY, "PLANNED_DELEGATE must not be the deployer");
    }

    function test_Refuses_TheDeployerAsStandby() public {
        _refusesDelegate(DELEGATE, vm.addr(SCRIPT_DEPLOYER_PK), "STANDBY_DELEGATE must not be the deployer");
    }

    function test_Refuses_TheOwnerAsDelegate() public {
        _refusesDelegate(owner, STANDBY, "PLANNED_DELEGATE must not be the owner");
    }

    function test_Refuses_TheOwnerAsStandby() public {
        _refusesDelegate(DELEGATE, owner, "STANDBY_DELEGATE must not be the owner");
    }

    function test_Refuses_TheSignerAsDelegate() public {
        _refusesDelegate(SAFE_SIGNER, STANDBY, "PLANNED_DELEGATE must not be the owner Safe's signer");
    }

    function test_Refuses_TheSignerAsStandby() public {
        _refusesDelegate(DELEGATE, SAFE_SIGNER, "STANDBY_DELEGATE must not be the owner Safe's signer");
    }

    function test_Refuses_TheStandbyAsTheDelegate() public {
        _refusesDelegate(DELEGATE, DELEGATE, "STANDBY_DELEGATE must not be PLANNED_DELEGATE");
    }

    /// The same checks hold off testnets, behind every production check.
    function test_Production_RefusesTheSponsorAsDelegate() public {
        vm.chainId(OTHER_PROD_CHAIN);
        _etchSafe(owner);
        _refusesDelegate(sponsor, STANDBY, "PLANNED_DELEGATE must not be the sponsor: an address ever made a sponsor can never be a delegate");
    }

    function test_Run_TheDelegatesStayEligible() public {
        vm.chainId(OTHER_PROD_CHAIN);
        _etchSafe(owner);
        WoCoTicketLedger ledger = _script(owner, sponsor, 1_000).run();
        assertFalse(ledger.retiredDelegates(DELEGATE));
        assertFalse(ledger.retiredDelegates(STANDBY));
        assertTrue(ledger.retiredDelegates(sponsor), "the constructor's sponsor is retired as a delegate");
    }

    function _refusesDelegate(address delegate, address standby, string memory reason) internal {
        TestableDeployTicketLedger s = _script(owner, sponsor, 1_000);
        s.setDelegates(delegate, standby);
        vm.expectRevert(bytes(reason));
        s.run();
    }

    // ── Addresses never repeat across chains (Phase 5 gate G2) ───────────────

    function test_Refuses_AnAddressARecordNames() public {
        TestableDeployTicketLedger s = _script(owner, sponsor, 1_000);
        s.setRecords("test/fixtures/deploy-records-collision", false);
        vm.expectRevert(
            bytes("the ledger would land at an address a WoCo deployment record already names: deploy from a fresh key")
        );
        s.run();
    }

    /// A local-chain record never counts: tests write and remove them beside
    /// the real records while other suites run. The address that refuses above
    /// passes when only a 31337 file names it.
    function test_Records_ALocalChainRecordDoesNotCount() public {
        TestableDeployTicketLedger s = _script(owner, sponsor, 1_000);
        s.setRecords("test/fixtures/deploy-records-local", false);
        assertFalse(s.recordsMention(0xCF75462c9e7fFf4eEB0c50185087a0fb9A056d2b));
        assertEq(s.run().owner(), owner);
    }

    /// The check reads the real records, case ignored: both Arbitrum One
    /// ledgers, and the old deployer's first two contracts (its nonce 0 and 1),
    /// which is where that key's first Base deploys would land.
    function test_Records_TheRealRecordsAreRead() public {
        TestableDeployTicketLedger s = _script(owner, sponsor, 1_000);
        assertTrue(s.recordsMention(0x5cD8394EF7A4E50403fF72d6aDDd4582332A6050), "ledger v2");
        assertTrue(s.recordsMention(0xEa6Eb3E153164c451A3CCdc41e1D93Cc76Ba65A2), "ledger v1");
        assertTrue(s.recordsMention(0x172031E6a8428617B05F2002e0e278bb8fb3Ed8A), "0xff97 nonce 0");
        assertTrue(s.recordsMention(0x8630000177d44ec12e4752Ae0C8b26390d30A2B6), "0xff97 nonce 1");
        assertFalse(s.recordsMention(0xCF75462c9e7fFf4eEB0c50185087a0fb9A056d2b), "this test's first address");
    }

    function test_Refuses_WhenTheChainsRecordExists() public {
        TestableDeployTicketLedger s = _script(owner, sponsor, 1_000);
        s.setRecords("test/fixtures/deploy-records-existing", true);
        vm.expectRevert(
            bytes(
                "test/fixtures/deploy-records-existing/31337-ledger3.json exists: move the earlier deploy's record aside first, never write over it"
            )
        );
        s.run();
    }

    /// A deploy that is asked to writes the chain's record, naming what it
    /// deployed. (A script dry run writes none: `forge test` is never one, so
    /// that was checked on a local chain.)
    function test_Records_ADeployWritesTheChainsRecord() public {
        string memory dir = "cache/deploy-records-written/ledger";
        string memory path = string.concat(dir, "/31337-ledger3.json");
        vm.createDir(dir, true);
        if (vm.exists(path)) vm.removeFile(path);
        TestableDeployTicketLedger s = _script(owner, sponsor, 1_000);
        s.setRecords(dir, true);
        WoCoTicketLedger ledger = s.run();
        string memory json = vm.readFile(path);
        vm.removeFile(path);
        assertEq(vm.parseJsonAddress(json, ".address"), address(ledger));
        assertEq(vm.parseJsonAddress(json, ".owner"), owner);
        assertEq(vm.parseJsonAddress(json, ".initialSponsor"), sponsor);
        assertEq(vm.parseJsonBytes32(json, ".runtimeCodeHash"), address(ledger).codehash);
    }

    /// Off testnets the records must be WoCo's, Arbitrum ones included: a
    /// directory that names nothing (here, only a local-chain record, which
    /// never counts) would otherwise pass every address for want of anything
    /// to compare against.
    function test_Production_RefusesRecordsThatDoNotNameLedgerV1() public {
        vm.chainId(OTHER_PROD_CHAIN);
        _etchSafe(owner);
        TestableDeployTicketLedger s = _script(owner, sponsor, 1_000);
        s.setRecords("test/fixtures/deploy-records-local", false);
        vm.expectRevert(
            bytes(
                "test/fixtures/deploy-records-local does not name ledger v1 (Arbitrum One): deploy from WoCo's own checkout, with deployments/ complete"
            )
        );
        s.run();
    }

    /// Naming the owner Safe is not enough: the Base records will name it too,
    /// so a directory holding only those would pass a Safe check.
    function test_Production_RefusesRecordsThatNameOnlyTheSafe() public {
        vm.chainId(OTHER_PROD_CHAIN);
        _etchSafe(owner);
        TestableDeployTicketLedger s = _script(owner, sponsor, 1_000);
        s.setRecords("test/fixtures/deploy-records-safe-only", false);
        vm.expectRevert(
            bytes(
                "test/fixtures/deploy-records-safe-only does not name ledger v1 (Arbitrum One): deploy from WoCo's own checkout, with deployments/ complete"
            )
        );
        s.run();
    }

    /// The same records pass on a testnet, where a rehearsal may run anywhere.
    function test_Testnets_NeedNoLedgerV1InTheRecords() public {
        TestableDeployTicketLedger s = _script(owner, sponsor, 1_000);
        s.setRecords("test/fixtures/deploy-records-local", false);
        assertEq(s.run().owner(), owner);
    }

    /// A symlink is refused, never skipped: skipping it would leave the record
    /// it stands for out of the check.
    function test_Records_ASymlinkIsRefused() public {
        TestableDeployTicketLedger s = _script(owner, sponsor, 1_000);
        s.setRecords("test/fixtures/deploy-records-symlink", false);
        vm.expectRevert(
            bytes(
                string.concat(
                    vm.projectRoot(),
                    "/test/fixtures/deploy-records-symlink/42161-ledger.json is a symlink: a deployment record must be a file in the records directory"
                )
            )
        );
        s.run();
    }

    address constant SAFE_SIGNER = address(uint160(0x5165));
    address constant DELEGATE = address(uint160(0xDE1E6A7E));
    address constant STANDBY = address(uint160(0x57A9DB1E));
    address constant OTHER_SPONSOR = address(uint160(0x50000002));
    address constant OTHER_DELEGATE = address(uint160(0xDE1E6A7F));
    string constant STANDBY_WITHOUT_DELEGATE =
        "STANDBY_DELEGATE without PLANNED_DELEGATE: name the delegate it stands in for";
}

/// Answers like a Safe whose one signer is `SIGNER`; no storage, so its code can be etched.
contract MockSafe {
    address internal constant SIGNER = address(uint160(0x5165));

    function getThreshold() external pure returns (uint256) {
        return 1;
    }

    function isOwner(address a) external pure returns (bool) {
        return a == SIGNER;
    }
}

contract TestableDeployTicketLedger is DeployWoCoTicketLedger {
    Config internal cfg;
    string internal recordsDir = "deployments";

    constructor(uint256 deployerPk_, address owner_, address sponsor_, uint256 perHour_) {
        cfg.deployerPk = deployerPk_;
        cfg.owner = owner_;
        cfg.ownerSigner = address(uint160(0x5165));
        cfg.sponsor = sponsor_;
        cfg.perHour = perHour_;
        cfg.delegate = address(uint160(0xDE1E6A7E));
        cfg.standbyDelegate = address(uint160(0x57A9DB1E));
        cfg.writeDeploymentRecord = false;
    }

    function setOwnerSigner(address s) external {
        cfg.ownerSigner = s;
    }

    function setConfirmArbitrumOne(bool v) external {
        cfg.confirmArbitrumOne = v;
    }

    function setConfirmBase(bool v) external {
        cfg.confirmBase = v;
    }

    function setDelegates(address delegate_, address standby_) external {
        cfg.delegate = delegate_;
        cfg.standbyDelegate = standby_;
    }

    function setRecords(string memory dir, bool write) external {
        recordsDir = dir;
        cfg.writeDeploymentRecord = write;
    }

    function _config() internal view override returns (Config memory) {
        return cfg;
    }

    function _recordsDir() internal view override returns (string memory) {
        return recordsDir;
    }

    /// The production checks are exercised one at a time on a stand-in chain
    /// (the test file's OTHER_PROD_CHAIN), where no pinned Safe refuses the
    /// test's own Safe first. Arbitrum One and every other chain stay refused.
    function _isV3ProductionChain(uint256 id) internal pure override returns (bool) {
        return id == 8453 || id == 999_999;
    }

    function _isStandInProductionChain(uint256 id) internal pure override returns (bool) {
        return id == 999_999;
    }
}

/// A Safe singleton that lists every address as an owner, so a check after the
/// owner-list check can be tripped with any signer.
contract ListsEverySigner {
    function getThreshold() external pure returns (uint256) {
        return 1;
    }

    function isOwner(address) external pure returns (bool) {
        return true;
    }
}

/// Answers like an m-of-n Safe whose owners are the signer 0x5165, the shared
/// script sponsor and the test file's two delegates; never the deployer.
contract ListsSomeKeys {
    function getThreshold() external pure returns (uint256) {
        return 1;
    }

    function isOwner(address a) external pure returns (bool) {
        return a == address(uint160(0x5165)) || a == address(uint160(0x50000001))
            || a == address(uint160(0xDE1E6A7E)) || a == address(uint160(0x57A9DB1E));
    }
}

/// Reads the production script's own chain list, with no harness override.
contract V3ChainsProbe is DeployWoCoTicketLedger {
    function reviewed(uint256 id) external pure returns (bool) {
        return _isV3ProductionChain(id);
    }

    function standIn(uint256 id) external pure returns (bool) {
        return _isStandInProductionChain(id);
    }
}
