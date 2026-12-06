// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ScriptEnvFixture} from "./ScriptEnvFixture.sol";
import {DeploySubEnsRegistry} from "../script/DeploySubEnsRegistry.s.sol";
import {L2Registry} from "../src/durin/L2Registry.sol";
import {WoCoRegistrar} from "../src/WoCoRegistrar.sol";

/**
 * The sub-ENS deploy script's production checks (Phase 5c, the Base deploy):
 * off testnets the admin is an official Safe we sign for, pinned on Arbitrum
 * One and Base behind that chain's own confirmation; the sponsor, deployer,
 * admin and its signer are four different keys; no contract the deploy creates
 * lands at an address a WoCo record names; no record is written over.
 *
 * The happy path and the tripwire stay in DeploySubEnsRegistry.t.sol (local
 * chain, where none of this applies). Every input varies through
 * `ProductionSubEns`, never the environment (test/ScriptEnvFixture.sol).
 */
contract DeploySubEnsRegistryProductionTest is ScriptEnvFixture {
    uint256 constant OTHER_PROD_CHAIN = 999_999;
    address constant SAFE_L2_141 = 0x29fcB43b46531BcA003ddC8FCB67FFE91900C762;
    address constant WOCO_SAFE = 0xD26abFb5fBd37eFBD876e87cB169286eF0f14BA2;
    address constant SIGNER = address(uint160(0x5165));

    /// Runtime code of the live owner Safe (SafeProxy 1.4.1), as in DeployTicketLedger.t.sol.
    bytes constant PROXY_141 = hex"608060405273ffffffffffffffffffffffffffffffffffffffff600054167fa619486e0000000000000000000000000000000000000000000000000000000060003514156050578060005260206000f35b3660008037600080366000845af43d6000803e60008114156070573d6000fd5b3d6000f3fea264697066735822122003d1488ee65e08fa41e58e888a9865554c535f2c77126a82cb4c0f917f31441364736f6c63430007060033";

    address admin = address(uint160(0x5AFE));

    function setUp() public {
        _setSharedScriptEnv();
    }

    function _etchSafe(address a) internal {
        vm.etch(a, PROXY_141);
        vm.store(a, bytes32(0), bytes32(uint256(uint160(SAFE_L2_141))));
        vm.etch(SAFE_L2_141, address(new OneSignerSafe()).code);
    }

    function _script(address admin_) internal returns (ProductionSubEns) {
        return new ProductionSubEns(admin_, SCRIPT_SPONSOR, SIGNER);
    }

    // ── Any production chain ─────────────────────────────────────────────────

    function test_Production_AcceptsAnOfficialSafeThatListsTheSigner() public {
        vm.chainId(OTHER_PROD_CHAIN);
        _etchSafe(admin);
        (address registry, address registrar) = _script(admin).run();
        assertEq(L2Registry(registry).owner(), admin);
        assertEq(WoCoRegistrar(registrar).owner(), admin);
    }

    /// Code and the 7702 check were the whole admin rule before; a contract that
    /// is not the official proxy passes both.
    function test_Production_RefusesAContractThatIsNotAnOfficialSafe() public {
        vm.chainId(OTHER_PROD_CHAIN);
        vm.etch(admin, address(new OneSignerSafe()).code);
        ProductionSubEns s = _script(admin);
        vm.expectRevert(bytes("REGISTRY_ADMIN is not an official Safe proxy"));
        s.run();
    }

    function test_Production_RefusesAnOfficialProxyOfAnUnofficialSingleton() public {
        vm.chainId(OTHER_PROD_CHAIN);
        address rogue = address(0xB0605);
        vm.etch(admin, PROXY_141);
        vm.store(admin, bytes32(0), bytes32(uint256(uint160(rogue))));
        vm.etch(rogue, address(new OneSignerSafe()).code);
        ProductionSubEns s = _script(admin);
        vm.expectRevert(bytes("REGISTRY_ADMIN is not a proxy of an official Safe singleton"));
        s.run();
    }

    function test_Production_RefusesASafeThatDoesNotAnswerGetThreshold() public {
        vm.chainId(OTHER_PROD_CHAIN);
        vm.etch(admin, PROXY_141);
        vm.store(admin, bytes32(0), bytes32(uint256(uint160(SAFE_L2_141))));
        vm.etch(SAFE_L2_141, hex"00");
        ProductionSubEns s = _script(admin);
        vm.expectRevert(bytes("REGISTRY_ADMIN does not answer getThreshold() like a Safe"));
        s.run();
    }

    function test_Production_RefusesAMissingAdminSigner() public {
        vm.chainId(OTHER_PROD_CHAIN);
        _etchSafe(admin);
        ProductionSubEns s = _script(admin);
        s.setAdminSigner(address(0));
        vm.expectRevert(bytes("REGISTRY_ADMIN_SIGNER must be set to a signer of the owner Safe"));
        s.run();
    }

    function test_Production_RefusesASafeThatDoesNotListTheSigner() public {
        vm.chainId(OTHER_PROD_CHAIN);
        _etchSafe(admin);
        ProductionSubEns s = _script(admin);
        s.setAdminSigner(address(0xBAD));
        vm.expectRevert(bytes("REGISTRY_ADMIN_SIGNER is not an owner of REGISTRY_ADMIN"));
        s.run();
    }

    /// An EIP-7702 deployer has code; it must still not take the seat.
    function test_Production_RefusesTheDeployerAsAdmin() public {
        vm.chainId(OTHER_PROD_CHAIN);
        address deployer = vm.addr(SCRIPT_DEPLOYER_PK);
        _etchSafe(deployer);
        ProductionSubEns s = _script(deployer);
        vm.expectRevert(bytes("REGISTRY_ADMIN must not be the deployer"));
        s.run();
    }

    function test_Production_RefusesTheSponsorAsAdmin() public {
        vm.chainId(OTHER_PROD_CHAIN);
        _etchSafe(SCRIPT_SPONSOR);
        ProductionSubEns s = _script(SCRIPT_SPONSOR);
        vm.expectRevert(bytes("SPONSOR_ADDRESS must not be the registry admin"));
        s.run();
    }

    /// The Safe's human signer and the hot names key stay apart (audit 1059 L-8's rule).
    /// This Safe lists every address, so the signer check is reached.
    function test_Production_RefusesTheSignerAsSponsor() public {
        vm.chainId(OTHER_PROD_CHAIN);
        _etchSafe(admin);
        vm.etch(SAFE_L2_141, address(new AnySignerSafe()).code);
        ProductionSubEns s = _script(admin);
        s.setAdminSigner(SCRIPT_SPONSOR);
        vm.expectRevert(bytes("SPONSOR_ADDRESS must not be the registry admin's signer"));
        s.run();
    }

    /// The gas-only deployer never doubles as the hot names key (audit 961 L-3's rule).
    function test_Production_RefusesTheDeployerAsSponsor() public {
        vm.chainId(OTHER_PROD_CHAIN);
        _etchSafe(admin);
        ProductionSubEns s = _script(admin);
        s.setSponsor(vm.addr(SCRIPT_DEPLOYER_PK));
        vm.expectRevert(bytes("SPONSOR_ADDRESS must not be the deployer"));
        s.run();
    }

    /// The gas key sits in a file for the deploy; it never signs for the Safe.
    /// This Safe lists every address, so only this check trips.
    function test_Production_RefusesTheDeployerAsAdminSigner() public {
        vm.chainId(OTHER_PROD_CHAIN);
        _etchSafe(admin);
        vm.etch(SAFE_L2_141, address(new AnySignerSafe()).code);
        ProductionSubEns s = _script(admin);
        s.setAdminSigner(vm.addr(SCRIPT_DEPLOYER_PK));
        vm.expectRevert(bytes("REGISTRY_ADMIN_SIGNER must not be the deployer"));
        s.run();
    }

    /// Every owner of an m-of-n Safe signs for it, not only the named signer:
    /// the gas key is none of them. This Safe lists every address.
    function test_Production_RefusesTheDeployerAsAnOwner() public {
        vm.chainId(OTHER_PROD_CHAIN);
        _etchSafe(admin);
        vm.etch(SAFE_L2_141, address(new AnySignerSafe()).code);
        ProductionSubEns s = _script(admin);
        vm.expectRevert(bytes("the deployer must not be an owner of REGISTRY_ADMIN"));
        s.run();
    }

    /// Nor is the hot names key. This Safe lists the signer and the sponsor.
    function test_Production_RefusesTheSponsorAsAnOwner() public {
        vm.chainId(OTHER_PROD_CHAIN);
        _etchSafe(admin);
        vm.etch(SAFE_L2_141, address(new TwoSignerSafe()).code);
        ProductionSubEns s = _script(admin);
        vm.expectRevert(bytes("SPONSOR_ADDRESS must not be an owner of REGISTRY_ADMIN"));
        s.run();
    }

    /// Off testnets the records must be WoCo's own, Arbitrum ones included: a
    /// directory naming nothing would pass every address.
    function test_Production_RefusesRecordsThatDoNotNameLedgerV1() public {
        vm.chainId(OTHER_PROD_CHAIN);
        _etchSafe(admin);
        ProductionSubEns s = _script(admin);
        s.setRecords("test/fixtures/deploy-records-local", false);
        vm.expectRevert(
            bytes(
                "test/fixtures/deploy-records-local does not name ledger v1 (Arbitrum One): deploy from WoCo's own checkout, with deployments/ complete"
            )
        );
        s.run();
    }

    /// Naming the owner Safe is not enough: the Base records will name it too.
    function test_Production_RefusesRecordsThatNameOnlyTheSafe() public {
        vm.chainId(OTHER_PROD_CHAIN);
        _etchSafe(admin);
        ProductionSubEns s = _script(admin);
        s.setRecords("test/fixtures/deploy-records-safe-only", false);
        vm.expectRevert(
            bytes(
                "test/fixtures/deploy-records-safe-only does not name ledger v1 (Arbitrum One): deploy from WoCo's own checkout, with deployments/ complete"
            )
        );
        s.run();
    }

    // ── Base and Arbitrum One: pinned, each behind its own confirmation ──────

    function test_Base_RefusesWithoutTheConfirmation() public {
        vm.chainId(8453);
        _etchSafe(admin);
        ProductionSubEns s = _script(admin);
        vm.expectRevert(bytes("Set CONFIRM_BASE_DEPLOY=true to deploy on Base"));
        s.run();
    }

    function test_Base_AnArbitrumConfirmationDoesNotCount() public {
        vm.chainId(8453);
        _etchSafe(admin);
        ProductionSubEns s = _script(admin);
        s.setConfirmations(true, false);
        vm.expectRevert(bytes("Set CONFIRM_BASE_DEPLOY=true to deploy on Base"));
        s.run();
    }

    function test_Base_RefusesAnyOtherGenuineSafe() public {
        vm.chainId(8453);
        _etchSafe(admin);
        ProductionSubEns s = _script(admin);
        s.setConfirmations(false, true);
        vm.expectRevert(bytes("REGISTRY_ADMIN is not the WoCo owner Safe"));
        s.run();
    }

    function test_Base_AcceptsTheWoCoOwnerSafe() public {
        vm.chainId(8453);
        _etchSafe(WOCO_SAFE);
        ProductionSubEns s = _script(WOCO_SAFE);
        s.setConfirmations(false, true);
        (address registry, address registrar) = s.run();
        assertEq(L2Registry(registry).owner(), WOCO_SAFE);
        assertEq(WoCoRegistrar(registrar).owner(), WOCO_SAFE);
    }

    /// A chain with no pinned Safe is not one these scripts deploy to, whatever
    /// genuine Safe and confirmations are offered.
    function test_UnpinnedChain_Refused() public {
        vm.chainId(10);
        _etchSafe(admin);
        ProductionSubEns s = _script(admin);
        s.setConfirmations(true, true);
        vm.expectRevert(bytes("not a chain these scripts deploy to: Arbitrum One (42161), Base (8453) or a testnet"));
        s.run();
    }

    function test_ArbitrumOne_RefusesWithoutTheConfirmation() public {
        vm.chainId(42161);
        _etchSafe(WOCO_SAFE);
        ProductionSubEns s = _script(WOCO_SAFE);
        s.setConfirmations(false, true);
        vm.expectRevert(bytes("Set CONFIRM_ARBITRUM_ONE_DEPLOY=true to deploy on Arbitrum One"));
        s.run();
    }

    function test_ArbitrumOne_RefusesAnyOtherGenuineSafe() public {
        vm.chainId(42161);
        _etchSafe(admin);
        ProductionSubEns s = _script(admin);
        s.setConfirmations(true, false);
        vm.expectRevert(bytes("REGISTRY_ADMIN is not the WoCo owner Safe"));
        s.run();
    }

    function test_ArbitrumOne_AcceptsTheWoCoOwnerSafe() public {
        vm.chainId(42161);
        _etchSafe(WOCO_SAFE);
        ProductionSubEns s = _script(WOCO_SAFE);
        s.setConfirmations(true, false);
        (address registry,) = s.run();
        assertEq(L2Registry(registry).owner(), WOCO_SAFE);
    }

    // ── Addresses never repeat across chains; records are never written over ─

    function test_Refuses_ADeployerContractAtARecordedAddress() public {
        ProductionSubEns s = _script(admin);
        vm.etch(admin, hex"00");
        s.setRecords("test/fixtures/deploy-records-collision", false);
        vm.expectRevert(
            bytes("the sub-ENS deployer would land at an address a WoCo deployment record already names: deploy from a fresh key")
        );
        s.run();
    }

    /// The deployer contract's own CREATEs are checked too: a fresh deployer
    /// contract is not enough if one of its children is named.
    function test_Refuses_ARegistrarAtARecordedAddress() public {
        ProductionSubEns s = _script(admin);
        vm.etch(admin, hex"00");
        s.setRecords("test/fixtures/deploy-records-child", false);
        vm.expectRevert(
            bytes("the registrar would land at an address a WoCo deployment record already names: deploy from a fresh key")
        );
        s.run();
    }

    function test_Refuses_WhenTheChainsRecordExists() public {
        ProductionSubEns s = _script(admin);
        vm.etch(admin, hex"00");
        s.setRecords("test/fixtures/deploy-records-existing", true);
        vm.expectRevert(
            bytes(
                "test/fixtures/deploy-records-existing/31337-subens.json exists: move the earlier deploy's record aside first, never write over it"
            )
        );
        s.run();
    }

    /// A deploy that is asked to writes the chain's record, naming what it
    /// deployed. (A script dry run writes none: `forge test` is never one, so
    /// that was checked on a local chain.)
    function test_Records_ADeployWritesTheChainsRecord() public {
        string memory dir = "cache/deploy-records-written/subens";
        string memory path = string.concat(dir, "/31337-subens.json");
        vm.createDir(dir, true);
        if (vm.exists(path)) vm.removeFile(path);
        ProductionSubEns s = _script(admin);
        vm.etch(admin, hex"00");
        s.setRecords(dir, true);
        (address registry, address registrar) = s.run();
        string memory json = vm.readFile(path);
        vm.removeFile(path);
        assertEq(vm.parseJsonAddress(json, ".l2Registry"), registry);
        assertEq(vm.parseJsonAddress(json, ".wocoRegistrar"), registrar);
        assertEq(vm.parseJsonAddress(json, ".registryAdmin"), admin);
    }

    /// The addresses checked are the ones the deploy produced.
    function test_Run_TheCheckedAddressesAreTheDeployedOnes() public {
        ProductionSubEns s = _script(admin);
        vm.etch(admin, hex"00");
        address deployerContract = vm.computeCreateAddress(vm.addr(SCRIPT_DEPLOYER_PK), 0);
        (address registry, address registrar) = s.run();
        assertEq(registry, vm.computeCreateAddress(deployerContract, 2));
        assertEq(registrar, vm.computeCreateAddress(deployerContract, 3));
    }
}

/// Answers like a Safe singleton whose one signer is 0x5165; no storage, so its
/// code can be etched.
contract OneSignerSafe {
    function getThreshold() external pure returns (uint256) {
        return 1;
    }

    function isOwner(address a) external pure returns (bool) {
        return a == address(uint160(0x5165));
    }
}

/// Answers like a Safe singleton whose signers are 0x5165 and the shared script
/// sponsor (an m-of-n Safe that lists the hot names key).
contract TwoSignerSafe {
    function getThreshold() external pure returns (uint256) {
        return 1;
    }

    function isOwner(address a) external pure returns (bool) {
        return a == address(uint160(0x5165)) || a == address(uint160(0x50000001));
    }
}

/// Answers like a Safe singleton that lists every address as an owner.
contract AnySignerSafe {
    function getThreshold() external pure returns (uint256) {
        return 1;
    }

    function isOwner(address) external pure returns (bool) {
        return true;
    }
}

contract ProductionSubEns is DeploySubEnsRegistry {
    address internal admin;
    address internal sponsor;
    ProductionInputs internal inputs;
    string internal recordsDir = "deployments";

    constructor(address admin_, address sponsor_, address signer_) {
        admin = admin_;
        sponsor = sponsor_;
        inputs.adminSigner = signer_;
    }

    function setAdminSigner(address s) external {
        inputs.adminSigner = s;
    }

    function setSponsor(address s) external {
        sponsor = s;
    }

    function setConfirmations(bool arbitrumOne, bool base) external {
        inputs.confirmArbitrumOne = arbitrumOne;
        inputs.confirmBase = base;
    }

    function setRecords(string memory dir, bool write) external {
        recordsDir = dir;
        inputs.writeRecord = write;
    }

    function _registryAdmin() internal view override returns (address) {
        return admin;
    }

    function _sponsorAddress() internal view override returns (address) {
        return sponsor;
    }

    function _productionInputs() internal view override returns (ProductionInputs memory) {
        return inputs;
    }

    function _recordsDir() internal view override returns (string memory) {
        return recordsDir;
    }

    /// The test file's OTHER_PROD_CHAIN: every production check applies, but
    /// no pinned Safe refuses the test's own Safe first.
    function _isStandInProductionChain(uint256 id) internal pure override returns (bool) {
        return id == 999_999;
    }
}
