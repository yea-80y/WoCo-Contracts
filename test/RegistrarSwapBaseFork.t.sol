// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {RedeployRegistrar} from "../script/RedeployRegistrar.s.sol";
import {L2Registry} from "../src/durin/L2Registry.sol";
import {L2Resolver} from "../src/durin/L2Resolver.sol";
import {WoCoRegistrar} from "../src/WoCoRegistrar.sol";

/// @notice The registrar swap on Base (owner decision 2026-12-08: names carry the
///         account chain's address line only, never ETH's), rehearsed against the
///         deployed pair: the redeploy script builds the new registrar, the admin
///         Safe sends exactly the batch it prints, and afterwards a mint writes
///         Base's line alone while the old registrar can do nothing.
/// @dev    Skips without BASE_RPC_URL. Addresses come from deployments/8453-subens.json,
///         so the rehearsal is of the recorded deployment, not of copied constants.
///
///         The swap was made on 2026-12-11 and the record updated: `wocoRegistrar` is
///         the registrar it brought in, `wocoRegistrarPrev20261211` the one it retired.
///         The `test_fork_swap_*` rehearsals now replace the CURRENT registrar with a
///         fork-deployed one (the path of any later swap); `test_fork_recordedSwap_*`
///         pins the swap that was made.
///
///         NEW_REGISTRAR (optional, for a swap whose record is not yet updated): the
///         registrar REALLY deployed for it. The same checks then run against it
///         instead of a fork-deployed one: before the Safe signs (the batch is sent on
///         the fork), and after (already enrolled: nothing is sent).
contract RegistrarSwapBaseForkTest is Test {
    uint256 constant BASE_COIN_TYPE = 0x80002105;

    L2Registry registry;
    WoCoRegistrar oldRegistrar;
    WoCoRegistrar retired;
    address safe;
    address sponsor;
    address deployed;
    bytes32 recordedCodeHash;
    bytes32 retiredCodeHash;

    function setUp() public {
        string memory rpc = vm.envOr("BASE_RPC_URL", string(""));
        if (bytes(rpc).length == 0) {
            vm.skip(true);
            return;
        }
        vm.createSelectFork(rpc);
        string memory record = vm.readFile(string.concat(vm.projectRoot(), "/deployments/8453-subens.json"));
        assertEq(vm.parseJsonUint(record, ".chainId"), 8453);
        registry = L2Registry(vm.parseJsonAddress(record, ".l2Registry"));
        oldRegistrar = WoCoRegistrar(vm.parseJsonAddress(record, ".wocoRegistrar"));
        retired = WoCoRegistrar(vm.parseJsonAddress(record, ".wocoRegistrarPrev20261211"));
        recordedCodeHash = vm.parseJsonBytes32(record, ".wocoRegistrarCodeHash");
        retiredCodeHash = vm.parseJsonBytes32(record, ".wocoRegistrarCodeHashPrev20261211");
        safe = vm.parseJsonAddress(record, ".registryAdmin");
        sponsor = vm.parseJsonAddress(record, ".authorisedSponsor");
        deployed = vm.envOr("NEW_REGISTRAR", address(0));
        assertTrue(deployed != address(oldRegistrar), "NEW_REGISTRAR is the recorded registrar: run without it");

        assertEq(registry.owner(), safe, "registry admin is not the recorded Safe");
        assertEq(oldRegistrar.coinType(), BASE_COIN_TYPE);
        if (deployed == address(0) || !registry.registrars(deployed)) {
            // Before a swap: the deployment is as recorded.
            assertTrue(registry.registrars(address(oldRegistrar)), "recorded registrar not enrolled");
            assertTrue(oldRegistrar.authorisedSponsors(sponsor), "names sponsor not authorised");
        }
    }

    /// The 12-11 swap as recorded: the retired registrar is out of the registry and
    /// without its sponsor, never minted, and the recorded one mints with Base's line alone.
    function test_fork_recordedSwap_retiredIsOutAndMintsCarryNoEthLine() public {
        assertEq(address(oldRegistrar).codehash, recordedCodeHash, "wocoRegistrarCodeHash");
        assertEq(address(retired).codehash, retiredCodeHash, "wocoRegistrarCodeHashPrev20261211");
        assertFalse(registry.registrars(address(retired)), "retired registrar still enrolled");
        assertFalse(retired.authorisedSponsors(sponsor), "retired registrar kept its sponsor");
        assertTrue(registry.registrars(address(oldRegistrar)), "recorded registrar not enrolled");
        assertEq(oldRegistrar.owner(), safe);

        // It never minted, so no name carries the ETH (60) line it wrote. Its
        // registrar-wide window is written by every charged mint and reset by
        // nothing; the one uncharged mint, a holder retaking a label they
        // released, needs an earlier mint, and it was this registry's only
        // registrar until the swap.
        (uint64 end, uint32 count) = retired.globalMintWindow();
        assertEq(end, 0, "the retired registrar minted");
        assertEq(count, 0, "the retired registrar minted");

        vm.expectRevert(abi.encodeWithSelector(WoCoRegistrar.NotAuthorisedSponsor.selector, sponsor));
        vm.prank(sponsor);
        retired.register("retired-registrar", makeAddr("someone"));

        address holder = makeAddr("a Safe account");
        vm.prank(sponsor);
        bytes32 node = oldRegistrar.register("recorded-registrar", holder);
        assertEq(registry.addr(node, BASE_COIN_TYPE), abi.encodePacked(holder), "Base's line");
        assertEq(registry.addr(node, 60).length, 0, "an ETH (60) line");
        assertEq(registry.addr(node), address(0), "the name resolves on ETH");
    }

    function _swap() internal returns (WoCoRegistrar fresh) {
        RedeployRegistrar printer = new RedeployRegistrar();
        if (deployed != address(0)) {
            fresh = WoCoRegistrar(deployed);
        } else {
            (address deployer, uint256 deployerPk) = makeAddrAndKey("gas-only deployer");
            vm.deal(deployer, 1 ether);
            SwapOnBase script = new SwapOnBase(deployerPk, sponsor, address(registry), address(oldRegistrar));
            fresh = WoCoRegistrar(script.run());
        }
        // What it runs is checked by behaviour here; that it is this source is
        // Basescan/Sourcify verification's job (its runtime code embeds its own
        // address through EIP712's immutables, so no two deployments match bytes).
        assertEq(address(fresh.registry()), address(registry));
        assertTrue(fresh.authorisedSponsors(sponsor), "new registrar lacks the names sponsor");
        if (registry.registrars(address(fresh))) return fresh;

        (address[] memory targets, bytes[] memory data) =
            printer.adminBatch(address(registry), address(fresh), address(oldRegistrar), sponsor);
        for (uint256 i; i < targets.length; ++i) {
            vm.prank(safe);
            (bool ok, bytes memory ret) = targets[i].call(data[i]);
            assertTrue(ok, string(ret));
        }
    }

    function test_fork_swap_mintsWriteOnlyBasesLine() public {
        WoCoRegistrar fresh = _swap();
        assertTrue(registry.registrars(address(fresh)), "new registrar not enrolled");
        assertFalse(registry.registrars(address(oldRegistrar)), "old registrar still enrolled");
        assertEq(fresh.owner(), safe);
        assertEq(fresh.coinType(), BASE_COIN_TYPE);

        address holder = makeAddr("a Safe account");
        vm.prank(sponsor);
        bytes32 node = fresh.register("swap-rehearsal", holder);

        assertEq(registry.owner(node), holder);
        assertEq(registry.addr(node, BASE_COIN_TYPE), abi.encodePacked(holder), "Base's line");
        assertEq(registry.addr(node, 60).length, 0, "an ETH (60) line");
        assertEq(registry.addr(node), address(0), "the name resolves on ETH");
    }

    function test_fork_swap_oldRegistrarCanDoNothing() public {
        WoCoRegistrar fresh = _swap();
        assertFalse(oldRegistrar.authorisedSponsors(sponsor), "old registrar kept its sponsor");

        vm.expectRevert();
        vm.prank(sponsor);
        oldRegistrar.register("after-the-swap", makeAddr("someone"));

        // Even re-armed with a sponsor, an unenrolled registrar cannot create a name.
        vm.prank(safe);
        oldRegistrar.addSponsor(sponsor);
        vm.expectRevert(abi.encodeWithSelector(L2Resolver.Unauthorized.selector, registry.baseNode()));
        vm.prank(sponsor);
        oldRegistrar.register("after-the-swap", makeAddr("someone"));

        // Nor carry out a holder's signed pointer change, valid in every other respect.
        (address holder, uint256 holderKey) = makeAddrAndKey("a holder");
        vm.prank(sponsor);
        bytes32 node = fresh.register("signed-after-swap", holder);
        bytes memory site = hex"e40101fa011b20d66c6ff7650a468c2fd98439c8f04547b5b8a4b933d349ff16db1d0b00c23adc";
        uint256 expiration = block.timestamp + 1 hours;
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(holderKey, oldRegistrar.setContenthashDigest(node, site, expiration));
        vm.expectRevert(abi.encodeWithSelector(L2Resolver.Unauthorized.selector, node));
        oldRegistrar.setContenthashWithSignature("signed-after-swap", site, expiration, abi.encodePacked(r, s, v));
        assertEq(registry.contenthash(node).length, 0);
    }

    function test_fork_swap_keepsEveryReservedLabelAndCap() public {
        WoCoRegistrar fresh = _swap();
        string[] memory labels = new RedeployRegistrar().reservedLabels();
        for (uint256 i; i < labels.length; ++i) {
            bytes32 h = keccak256(bytes(labels[i]));
            assertEq(fresh.reserved(h), oldRegistrar.reserved(h), labels[i]);
            assertTrue(fresh.reserved(h), labels[i]);
        }
        assertEq(fresh.maxMintsPerWindow(), oldRegistrar.maxMintsPerWindow());
        assertEq(fresh.mintWindowSeconds(), oldRegistrar.mintWindowSeconds());
        assertEq(fresh.maxGlobalMintsPerWindow(), oldRegistrar.maxGlobalMintsPerWindow());
        assertEq(fresh.globalMintWindowSeconds(), oldRegistrar.globalMintWindowSeconds());
    }
}

/// @dev The production script with its inputs supplied instead of read from the
///      environment; every guard in `run()` is the real one.
contract SwapOnBase is RedeployRegistrar {
    uint256 internal immutable pk;
    address internal immutable sponsor_;
    address internal immutable registry_;
    address internal immutable previous_;

    constructor(uint256 pk_, address s, address r, address p) {
        pk = pk_;
        sponsor_ = s;
        registry_ = r;
        previous_ = p;
    }

    function _config() internal view override returns (Config memory c) {
        c.deployerPk = pk;
        c.sponsor = sponsor_;
        c.registryAddress = registry_;
        c.previousRegistrar = previous_;
    }
}
