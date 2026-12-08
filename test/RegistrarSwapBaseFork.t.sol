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
///         Base's line alone while the old registrar can mint nothing.
/// @dev    Skips without BASE_RPC_URL. Addresses come from deployments/8453-subens.json,
///         so the rehearsal is of the recorded deployment, not of copied constants.
contract RegistrarSwapBaseForkTest is Test {
    uint256 constant BASE_COIN_TYPE = 0x80002105;

    L2Registry registry;
    WoCoRegistrar oldRegistrar;
    address safe;
    address sponsor;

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
        safe = vm.parseJsonAddress(record, ".registryAdmin");
        sponsor = vm.parseJsonAddress(record, ".authorisedSponsor");

        // The deployment is as recorded, and the old registrar still writes ETH's line:
        // what this swap exists to end.
        assertEq(registry.owner(), safe, "registry admin is not the recorded Safe");
        assertTrue(registry.registrars(address(oldRegistrar)), "old registrar not enrolled");
        assertTrue(oldRegistrar.authorisedSponsors(sponsor), "names sponsor not authorised");
        assertEq(oldRegistrar.coinType(), BASE_COIN_TYPE);
    }

    function _swap() internal returns (WoCoRegistrar fresh) {
        (address deployer, uint256 deployerPk) = makeAddrAndKey("gas-only deployer");
        vm.deal(deployer, 1 ether);
        SwapOnBase script = new SwapOnBase(deployerPk, sponsor, address(registry), address(oldRegistrar));
        fresh = WoCoRegistrar(script.run());

        (address[] memory targets, bytes[] memory data) =
            script.adminBatch(address(registry), address(fresh), address(oldRegistrar), sponsor);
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

    function test_fork_swap_oldRegistrarMintsNothing() public {
        _swap();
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
