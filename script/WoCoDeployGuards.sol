// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Script} from "forge-std/Script.sol";
import {VmSafe} from "forge-std/Vm.sol";

/// @title WoCoDeployGuards
/// @notice The production checks WoCo's deploy scripts make before anything is
///         broadcast: the owner Safe is an official Safe we sign for, pinned by
///         address on each production chain behind an explicit confirmation, and
///         no contract lands at an address a WoCo deployment record already names
///         (on any chain).
/// @dev The Safe checks moved here unchanged from `DeployTicketLedger.s.sol`
///      (audits 959, 960, 961, 1059, 1155), so the ledger and the sub-ENS
///      registry are held to the same rule.
abstract contract WoCoDeployGuards is Script {
    /// @dev WoCo's owner Safe on Arbitrum One: the registry admin and registrar
    ///      owner of the live sub-ENS contracts. A redeploy to another Safe edits
    ///      this line, in review, which is the point.
    address internal constant WOCO_OWNER_SAFE_ARBITRUM_ONE = 0xD26abFb5fBd37eFBD876e87cB169286eF0f14BA2;

    /// @dev WoCo's owner Safe on Base. The same address as on Arbitrum One: the
    ///      owner created it on 2026-12-06 from that Safe's own setup (Safe{Wallet}
    ///      "add another network"), and a Safe's address is its setup's. Read on
    ///      Base that day: SafeProxy 1.4.1 code, SafeL2 1.4.1 singleton, one
    ///      owner, threshold 1. Owners and threshold are each chain's own: a
    ///      change on one chain's Safe does not reach the other's.
    address internal constant WOCO_OWNER_SAFE_BASE = 0xD26abFb5fBd37eFBD876e87cB169286eF0f14BA2;

    string internal constant NOT_A_DEPLOY_CHAIN =
        "not a chain these scripts deploy to: Arbitrum One (42161), Base (8453) or a testnet";

    /// @dev Ledger v1 on Arbitrum One. Only WoCo's Arbitrum One ledger record
    ///      names it (the owner Safe is named by Base records too), so records
    ///      that name it are WoCo's own with the Arbitrum records in place.
    address internal constant WOCO_RECORDS_CANARY = 0xEa6Eb3E153164c451A3CCdc41e1D93Cc76Ba65A2;

    /// @dev Chains where the production checks are skipped: local and public
    ///      testnets, where a rehearsal may use an EOA owner. Every other chain
    ///      is held to them (audit 960 I-5): Arbitrum One and Base pass them
    ///      with their pinned Safe, and any other is refused.
    function _isTestnet(uint256 id) internal pure returns (bool) {
        return id == 31337 || id == 421614 || id == 84532 || id == 11155111 || id == 11155420;
    }

    /// @dev Off testnets, the deploy needs that chain's own confirmation (an
    ///      Arbitrum confirmation never counts on Base) and the Safe must be the
    ///      one pinned for it. A deploy there is never one by accident, and no
    ///      check below can tell OUR Safe from a genuine Safe that happens to
    ///      list our signer. A chain with no pinned Safe is refused: deploying
    ///      to one is a code change that pins its Safe first.
    function _requirePinnedProductionSafe(address safe, bool confirmArbitrumOne, bool confirmBase, string memory role)
        internal
        view
    {
        if (block.chainid == 42161) {
            require(confirmArbitrumOne, "Set CONFIRM_ARBITRUM_ONE_DEPLOY=true to deploy on Arbitrum One");
            require(safe == WOCO_OWNER_SAFE_ARBITRUM_ONE, string.concat(role, " is not the WoCo owner Safe"));
        } else if (block.chainid == 8453) {
            require(confirmBase, "Set CONFIRM_BASE_DEPLOY=true to deploy on Base");
            require(safe == WOCO_OWNER_SAFE_BASE, string.concat(role, " is not the WoCo owner Safe"));
        } else {
            require(_isStandInProductionChain(block.chainid), NOT_A_DEPLOY_CHAIN);
        }
    }

    /// @dev Always false. `virtual` ONLY so the deploy tests can run every
    ///      production check on a made-up chain id with a Safe of their own,
    ///      which the pins above would otherwise refuse before the check under
    ///      test is reached. Never overridden outside test/.
    function _isStandInProductionChain(uint256) internal pure virtual returns (bool) {
        return false;
    }

    /// @dev `safe` is a genuine Safe on this chain that lists `signer`: the
    ///      official proxy's code (codehash), delegating to an official singleton
    ///      (slot 0), answering `getThreshold()`, with `signer` among its owners.
    ///      Code, or answering Safe getters, proves only "a contract" (audits
    ///      960 L-6, 961 M-1): a hand-rolled contract can answer both. An L1 Safe
    ///      acting via a bridge arrives aliased and could never pass `onlyOwner`
    ///      (audit 959 I-2), hence "deployed on this chain".
    function _requireOfficialSafe(address safe, address signer, string memory role, string memory signerRole)
        internal
        view
    {
        require(safe.code.length > 0, string.concat(role, " must be a Safe deployed on this chain"));
        require(_isOfficialSafeProxyCode(safe), string.concat(role, " is not an official Safe proxy"));
        require(_isCanonicalSafeProxy(safe), string.concat(role, " is not a proxy of an official Safe singleton"));
        require(_safeThreshold(safe) > 0, string.concat(role, " does not answer getThreshold() like a Safe"));
        // A genuine Safe is not yet OUR Safe: it must list a signer we hold.
        require(signer != address(0), string.concat(signerRole, " must be set to a signer of the owner Safe"));
        require(_safeIsOwner(safe, signer), string.concat(signerRole, " is not an owner of ", role));
    }

    /// @dev A Safe's threshold, or 0 for anything that does not answer
    ///      `getThreshold()` with exactly one word.
    function _safeThreshold(address a) internal view returns (uint256) {
        (bool ok, bytes memory ret) = a.staticcall(abi.encodeWithSignature("getThreshold()"));
        if (!ok || ret.length != 32) return 0;
        return abi.decode(ret, (uint256));
    }

    /// @dev Runtime codehash of the proxy the official SafeProxyFactory deploys,
    ///      one per release, independent of singleton and factory deployment.
    ///      The live owner Safe's is 1.4.1 (read on Arbitrum One 2026-09-24).
    function _isOfficialSafeProxyCode(address a) internal view returns (bool) {
        bytes32 h = a.codehash;
        return h == 0xd7d408ebcd99b2b70be43e20253d6d92a8ea8fab29bd3be7f55b10032331fb4c   // SafeProxy 1.4.1
            || h == 0xb89c1b3bdf2cf8827818646bce9a8f6e372885f8c55e5c07acbd307cb133b000   // GnosisSafeProxy 1.3.0
            || h == 0x4e381985ca68b3e5d27b4425fa581c19cf33146d3f887a3cfca96f55528ea46f;  // SafeProxy 1.5.0
    }

    /// @dev Official Safe singletons (same address on every chain, deterministic
    ///      deployment), each checked on Arbitrum One on 2026-09-24 to hold code
    ///      and report its VERSION. A Safe proxy keeps its singleton in slot 0.
    function _isCanonicalSafeProxy(address a) internal view returns (bool) {
        address singleton = address(uint160(uint256(vm.load(a, bytes32(0)))));
        return singleton == 0x29fcB43b46531BcA003ddC8FCB67FFE91900C762  // SafeL2 1.4.1
            || singleton == 0x41675C099F32341bf84BFc5382aF534df5C7461a  // Safe 1.4.1
            || singleton == 0xEdd160fEBBD92E350D4D398fb636302fccd67C7e  // SafeL2 1.5.0
            || singleton == 0xFf51A5898e281Db6DfC7855790607438dF2ca44b  // Safe 1.5.0
            || singleton == 0x3E5c63644E683549055b9Be8653de26E0B4CD36E  // SafeL2 1.3.0
            || singleton == 0xd9Db270c1B5E3Bd161E8c8503c55cEABeE709552  // Safe 1.3.0
            || singleton == 0xfb1bffC9d739B8D520DaF37dF666da4C687191EA  // SafeL2 1.3.0 (eip155)
            || singleton == 0x69f4D1788e39c87893C980c06EdF4b7f686e2938; // Safe 1.3.0 (eip155)
    }

    /// @dev True only when `isOwner(signer)` answers one word equal to 1.
    function _safeIsOwner(address safe, address signer) internal view returns (bool) {
        (bool ok, bytes memory ret) = safe.staticcall(abi.encodeWithSignature("isOwner(address)", signer));
        return ok && ret.length == 32 && abi.decode(ret, (uint256)) == 1;
    }

    // ── Addresses never repeat across chains ─────────────────────────────────

    /// @dev Where the deployment records live. `virtual` ONLY so tests can point
    ///      the check at a fixture; the check itself is never overridden.
    function _recordsDir() internal view virtual returns (string memory) {
        return "deployments";
    }

    /// @dev A CREATE address is the deployer's address and nonce, nothing about
    ///      the chain, so a key reused on a new chain puts its first contracts at
    ///      the addresses its first contracts have elsewhere (Phase 5 gate G2:
    ///      the Base ledger never at the Arbitrum ledger's address). Refused for
    ///      any address a WoCo deployment record names, on any chain: one address,
    ///      one WoCo contract. Reads every record, so a new record joins the check
    ///      by itself; an unreadable records directory refuses the deploy.
    function _requireUnrecorded(address a, string memory what) internal view {
        address[] memory addrs = new address[](1);
        string[] memory whats = new string[](1);
        addrs[0] = a;
        whats[0] = what;
        _requireUnrecorded(addrs, whats);
    }

    /// @dev Several addresses against one read of the records; `whats[i]` names `addrs[i]`.
    ///      Off testnets the records must name `WOCO_RECORDS_CANARY`: records
    ///      that are empty, someone else's, or missing the Arbitrum ones would
    ///      otherwise pass every address for want of anything to compare
    ///      against. It cannot tell a stale checkout (one missing only the
    ///      latest record) from a complete one.
    function _requireUnrecorded(address[] memory addrs, string[] memory whats) internal view {
        bytes[] memory records = _readRecords();
        if (!_isTestnet(block.chainid)) {
            require(
                _mentions(records, WOCO_RECORDS_CANARY),
                string.concat(
                    _recordsDir(),
                    " does not name ledger v1 (Arbitrum One): deploy from WoCo's own checkout, with deployments/ complete"
                )
            );
        }
        for (uint256 i; i < addrs.length; ++i) {
            require(
                !_mentions(records, addrs[i]),
                string.concat(
                    whats[i],
                    " would land at an address a WoCo deployment record already names: deploy from a fresh key"
                )
            );
        }
    }

    /// @notice Whether any file in the records directory mentions `a`, case ignored.
    function recordsMention(address a) public view returns (bool) {
        return _mentions(_readRecords(), a);
    }

    /// @dev Every file in the records directory, lowercased. A symlink is
    ///      refused rather than skipped: skipping it would leave whatever record
    ///      it stands for out of the check.
    function _readRecords() private view returns (bytes[] memory records) {
        VmSafe.DirEntry[] memory entries = vm.readDir(_recordsDir());
        records = new bytes[](entries.length);
        for (uint256 i; i < entries.length; ++i) {
            require(
                !entries[i].isSymlink,
                string.concat(entries[i].path, " is a symlink: a deployment record must be a file in the records directory")
            );
            if (entries[i].isDir || _isLocalChainRecord(entries[i].path)) continue;
            records[i] = _lower(bytes(vm.readFile(entries[i].path)));
        }
    }

    /// @dev A record for the local chain (31337) is never a deployment. Tests
    ///      write and remove such files beside the real records while other
    ///      suites run (the L1 resolver's, from the same test deployer key), so
    ///      reading them would make a check depend on timing.
    function _isLocalChainRecord(string memory path) private pure returns (bool) {
        bytes memory p = bytes(path);
        uint256 start;
        for (uint256 i; i < p.length; ++i) {
            if (p[i] == "/") start = i + 1;
        }
        bytes memory prefix = "31337-";
        if (p.length < start + prefix.length) return false;
        for (uint256 i; i < prefix.length; ++i) {
            if (p[start + i] != prefix[i]) return false;
        }
        return true;
    }

    function _mentions(bytes[] memory records, address a) private pure returns (bool) {
        bytes memory needle = _lowerHex(a);
        for (uint256 i; i < records.length; ++i) {
            if (_contains(records[i], needle)) return true;
        }
        return false;
    }

    /// @dev The 40 lowercase hex digits of `a`, without `0x`.
    function _lowerHex(address a) private pure returns (bytes memory out) {
        bytes16 digits = "0123456789abcdef";
        out = new bytes(40);
        uint160 v = uint160(a);
        for (uint256 i = 40; i > 0; --i) {
            out[i - 1] = digits[v & 0xf];
            v >>= 4;
        }
    }

    /// @dev ASCII lowercase.
    function _lower(bytes memory s) private pure returns (bytes memory) {
        for (uint256 i; i < s.length; ++i) {
            bytes1 c = s[i];
            if (c >= 0x41 && c <= 0x5A) s[i] = bytes1(uint8(c) + 32);
        }
        return s;
    }

    function _contains(bytes memory haystack, bytes memory needle) private pure returns (bool) {
        if (needle.length > haystack.length) return false;
        uint256 last = haystack.length - needle.length;
        for (uint256 i; i <= last; ++i) {
            uint256 j;
            while (j < needle.length && haystack[i + j] == needle[j]) ++j;
            if (j == needle.length) return true;
        }
        return false;
    }
}
