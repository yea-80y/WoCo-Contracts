// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "forge-std/Script.sol";
import {WoCoTicketLedger, LEDGER_UNLIMITED_MINTS} from "../src/WoCoTicketLedger.sol";
import {WoCoDeployGuards} from "./WoCoDeployGuards.sol";

/**
 * Deploy WoCoTicketLedger — the allocation ledger, with no payment handling.
 *
 * Unlike DeployEventV2.s.sol this takes NO payment token, treasury, or fee:
 * the contract holds no funds, so there is nothing to configure. Money
 * settings belong to WoCoPayments when it ships.
 *
 * Usage:
 *   Base Sepolia (staging; rehearse here rather than on Arbitrum Sepolia, whose
 *   clock is not the one version 3's time rules are argued for):
 *     forge script script/DeployTicketLedger.s.sol \
 *       --rpc-url base_sepolia --broadcast --verify
 *
 *   Base (production — explicit confirmation required: run() refuses 8453
 *   unless CONFIRM_BASE_DEPLOY=true, and any owner but WOCO_OWNER_SAFE_BASE):
 *     CONFIRM_BASE_DEPLOY=true forge script script/DeployTicketLedger.s.sol \
 *       --rpc-url base --broadcast --verify
 *   --verify needs an Etherscan key that covers Base (see foundry.toml). It
 *   runs after the deploy has landed, so a verify failure is not a failed
 *   deploy: verify then with forge verify-contract (--verifier sourcify needs
 *   no key).
 *
 *   Arbitrum One and every other production chain: REFUSED for version 3,
 *   whose time rules are argued for Base's clock (audit 1290 L-3). Adding a
 *   chain is a code change to `_isV3ProductionChain`, made after re-reading
 *   the contract's clock notes. Versions 1 and 2 stay deployed on Arbitrum.
 *   Each chain's confirmation counts for that chain only (audit 1155 I-6).
 *
 * Dry-run (no --broadcast): never writes the deployment record, so it can be
 * repeated. Never pass --sender or --private-key, and never read a prediction
 * from a run without --rpc-url: forge then starts that sender at nonce 1. Use
 * a keyed RPC: a lagging node reads a stale nonce (refused, re-run).
 *     CONFIRM_BASE_DEPLOY=true forge script script/DeployTicketLedger.s.sol --rpc-url base
 *
 * A --broadcast run writes the record in its own simulation, before the
 * transaction is sent. If the transaction then never lands, the record names
 * an address nothing was deployed to and every later run is refused: move
 * that record OUT of deployments/ (renaming it inside keeps it refused).
 *
 * Never --resume: forge re-runs run(), which the record then refuses, or, with
 * the record moved out, re-records from the current nonce: an address nothing
 * is at. After an interrupted broadcast read `cast code <printed address>`
 * first: code there = it landed, keep the record and verify with forge
 * verify-contract; none, and `cast nonce <deployer>` unchanged = move the
 * record out and run --broadcast again.
 *
 * Required env (none defaulted — each is a decision that cannot be undone
 * cheaply, and a console warning is not a safeguard because forge script
 * output scrolls past):
 *   DEPLOYER_PRIVATE_KEY — pays gas and nothing else; it holds no role. A key
 *                          no WoCo deployment record names an address of: a
 *                          CREATE address is the key and its nonce, so a key
 *                          reused on a new chain lands its first contracts at
 *                          the addresses of its first contracts elsewhere.
 *                          run() refuses any address a record names.
 *   INITIAL_OWNER        — the Safe. It becomes owner AND dispute authority
 *                          in the deploy transaction itself, so no handover is
 *                          left to do and the deployer never holds either role.
 *                          Off testnets it must be an official Safe proxy (its
 *                          code) of an official Safe singleton (its slot 0) that
 *                          answers getThreshold(), native to that chain, and
 *                          neither the sponsor nor the deployer: an L1 Safe
 *                          acting via the bridge arrives aliased and could never
 *                          pass onlyOwner (audit 959 I-2). On Arbitrum One and
 *                          Base it must be exactly WoCo's owner Safe there.
 *   INITIAL_OWNER_SIGNER — off testnets only: one signer of that Safe (for WoCo,
 *                          the owner's own account). The script refuses a Safe
 *                          that does not list it, so "a Safe" is "our Safe",
 *                          and refuses it as the sponsor or the deployer.
 *                          The deployer, the sponsor and the delegates must
 *                          also be none of the Safe's owners: once it is
 *                          m-of-n, every owner's key signs for it.
 *   INITIAL_SPONSOR      — the sponsor wallet that will mint (the server's
 *                          WOCO_SPONSOR_PRIVATE_KEY address). A wrong sponsor is
 *                          a contract the server cannot mint through,
 *                          discovered at first sale.
 *   INITIAL_SPONSOR_MINTS_PER_HOUR — that sponsor's hourly mint cap (audit 959
 *                          M-1). Non-zero and at most 100,000: the first
 *                          sponsor is the hot card key. The Safe retunes it
 *                          later with setSponsorMintCap.
 *   PLANNED_DELEGATE     — optional: the address organisers will name as
 *   STANDBY_DELEGATE       their replacement delegate, and the standby kept
 *                          ready for when it is retired (audit 1286 I-12).
 *                          Delegates are not registered on chain (an
 *                          organiser's signed approval names one), and swaps
 *                          are off by default, so neither is needed to deploy.
 *                          The contract retires every address ever made a
 *                          sponsor as a delegate, for good, the constructor's
 *                          included (audit 1286 L-3): a delegate key made later
 *                          only has to be one that was never a sponsor. When
 *                          given, each is refused if it is the sponsor, the
 *                          deployer, the owner or its signer, read back not
 *                          retired, and recorded. Neither gets a role here.
 *   CONFIRM_BASE_DEPLOY  — Base only: must be `true` or run() refuses before
 *                          anything is sent.
 *
 * POST-DEPLOY, IN THIS ORDER (1 before 2 — reversing them opens a window in
 * which every mint reverts NotAuthorised and ticket fulfilment stops):
 *   1. Confirm the sponsor and its cap:
 *        cast call <ledger> "authorisedSponsors(address)(bool)" <sponsor>
 *        cast call <ledger> "sponsorMintAllowance(address)(uint32,uint32,uint64)" <sponsor>
 *   2. Point the server at the new address
 *      (WOCO_EVENT_ADDRESS_LEDGER_{chainId} + WOCO_EVENT_VERSION_{chainId}).
 *   3. Confirm owner() and disputeAuthority() both read the Safe.
 *   NEVER `addSponsor` either delegate address: it retires it for good.
 */
contract DeployWoCoTicketLedger is WoCoDeployGuards {
    /// The ledger's EIP-712 domain, written into the deployment record and
    /// checked against the deployed contract before it is.
    string internal constant EIP712_NAME = "WoCoTicketLedger";
    string internal constant EIP712_VERSION = "3";

    struct Config {
        uint256 deployerPk;
        address owner;
        address ownerSigner;
        address sponsor;
        uint256 perHour;
        address delegate;
        address standbyDelegate;
        bool writeDeploymentRecord;
        bool confirmArbitrumOne;
        bool confirmBase;
    }

    /// @dev `virtual` ONLY so tests can vary the inputs: `vm.setEnv` writes the
    ///      whole forge process's environment and tests run in parallel, so
    ///      per-test environments race (see test/ScriptEnvFixture.sol). The
    ///      guards stay in `run()` and are never overridden.
    function _config() internal view virtual returns (Config memory c) {
        c.deployerPk = vm.envUint("DEPLOYER_PRIVATE_KEY");
        c.owner = vm.envAddress("INITIAL_OWNER");
        c.ownerSigner = vm.envOr("INITIAL_OWNER_SIGNER", address(0));
        c.sponsor = vm.envAddress("INITIAL_SPONSOR");
        c.perHour = vm.envUint("INITIAL_SPONSOR_MINTS_PER_HOUR");
        c.delegate = vm.envOr("PLANNED_DELEGATE", address(0));
        c.standbyDelegate = vm.envOr("STANDBY_DELEGATE", address(0));
        c.writeDeploymentRecord = vm.envOr("WRITE_DEPLOYMENT_RECORD", true);
        c.confirmArbitrumOne = vm.envOr("CONFIRM_ARBITRUM_ONE_DEPLOY", false);
        c.confirmBase = vm.envOr("CONFIRM_BASE_DEPLOY", false);
    }

    function run() external returns (WoCoTicketLedger ledger) {
        Config memory c = _config();
        address deployer = vm.addr(c.deployerPk);
        require(c.owner != address(0), "INITIAL_OWNER must not be the zero address");
        require(c.sponsor != address(0), "INITIAL_SPONSOR must not be the zero address");
        require(c.perHour > 0, "INITIAL_SPONSOR_MINTS_PER_HOUR must not be 0: that is the stopped state, set it later with setSponsorMintCap");
        // The first sponsor is always the hot card key, the one the cap exists
        // to bound (audit 960 L-2). A payments contract that may run unlimited
        // needs this ledger's address, so it is always added later.
        require(c.perHour != LEDGER_UNLIMITED_MINTS, "INITIAL_SPONSOR must have a finite cap: UNLIMITED_MINTS is for a sponsor the chain can check, added later");
        // A finite cap just under UNLIMITED_MINTS bounds nothing (audit 1059
        // L-8). This ceiling also keeps the cast below in uint32.
        require(
            c.perHour <= MAX_INITIAL_SPONSOR_MINTS_PER_HOUR,
            "INITIAL_SPONSOR_MINTS_PER_HOUR above 100000: a cap that high bounds nothing, raise it later with setSponsorMintCap if a sale needs it"
        );
        if (!_isTestnet(block.chainid)) {
            // Version 3's time rules (MAX_TERMS_SIGNATURE_TTL, the end-of-event
            // hand-off) are argued for Base's clock; Arbitrum's may sit ~24h off
            // (audit 1290 L-3), and the contract asks for a re-read before any
            // other chain. Versions 1 and 2 stay where they are.
            require(_isV3ProductionChain(block.chainid), V3_CHAIN_ONLY);
            _requirePinnedProductionSafe(c.owner, c.confirmArbitrumOne, c.confirmBase, "INITIAL_OWNER");
            _requireOfficialSafe(c.owner, c.ownerSigner, "INITIAL_OWNER", "INITIAL_OWNER_SIGNER");
            require(c.owner != c.sponsor, "INITIAL_OWNER must not be the sponsor");
            // The Safe signer's key and the hot card key must stay apart (audit 1059 L-8).
            require(c.ownerSigner != c.sponsor, "INITIAL_OWNER_SIGNER must not be the sponsor");
            // An EIP-7702 deployer has code, so the checks above do not rule it out (audit 960 I-4).
            require(c.owner != deployer, "INITIAL_OWNER must not be the deployer");
            // The gas key sits in a file for the deploy; the Safe's signer must never be that key.
            require(c.ownerSigner != deployer, "INITIAL_OWNER_SIGNER must not be the deployer");
            // The gas-only deployer key must never double as the hot sponsor (audit 961 L-3).
            require(c.sponsor != deployer, "INITIAL_SPONSOR must not be the deployer");
            // Not only the named signer: every owner of an m-of-n Safe signs for it.
            // These stay after _requireOfficialSafe: _safeIsOwner reads a failed
            // call as "not an owner", safe only once a real Safe is proved.
            require(!_safeIsOwner(c.owner, deployer), "the deployer must not be an owner of INITIAL_OWNER");
            require(!_safeIsOwner(c.owner, c.sponsor), "INITIAL_SPONSOR must not be an owner of INITIAL_OWNER");
        }
        require(
            c.standbyDelegate == address(0) || c.delegate != address(0),
            "STANDBY_DELEGATE without PLANNED_DELEGATE: name the delegate it stands in for"
        );
        _requireDelegateApart(c.delegate, "PLANNED_DELEGATE", c, deployer);
        _requireDelegateApart(c.standbyDelegate, "STANDBY_DELEGATE", c, deployer);
        if (!_isTestnet(block.chainid)) {
            // After _requireOfficialSafe above, for the reason given there.
            if (c.delegate != address(0)) {
                require(!_safeIsOwner(c.owner, c.delegate), "PLANNED_DELEGATE must not be an owner of INITIAL_OWNER");
            }
            if (c.standbyDelegate != address(0)) {
                require(
                    !_safeIsOwner(c.owner, c.standbyDelegate), "STANDBY_DELEGATE must not be an owner of INITIAL_OWNER"
                );
            }
        }
        if (c.standbyDelegate != address(0)) {
            require(c.standbyDelegate != c.delegate, "STANDBY_DELEGATE must not be PLANNED_DELEGATE");
        }

        address expected = vm.computeCreateAddress(deployer, vm.getNonce(deployer));
        _requireUnrecorded(expected, "the ledger");
        string memory recordPath = string.concat(_recordsDir(), "/", vm.toString(block.chainid), "-ledger3.json");
        if (c.writeDeploymentRecord) {
            require(
                !vm.exists(recordPath),
                string.concat(recordPath, " exists: move the earlier deploy's record aside first, never write over it")
            );
        }

        console.log("Deploying WoCoTicketLedger...");
        console.log("  Chain ID:            ", block.chainid);
        console.log("  Deployer (gas only): ", deployer);
        console.log("  Ledger address:      ", expected);
        console.log("  Owner + dispute auth:", c.owner);
        if (!_isTestnet(block.chainid)) {
            uint256 threshold = _safeThreshold(c.owner);
            console.log("  Owner Safe threshold:", threshold);
            // Not refused: signer policy is the owner's call, and the Safe can be
            // raised to m-of-n at any time without touching this contract.
            if (threshold < 2) console.log("  WARNING: the owner Safe is 1-of-n - every owner power rests on one key");
        }
        console.log("  Initial sponsor:     ", c.sponsor);
        console.log("  Sponsor mints/hour:  ", c.perHour);
        console.log("  Planned delegate:    ", c.delegate);
        console.log("  Standby delegate:    ", c.standbyDelegate);

        // safe: bounded by MAX_INITIAL_SPONSOR_MINTS_PER_HOUR above
        // forge-lint: disable-next-line(unsafe-typecast)
        uint32 perHour = uint32(c.perHour);

        vm.startBroadcast(c.deployerPk);
        ledger = new WoCoTicketLedger(c.owner, c.sponsor, perHour);
        vm.stopBroadcast();

        require(address(ledger) == expected, "ledger address is not the one checked against the records");
        require(ledger.owner() == c.owner, "owner read-back failed");
        require(ledger.disputeAuthority() == c.owner, "dispute authority read-back failed");
        require(ledger.authorisedSponsors(c.sponsor), "sponsor read-back failed");
        (uint32 capBack,,) = ledger.sponsorMintAllowance(c.sponsor);
        require(capBack == perHour, "cap read-back failed");
        if (c.delegate != address(0)) require(!ledger.retiredDelegates(c.delegate), "PLANNED_DELEGATE reads back retired");
        if (c.standbyDelegate != address(0)) {
            require(!ledger.retiredDelegates(c.standbyDelegate), "STANDBY_DELEGATE reads back retired");
        }
        // The app takes the signing domain from the deployment record and checks
        // it against `eip712Domain()`: the record must state what the chain says.
        (, string memory domainName, string memory domainVersion,,,,) = ledger.eip712Domain();
        require(keccak256(bytes(domainName)) == keccak256(bytes(EIP712_NAME)), "domain name read-back failed");
        require(keccak256(bytes(domainVersion)) == keccak256(bytes(EIP712_VERSION)), "domain version read-back failed");

        console.log("WoCoTicketLedger deployed to:", address(ledger));

        // A dry run deploys nothing, so it records nothing: a record written
        // there would name an address no contract is at.
        if (c.writeDeploymentRecord && !vm.isContext(VmSafe.ForgeContext.ScriptDryRun)) {
            _writeDeployment(recordPath, address(ledger), deployer, c);
        }
    }

    string internal constant V3_CHAIN_ONLY =
        "ledger v3's time rules are written for Base: it deploys on Base (8453) or a testnet only";

    /// @dev The production chains version 3 has been reviewed for. Another one
    ///      is a code change, read against the contract's clock notes first.
    function _isV3ProductionChain(uint256 id) internal pure virtual returns (bool) {
        return id == 8453;
    }

    /// @dev A delegate shares no key with a role this deploy hands out. The
    ///      sponsor is the one the contract enforces (it retires it); the others
    ///      keep the hot delegate key apart from the gas key, the Safe and the
    ///      Safe's human signer (and, off testnets, every other owner: run()).
    function _requireDelegateApart(address d, string memory name, Config memory c, address deployer) internal pure {
        if (d == address(0)) return;
        require(
            d != c.sponsor,
            string.concat(name, " must not be the sponsor: an address ever made a sponsor can never be a delegate")
        );
        require(d != deployer, string.concat(name, " must not be the deployer"));
        require(d != c.owner, string.concat(name, " must not be the owner"));
        require(d != c.ownerSigner, string.concat(name, " must not be the owner Safe's signer"));
    }

    /// @dev Ten times version 1's live cap (10,000 per hour), so it never gets
    ///      in a real deploy's way, yet far below a cap that bounds nothing.
    uint256 internal constant MAX_INITIAL_SPONSOR_MINTS_PER_HOUR = 100_000;

    function _writeDeployment(string memory path, address contractAddr, address deployer, Config memory c) internal {
        string memory obj = "deployment";
        vm.serializeString (obj, "contract",              "WoCoTicketLedger");
        vm.serializeString (obj, "version",               EIP712_VERSION);
        vm.serializeString (obj, "eip712Name",            EIP712_NAME);
        vm.serializeString (obj, "eip712Version",         EIP712_VERSION);
        vm.serializeUint   (obj, "chainId",               block.chainid);
        vm.serializeAddress(obj, "deployer",              deployer);
        vm.serializeAddress(obj, "owner",                 c.owner);
        vm.serializeAddress(obj, "disputeAuthority",      c.owner);
        vm.serializeAddress(obj, "initialSponsor",        c.sponsor);
        vm.serializeUint   (obj, "initialSponsorPerHour", c.perHour);
        vm.serializeAddress(obj, "replacementDelegate",   c.delegate);
        vm.serializeAddress(obj, "standbyDelegate",       c.standbyDelegate);
        vm.serializeBytes32(obj, "runtimeCodeHash",       contractAddr.codehash);
        vm.serializeString (obj, "note_payments",         "Holds no funds. Money lives in WoCoPayments (not yet built)");
        string memory json = vm.serializeAddress(obj, "address", contractAddr);

        // Version 3's own record. `{chainId}-ledger.json` and `-ledger2.json`
        // are the deployed versions 1 and 2, which the server's records still
        // name: writing over either would lose the only record of where those
        // events live. An existing v3 record was refused before the deploy.
        vm.writeJson(json, path);
        console.log("Deployment saved to:", path);
    }
}
