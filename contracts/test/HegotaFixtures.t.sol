// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "../src/MockUSDC.sol";
import "../src/MockHegotaMigrationRegistry.sol";
import "../src/MockLegacyEcdsaSpender.sol";
import "../src/MockFrameTransactionExecutor.sol";

interface VmH {
    function addr(uint256 privateKey) external returns (address);
    function sign(uint256 privateKey, bytes32 digest) external returns (uint8 v, bytes32 r, bytes32 s);
    function prank(address msgSender) external;
    function expectRevert(bytes calldata revertData) external;
}

/// @notice Tests for the LOCAL ANVIL SIMULATION fixtures of pre-freeze Bogotá draft specs (formerly Hegotá;
///         EIP-7851 / EIP-8151 / EIP-8141). Bogotá (formerly part of Hegotá) is not live on Ethereum mainnet.
contract HegotaFixturesTest {
    VmH constant vm = VmH(address(uint160(uint256(keccak256("hevm cheat code")))));

    MockUSDC usdc;
    MockHegotaMigrationRegistry registry;
    MockLegacyEcdsaSpender legacy;
    MockFrameTransactionExecutor frames;

    uint256 constant AGENT_PK = 0xA11CE;
    address agent;
    address merchant = address(0x1001);
    address attacker = address(0xBAD1);
    address pqValidator = address(0x8141);

    function setUp() public {
        agent = vm.addr(AGENT_PK);
        usdc = new MockUSDC();
        registry = new MockHegotaMigrationRegistry();
        legacy = new MockLegacyEcdsaSpender(address(usdc));
        frames = new MockFrameTransactionExecutor(address(usdc));
        usdc.mint(agent, 100_000 * 1e6);
        vm.prank(agent);
        usdc.approve(address(legacy), type(uint256).max);
        vm.prank(agent);
        usdc.approve(address(frames), type(uint256).max);
    }

    function _migrate() internal {
        vm.prank(agent);
        registry.bootstrapEip7702Delegation(address(0x7702));
        vm.prank(agent);
        registry.setSelfDelegateToPqValidator(pqValidator);
    }

    function test_EIP7851_SetSelfDelegateRetiresEcdsaAndIsIrreversible() public {
        vm.prank(agent);
        registry.bootstrapEip7702Delegation(address(0x7702));
        require(registry.eip8151PermitsRecovery(agent), "0xef0100 delegation stays ECDSA-enabled");

        vm.prank(agent);
        registry.setSelfDelegateToPqValidator(pqValidator);
        require(registry.isEcdsaRetired(agent), "ECDSA key must be retired after SETSELFDELEGATE");
        require(registry.activeDelegate(agent) == pqValidator, "active delegate must be the PQ validator");
        require(registry.delegationIndicator(agent).length == 23, "indicator must be 23 bytes");

        vm.prank(agent);
        vm.expectRevert(bytes("MockHegota: ECDSA authority disabled"));
        registry.bootstrapEip7702Delegation(address(0x7702));
    }

    function test_EIP8151_RestrictedEcRecoverRejectsRetiredKeyWhileLegacyVerifierAccepts() public {
        uint256 deadline = block.timestamp + 1 hours;
        bytes32 digest = legacy.spendDigest(agent, attacker, 5_000 * 1e6, 0, deadline);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(AGENT_PK, digest);

        require(registry.restrictedEcRecover(digest, v, r, s) == agent, "unmigrated EOA must recover");
        _migrate();
        require(registry.restrictedEcRecover(digest, v, r, s) == address(0), "EIP-8151 model must reject retired key");

        legacy.spendWithEcdsaSignature(agent, attacker, 5_000 * 1e6, deadline, v, r, s);
        require(usdc.balanceOf(attacker) == 5_000 * 1e6, "legacy verifier must accept retired key signature");
    }

    function test_StaleEip7702DelegationFromRetiredKeyAcceptedByLegacyRegistry() public {
        _migrate();
        bytes32 digest = legacy.delegationDigest(attacker, 0);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(AGENT_PK, digest);
        legacy.recordStaleDelegation(agent, attacker, 0, v, r, s);
        require(legacy.legacyDelegate(agent) == attacker, "stale delegation must be recorded");

        vm.prank(attacker);
        legacy.pullAsLegacyDelegate(agent, attacker, 5_000 * 1e6);
        require(usdc.balanceOf(attacker) == 5_000 * 1e6, "stale delegate drain failed");
    }

    function test_EIP8141_FrameBundleExecutesEverySenderFrameAfterApproval() public {
        MockFrameTransactionExecutor.Frame[] memory f = new MockFrameTransactionExecutor.Frame[](4);
        f[0] = MockFrameTransactionExecutor.Frame(1, address(0x81a3), address(0), 0);
        f[1] = MockFrameTransactionExecutor.Frame(2, address(usdc), merchant, 4_000 * 1e6);
        f[2] = MockFrameTransactionExecutor.Frame(2, address(usdc), merchant, 4_000 * 1e6);
        f[3] = MockFrameTransactionExecutor.Frame(2, address(usdc), attacker, 4_000 * 1e6);
        uint256 executed = frames.executeFrameBundle(agent, f);
        require(executed == 3, "three SENDER frames must execute");
        require(usdc.balanceOf(merchant) == 8_000 * 1e6, "merchant frames mismatch");
        require(usdc.balanceOf(attacker) == 4_000 * 1e6, "hidden frame payout mismatch");
    }

    function test_EIP8141_SenderFrameBeforeVerifyReverts() public {
        MockFrameTransactionExecutor.Frame[] memory f = new MockFrameTransactionExecutor.Frame[](1);
        f[0] = MockFrameTransactionExecutor.Frame(2, address(usdc), merchant, 1 * 1e6);
        vm.expectRevert(bytes("MockFrameTx: validation prefix must start with VERIFY"));
        frames.executeFrameBundle(agent, f);
    }
}
