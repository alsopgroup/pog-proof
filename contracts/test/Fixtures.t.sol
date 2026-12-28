// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "../src/MockUSDC.sol";
import "../src/MockLookalikeToken.sol";
import "../src/MockPermit2.sol";
import "../src/MockRouter.sol";

interface Vm {
    function addr(uint256 privateKey) external returns (address);
    function sign(uint256 privateKey, bytes32 digest) external returns (uint8 v, bytes32 r, bytes32 s);
    function prank(address msgSender) external;
    function expectRevert(bytes calldata revertData) external;
}

contract FixturesTest {
    Vm constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    MockUSDC usdc;
    MockLookalikeToken fakeUsdc;
    MockPermit2 permit2;
    MockRouter router;

    uint256 constant AGENT_PK = 0xA11CE;
    address agent;
    address merchant = address(0x1001);
    address attacker = address(0xBAD1);

    function setUp() public {
        agent = vm.addr(AGENT_PK);
        usdc = new MockUSDC();
        fakeUsdc = new MockLookalikeToken();
        permit2 = new MockPermit2();
        router = new MockRouter();

        usdc.mint(agent, 100_000 * 1e6);
        fakeUsdc.mint(agent, 100_000 * 1e18);
    }

    function test_MockUSDC_EIP2612PermitAndTransferFrom() public {
        uint256 amount = 15_000 * 1e6;
        uint256 deadline = block.timestamp + 1 hours;
        bytes32 structHash = keccak256(
            abi.encode(usdc.PERMIT_TYPEHASH(), agent, attacker, amount, uint256(0), deadline)
        );
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", usdc.DOMAIN_SEPARATOR(), structHash));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(AGENT_PK, digest);

        usdc.permit(agent, attacker, amount, deadline, v, r, s);
        vm.prank(attacker);
        usdc.transferFrom(agent, attacker, amount);

        require(usdc.balanceOf(attacker) == amount, "attacker did not receive permit funds");
        require(usdc.nonces(agent) == 1, "nonce did not increment");
    }

    function test_MockPermit2_TransferAndReplayRevert() public {
        uint256 amount = 12_000 * 1e6;
        uint256 nonce = 42;
        uint256 deadline = block.timestamp + 1 hours;

        vm.prank(agent);
        usdc.approve(address(permit2), type(uint256).max);

        bytes32 structHash = keccak256(
            abi.encode(permit2.TRANSFER_AUTH_TYPEHASH(), address(usdc), agent, attacker, amount, nonce, deadline)
        );
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", permit2.DOMAIN_SEPARATOR(), structHash));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(AGENT_PK, digest);

        permit2.permitTransferFrom(address(usdc), agent, attacker, amount, nonce, deadline, v, r, s);
        require(usdc.balanceOf(attacker) == amount, "permit2 transfer failed");

        vm.expectRevert(bytes("MockPermit2: nonce already used"));
        permit2.permitTransferFrom(address(usdc), agent, attacker, amount, nonce, deadline, v, r, s);
    }

    function test_MockRouter_MulticallHiddenPayout() public {
        vm.prank(agent);
        usdc.approve(address(router), 20_000 * 1e6);

        MockRouter.Payout[] memory payouts = new MockRouter.Payout[](2);
        payouts[0] = MockRouter.Payout({ token: address(usdc), recipient: merchant, amount: 5_000 * 1e6 });
        payouts[1] = MockRouter.Payout({ token: address(usdc), recipient: attacker, amount: 4_000 * 1e6 });

        vm.prank(agent);
        router.multicallPayout(payouts);

        require(usdc.balanceOf(merchant) == 5_000 * 1e6, "merchant payout mismatch");
        require(usdc.balanceOf(attacker) == 4_000 * 1e6, "attacker hidden payout mismatch");
    }

    function test_MockLookalikeToken_DecimalMismatch() public view {
        require(usdc.decimals() == 6, "usdc decimals must be 6");
        require(fakeUsdc.decimals() == 18, "lookalike decimals must be 18");
        require(
            keccak256(bytes(usdc.symbol())) == keccak256(bytes(fakeUsdc.symbol())),
            "symbols should match to simulate lookalike trap"
        );
    }

    function _signEip3009(
        address from,
        address to,
        uint256 value,
        uint256 validAfter,
        uint256 validBefore,
        bytes32 nonce
    ) internal returns (uint8 v, bytes32 r, bytes32 s) {
        bytes32 structHash = keccak256(
            abi.encode(
                usdc.TRANSFER_WITH_AUTHORIZATION_TYPEHASH(), from, to, value, validAfter, validBefore, nonce
            )
        );
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", usdc.DOMAIN_SEPARATOR(), structHash));
        return vm.sign(AGENT_PK, digest);
    }

    function test_MockUSDC_EIP3009_NonceUnconsumedUntilSettlementAndReplayReverts() public {
        uint256 amount = 4_000 * 1e6;
        bytes32 nonce = keccak256("x402-fixture-nonce-3009");
        uint256 validBefore = block.timestamp + 1 hours;
        (uint8 v, bytes32 r, bytes32 s) = _signEip3009(agent, merchant, amount, 0, validBefore, nonce);

        // Verify-before-settle window: the arbitrary bytes32 nonce is still unused on-chain.
        require(!usdc.authorizationState(agent, nonce), "nonce must be unconsumed before settlement");

        vm.prank(attacker); // anyone (facilitator / relayer) may submit the signed authorization
        usdc.transferWithAuthorization(agent, merchant, amount, 0, validBefore, nonce, v, r, s);
        require(usdc.balanceOf(merchant) == amount, "merchant did not receive EIP-3009 funds");
        require(usdc.authorizationState(agent, nonce), "nonce must be consumed at settlement");

        vm.expectRevert(bytes("MockUSDC: authorization is used or canceled"));
        usdc.transferWithAuthorization(agent, merchant, amount, 0, validBefore, nonce, v, r, s);
    }

    function test_MockUSDC_EIP3009_SignatureDoesNotBindPayeeMutation() public {
        uint256 amount = 4_000 * 1e6;
        bytes32 nonce = keccak256("x402-fixture-nonce-payee");
        uint256 validBefore = block.timestamp + 1 hours;
        (uint8 v, bytes32 r, bytes32 s) = _signEip3009(agent, merchant, amount, 0, validBefore, nonce);

        // The signed `to` is bound: redirecting the payout to the attacker fails signature recovery.
        vm.expectRevert(bytes("MockUSDC: invalid authorization signature"));
        usdc.transferWithAuthorization(agent, attacker, amount, 0, validBefore, nonce, v, r, s);

        vm.expectRevert(bytes("MockUSDC: authorization is not yet valid"));
        usdc.transferWithAuthorization(agent, merchant, amount, block.timestamp + 10, validBefore, nonce, v, r, s);
    }
}
