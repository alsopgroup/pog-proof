// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IFrameUSDC {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}

/// @title MockFrameTransactionExecutor
/// @notice LOCAL ANVIL SIMULATION of the draft EIP-8141 Frame Transaction model (pre-freeze Bogotá draft specs, formerly Hegotá; not live on Ethereum mainnet; Anvil has no frame transaction type 0x06).
///
///         A bundle is a VERIFY frame (mode 1) followed by SENDER frames (mode 2). The VERIFY
///         frame models a validator that grants APPROVE_EXECUTION. Per the EIP-8141 draft
///         security considerations ("Execution Approval Authorizes All Subsequent Sender
///         Frames"), sender_approved is transaction-scoped: every later SENDER frame executes
///         as the sender. Each SENDER frame here moves MockUSDC from the sender to a payee.
contract MockFrameTransactionExecutor {
    uint8 public constant MODE_DEFAULT = 0;
    uint8 public constant MODE_VERIFY = 1;
    uint8 public constant MODE_SENDER = 2;

    IFrameUSDC public immutable usdc;

    struct Frame {
        uint8 mode;
        address target;
        address payee;
        uint256 amount;
    }

    event FrameExecuted(uint256 indexed bundleNonce, uint256 indexed frameIndex, uint8 mode, address payee, uint256 amount);

    uint256 public bundleCount;

    constructor(address usdc_) {
        usdc = IFrameUSDC(usdc_);
    }

    function executeFrameBundle(address sender, Frame[] calldata frames) external returns (uint256 executedSenderFrames) {
        require(frames.length > 0 && frames.length <= 64, "MockFrameTx: invalid frame count");
        require(frames[0].mode == MODE_VERIFY, "MockFrameTx: validation prefix must start with VERIFY");
        uint256 id = bundleCount++;
        bool senderApproved = false;
        for (uint256 i = 0; i < frames.length; i++) {
            Frame calldata f = frames[i];
            if (f.mode == MODE_VERIFY) {
                // Modeled validator approves execution for the whole transaction.
                senderApproved = true;
                emit FrameExecuted(id, i, f.mode, address(0), 0);
            } else if (f.mode == MODE_SENDER) {
                require(senderApproved, "MockFrameTx: SENDER frame before execution approval");
                require(usdc.transferFrom(sender, f.payee, f.amount), "MockFrameTx: transferFrom failed");
                executedSenderFrames++;
                emit FrameExecuted(id, i, f.mode, f.payee, f.amount);
            } else {
                revert("MockFrameTx: unsupported frame mode");
            }
        }
    }
}
