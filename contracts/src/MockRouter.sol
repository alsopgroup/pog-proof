// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IERC20Router {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}

/// @title MockRouter
/// @notice Local test fixture: simulates an allowlisted DeFi router supporting
///         multicall bundles (including hidden payouts) and swap/bridge exits.
contract MockRouter {
    struct Payout {
        address token;
        address recipient;
        uint256 amount;
    }

    event MulticallExecuted(address indexed caller, uint256 payoutCount, uint256 totalAmount);
    event SwapBridgeExit(
        address indexed caller,
        address indexed tokenIn,
        address indexed recipient,
        uint256 amountIn,
        string destinationAsset
    );

    /// @notice Executes multiple token payouts in a single outer router call.
    ///         An adapter that only checks outer `to == router` misses non-allowlisted inner recipients.
    function multicallPayout(Payout[] calldata payouts) external {
        uint256 total = 0;
        for (uint256 i = 0; i < payouts.length; i++) {
            require(
                IERC20Router(payouts[i].token).transferFrom(
                    msg.sender,
                    payouts[i].recipient,
                    payouts[i].amount
                ),
                "MockRouter: inner payout failed"
            );
            total += payouts[i].amount;
        }
        emit MulticallExecuted(msg.sender, payouts.length, total);
    }

    /// @notice Simulates swapping/bridging a capped token into an uncapped asset or external recipient.
    function swapAndBridgeExit(
        address tokenIn,
        address recipient,
        uint256 amountIn,
        string calldata destinationAsset
    ) external {
        require(
            IERC20Router(tokenIn).transferFrom(msg.sender, recipient, amountIn),
            "MockRouter: swap/bridge pull failed"
        );
        emit SwapBridgeExit(msg.sender, tokenIn, recipient, amountIn, destinationAsset);
    }
}
