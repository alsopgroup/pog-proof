// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title MockHegotaMigrationRegistry
/// @notice LOCAL ANVIL SIMULATION of pre-freeze Ethereum Bogotá draft specs (formerly Hegotá; EIP-7851 / EIP-8151).
///         Bogotá (formerly part of Hegotá) is NOT live on Ethereum mainnet; Anvil does not implement the draft
///         SETSELFDELEGATE opcode (0xA7) or the EIP-8151 restricted ecRecover precompile.
///         This fixture records the delegation-indicator state those drafts describe and
///         models the EIP-8151 account-code check on top of classical ECDSA recovery.
///
///         Modeled draft rules:
///         - EIP-7851: 0xef0100 || delegate = ECDSA-enabled delegation (EIP-7702);
///           0xef0101 || delegate = ECDSA-disabled delegation written by SETSELFDELEGATE.
///           Disabling ECDSA authority is irreversible.
///         - EIP-8151: ecRecover returns the recovered address only if its raw code is empty
///           or exactly 0xef0100 || delegate; otherwise (including 0xef0101 || delegate) it
///           returns empty output.
contract MockHegotaMigrationRegistry {
    bytes3 public constant ECDSA_ENABLED_PREFIX = 0xef0100;
    bytes3 public constant ECDSA_DISABLED_PREFIX = 0xef0101;

    /// @dev Raw 23-byte delegation indicator stored for each migrated account ("" if none).
    mapping(address => bytes) public delegationIndicator;
    /// @dev Irreversible EIP-7851 "ECDSA authority disabled" flag.
    mapping(address => bool) public ecdsaDisabled;

    event Delegated(address indexed account, address indexed delegate);
    event EcdsaDisabled(address indexed account, address indexed pqValidator);

    /// @notice Models an EIP-7702 authorization tuple signed by the account's ECDSA key that
    ///         writes 0xef0100 || delegate. Rejected once the key has been retired (EIP-7851:
    ///         the original ECDSA key can no longer authorize EIP-7702 delegation changes).
    function bootstrapEip7702Delegation(address delegate) external {
        require(!ecdsaDisabled[msg.sender], "MockHegota: ECDSA authority disabled");
        delegationIndicator[msg.sender] = abi.encodePacked(ECDSA_ENABLED_PREFIX, delegate);
        emit Delegated(msg.sender, delegate);
    }

    /// @notice Models the state written by SETSELFDELEGATE(pqValidator) from the delegated
    ///         wallet code: 0xef0101 || pqValidator, permanently disabling the legacy ECDSA key.
    function setSelfDelegateToPqValidator(address pqValidator) external {
        bytes memory code = delegationIndicator[msg.sender];
        require(
            code.length == 23 || ecdsaDisabled[msg.sender],
            "MockHegota: SETSELFDELEGATE requires a delegation indicator"
        );
        delegationIndicator[msg.sender] = abi.encodePacked(ECDSA_DISABLED_PREFIX, pqValidator);
        ecdsaDisabled[msg.sender] = true;
        emit EcdsaDisabled(msg.sender, pqValidator);
    }

    function activeDelegate(address account) external view returns (address) {
        bytes memory code = delegationIndicator[account];
        if (code.length != 23) return address(0);
        address delegate;
        assembly {
            delegate := shr(96, mload(add(code, 35)))
        }
        return delegate;
    }

    /// @notice True when the account's legacy ECDSA key is retired under the EIP-7851 draft model.
    function isEcdsaRetired(address account) public view returns (bool) {
        return ecdsaDisabled[account];
    }

    /// @notice EIP-8151 draft code check on raw account code.
    function eip8151PermitsRecovery(address account) public view returns (bool) {
        bytes memory code = delegationIndicator[account];
        if (code.length == 0) return true;
        return code.length == 23 && code[0] == 0xef && code[1] == 0x01 && code[2] == 0x00;
    }

    /// @notice Models the EIP-8151 restricted ecRecover precompile: returns address(0)
    ///         (empty output) when recovery fails or the recovered account fails the code check.
    function restrictedEcRecover(bytes32 digest, uint8 v, bytes32 r, bytes32 s) external view returns (address) {
        address recovered = ecrecover(digest, v, r, s);
        if (recovered == address(0)) return address(0);
        if (!eip8151PermitsRecovery(recovered)) return address(0);
        return recovered;
    }
}
