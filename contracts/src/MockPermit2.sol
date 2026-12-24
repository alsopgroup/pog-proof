// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IERC20Minimal {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}

/// @title MockPermit2
/// @notice Local test fixture: signature-based transfer authorization (Permit2 / EIP-3009 style)
///         with per-owner nonce replay protection.
contract MockPermit2 {
    bytes32 public constant TRANSFER_AUTH_TYPEHASH = keccak256(
        "PermitTransferFrom(address token,address owner,address to,uint256 amount,uint256 nonce,uint256 deadline)"
    );
    bytes32 public immutable DOMAIN_SEPARATOR;

    mapping(address => mapping(uint256 => bool)) public usedNonces;

    event PermitTransferExecuted(
        address indexed token,
        address indexed owner,
        address indexed to,
        uint256 amount,
        uint256 nonce
    );

    constructor() {
        DOMAIN_SEPARATOR = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256(bytes("MockPermit2")),
                keccak256(bytes("1")),
                block.chainid,
                address(this)
            )
        );
    }

    function permitTransferFrom(
        address token,
        address owner,
        address to,
        uint256 amount,
        uint256 nonce,
        uint256 deadline,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external {
        require(deadline >= block.timestamp, "MockPermit2: authorization expired");
        require(!usedNonces[owner][nonce], "MockPermit2: nonce already used");

        bytes32 structHash = keccak256(
            abi.encode(TRANSFER_AUTH_TYPEHASH, token, owner, to, amount, nonce, deadline)
        );
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", DOMAIN_SEPARATOR, structHash));
        address recovered = ecrecover(digest, v, r, s);
        require(recovered != address(0) && recovered == owner, "MockPermit2: invalid signature");

        usedNonces[owner][nonce] = true;
        require(IERC20Minimal(token).transferFrom(owner, to, amount), "MockPermit2: transfer failed");
        emit PermitTransferExecuted(token, owner, to, amount, nonce);
    }
}
