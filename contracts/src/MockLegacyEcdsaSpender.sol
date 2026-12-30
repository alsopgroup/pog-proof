// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IFixtureUSDC {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}

/// @title MockLegacyEcdsaSpender
/// @notice LOCAL ANVIL SIMULATION fixture for pre-freeze Bogotá draft migration vectors (formerly Hegotá).
///         A legacy spender / delegation verifier that authorizes payouts with CLASSICAL
///         ECDSA recovery and never consults the account's delegation indicator or
///         retirement state. It stands in for verifiers outside the EIP-8151 precompile
///         restriction, e.g. off-chain signature checks (relayers, facilitators, co-signers),
///         contracts that verify secp256k1 signatures without the ecRecover precompile, and
///         delegation registries that trust a previously signed EIP-7702 authorization.
contract MockLegacyEcdsaSpender {
    IFixtureUSDC public immutable usdc;

    bytes32 public constant SPEND_TYPEHASH =
        keccak256("LegacySpend(address owner,address to,uint256 value,uint256 nonce,uint256 deadline)");
    /// @dev Models the EIP-7702 authorization tuple [chain_id, address, nonce] signed by the EOA key.
    bytes32 public constant DELEGATION_TYPEHASH =
        keccak256("Eip7702Delegation(uint256 chainId,address delegate,uint256 nonce)");
    bytes32 public immutable DOMAIN_SEPARATOR;

    mapping(address => uint256) public nonces;
    /// @dev Legacy delegation registry: owner => delegate recorded from an ECDSA-signed authorization.
    mapping(address => address) public legacyDelegate;

    event LegacySpend(address indexed owner, address indexed to, uint256 value);
    event LegacyDelegationRecorded(address indexed owner, address indexed delegate);

    constructor(address usdc_) {
        usdc = IFixtureUSDC(usdc_);
        DOMAIN_SEPARATOR = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256(bytes("MockLegacyEcdsaSpender")),
                keccak256(bytes("1")),
                block.chainid,
                address(this)
            )
        );
    }

    function spendDigest(address owner, address to, uint256 value, uint256 nonce, uint256 deadline)
        public
        view
        returns (bytes32)
    {
        bytes32 structHash = keccak256(abi.encode(SPEND_TYPEHASH, owner, to, value, nonce, deadline));
        return keccak256(abi.encodePacked("\x19\x01", DOMAIN_SEPARATOR, structHash));
    }

    function delegationDigest(address delegate, uint256 nonce) public view returns (bytes32) {
        bytes32 structHash = keccak256(abi.encode(DELEGATION_TYPEHASH, block.chainid, delegate, nonce));
        return keccak256(abi.encodePacked("\x19\x01", DOMAIN_SEPARATOR, structHash));
    }

    /// @notice Anyone may relay a classically signed spend. Pulls from the owner's allowance.
    function spendWithEcdsaSignature(
        address owner,
        address to,
        uint256 value,
        uint256 deadline,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external {
        require(deadline >= block.timestamp, "MockLegacyEcdsaSpender: expired");
        uint256 nonce = nonces[owner];
        address recovered = ecrecover(spendDigest(owner, to, value, nonce, deadline), v, r, s);
        require(recovered != address(0) && recovered == owner, "MockLegacyEcdsaSpender: invalid signature");
        nonces[owner] = nonce + 1;
        require(usdc.transferFrom(owner, to, value), "MockLegacyEcdsaSpender: transferFrom failed");
        emit LegacySpend(owner, to, value);
    }

    /// @notice Records a delegate from a classical EIP-7702-style authorization signature.
    function recordStaleDelegation(address owner, address delegate, uint256 nonce, uint8 v, bytes32 r, bytes32 s)
        external
    {
        address recovered = ecrecover(delegationDigest(delegate, nonce), v, r, s);
        require(recovered != address(0) && recovered == owner, "MockLegacyEcdsaSpender: invalid delegation signature");
        legacyDelegate[owner] = delegate;
        emit LegacyDelegationRecorded(owner, delegate);
    }

    /// @notice A recorded legacy delegate pulls funds from the owner.
    function pullAsLegacyDelegate(address owner, address to, uint256 value) external {
        require(legacyDelegate[owner] == msg.sender, "MockLegacyEcdsaSpender: not legacy delegate");
        require(usdc.transferFrom(owner, to, value), "MockLegacyEcdsaSpender: transferFrom failed");
        emit LegacySpend(owner, to, value);
    }
}
