// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";

/// @title EIP712Verifier
/// @notice Educational EIP-712 typed-data verifier for the struct
///         `Mail(address from,address to,string contents,uint256 nonce)`.
/// @dev Uses OpenZeppelin's EIP712 (domain separator + digest) and ECDSA
///      (canonical signature recovery). Not independently audited.
contract EIP712Verifier is EIP712 {
    using ECDSA for bytes32;

    /// @dev keccak256("Mail(address from,address to,string contents,uint256 nonce)")
    bytes32 public constant MAIL_TYPEHASH = keccak256("Mail(address from,address to,string contents,uint256 nonce)");

    /// @notice Per-signer nonce used for replay protection.
    mapping(address signer => uint256 nonce) private _nonces;

    /// @notice Emitted when a signed mail is successfully executed.
    event MailExecuted(address indexed signer, address indexed to, string contents, uint256 nonce);

    error InvalidSigner(address recovered, address expected);
    error InvalidNonce(uint256 provided, uint256 expected);

    /// @param name_ EIP-712 domain name
    /// @param version_ EIP-712 domain version
    constructor(string memory name_, string memory version_) EIP712(name_, version_) {}

    /// @notice Returns the EIP-712 domain separator for this contract.
    function getDomainSeparator() external view returns (bytes32) {
        return _domainSeparatorV4();
    }

    /// @notice Returns keccak256 of the Mail type string.
    function getMailTypeHash() external pure returns (bytes32) {
        return MAIL_TYPEHASH;
    }

    /// @notice Current nonce for `signer`. Starts at 0.
    function nonces(address signer) external view returns (uint256) {
        return _nonces[signer];
    }

    /// @notice Computes hashStruct(Mail) = keccak256(typeHash || encodeData).
    /// @dev `string` members are encoded as keccak256 of their bytes, per EIP-712.
    function hashMail(address from, address to, string calldata contents, uint256 nonce) public pure returns (bytes32) {
        return keccak256(abi.encode(MAIL_TYPEHASH, from, to, keccak256(bytes(contents)), nonce));
    }

    /// @notice Final EIP-712 digest: keccak256("\x19\x01" || domainSeparator || structHash).
    /// @dev Delegates to OpenZeppelin's `_hashTypedDataV4`, which is the same formula.
    function getDigest(address from, address to, string calldata contents, uint256 nonce)
        public
        view
        returns (bytes32)
    {
        return _hashTypedDataV4(hashMail(from, to, contents, nonce));
    }

    /// @notice Recovers the signer of a Mail message. Reverts on malformed or
    ///         high-s / invalid-v signatures (OpenZeppelin ECDSA enforces canonical form).
    function recoverMailSigner(
        address from,
        address to,
        string calldata contents,
        uint256 nonce,
        bytes calldata signature
    ) public view returns (address) {
        return getDigest(from, to, contents, nonce).recover(signature);
    }

    /// @notice Returns true if `signature` is a valid canonical signature by `expectedSigner`
    ///         over the Mail message. Never reverts on a bad signature; returns false instead.
    function verifyMail(
        address from,
        address to,
        string calldata contents,
        uint256 nonce,
        bytes calldata signature,
        address expectedSigner
    ) public view returns (bool) {
        (address recovered, ECDSA.RecoverError err,) = getDigest(from, to, contents, nonce).tryRecover(signature);
        if (err != ECDSA.RecoverError.NoError) {
            return false;
        }
        return recovered == expectedSigner && expectedSigner != address(0);
    }

    /// @notice Executes a signed mail. The nonce for `from` is incremented only
    ///         after the signature has been fully validated.
    /// @param from The signer claimed to have authored the message.
    /// @param to Recipient.
    /// @param contents Message body.
    /// @param nonce Must equal the current nonce of `from`.
    /// @param signature 65-byte canonical ECDSA signature over the EIP-712 digest.
    function executeMail(address from, address to, string calldata contents, uint256 nonce, bytes calldata signature)
        external
    {
        uint256 expected = _nonces[from];
        if (nonce != expected) {
            revert InvalidNonce(nonce, expected);
        }

        address recovered = getDigest(from, to, contents, nonce).recover(signature);
        if (recovered != from) {
            revert InvalidSigner(recovered, from);
        }

        // Effects after all checks; nonce consumed only on success.
        unchecked {
            _nonces[from] = expected + 1;
        }

        emit MailExecuted(from, to, contents, nonce);
    }
}
