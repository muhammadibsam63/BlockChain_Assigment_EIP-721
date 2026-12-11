// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {Test, console2} from "forge-std/Test.sol";
import {EIP712Verifier} from "../src/EIP712Verifier.sol";

contract EIP712VerifierTest is Test {
    EIP712Verifier internal verifier;

    uint256 internal constant SIGNER_PK = 0xA11CE;
    uint256 internal constant OTHER_PK = 0xB0B;
    address internal signer;
    address internal other;
    address internal recipient = address(0xBEEF);

    string internal constant NAME = "EIP712Verifier";
    string internal constant VERSION = "1";

    bytes32 internal constant EXPECTED_TYPEHASH =
        keccak256("Mail(address from,address to,string contents,uint256 nonce)");

    function setUp() public {
        signer = vm.addr(SIGNER_PK);
        other = vm.addr(OTHER_PK);
        verifier = new EIP712Verifier(NAME, VERSION);
    }

    // ---------- helpers ----------

    function _sign(uint256 pk, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        return abi.encodePacked(r, s, v);
    }

    function _signMail(uint256 pk, address from, address to, string memory contents, uint256 nonce)
        internal
        view
        returns (bytes memory)
    {
        bytes32 digest = verifier.getDigest(from, to, contents, nonce);
        return _sign(pk, digest);
    }

    // ---------- deployment ----------

    function test_Deployment_SetsDomainAndNonceZero() public view {
        assertTrue(address(verifier) != address(0));
        assertEq(verifier.nonces(signer), 0);
        assertEq(verifier.nonces(other), 0);
    }

    // ---------- type hash / domain ----------

    function test_TypeHash_Correct() public view {
        assertEq(verifier.getMailTypeHash(), EXPECTED_TYPEHASH);
    }

    function test_DomainSeparator_MatchesManualComputation() public view {
        bytes32 expected = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256(bytes(NAME)),
                keccak256(bytes(VERSION)),
                block.chainid,
                address(verifier)
            )
        );
        assertEq(verifier.getDomainSeparator(), expected);
    }

    // ---------- struct hash / digest ----------

    function test_StructHash_MatchesManualEncoding() public view {
        string memory contents = "Hello, Bob!";
        bytes32 expected =
            keccak256(abi.encode(EXPECTED_TYPEHASH, signer, recipient, keccak256(bytes(contents)), uint256(0)));
        assertEq(verifier.hashMail(signer, recipient, contents, 0), expected);
    }

    function test_FinalDigest_MatchesEip712Formula() public view {
        string memory contents = "Hello, Bob!";
        bytes32 structHash = verifier.hashMail(signer, recipient, contents, 0);
        bytes32 expected = keccak256(abi.encodePacked("\x19\x01", verifier.getDomainSeparator(), structHash));
        assertEq(verifier.getDigest(signer, recipient, contents, 0), expected);
    }

    // ---------- signature verification ----------

    function test_ValidSignature_Verifies() public view {
        bytes memory sig = _signMail(SIGNER_PK, signer, recipient, "Hi", 0);
        assertTrue(verifier.verifyMail(signer, recipient, "Hi", 0, sig, signer));
    }

    function test_SignerRecovery_ReturnsCorrectAddress() public view {
        bytes memory sig = _signMail(SIGNER_PK, signer, recipient, "Hi", 0);
        assertEq(verifier.recoverMailSigner(signer, recipient, "Hi", 0, sig), signer);
    }

    function test_WrongSigner_Rejected() public view {
        bytes memory sig = _signMail(OTHER_PK, signer, recipient, "Hi", 0);
        assertFalse(verifier.verifyMail(signer, recipient, "Hi", 0, sig, signer));
    }

    function test_ModifiedMessage_Rejected() public view {
        bytes memory sig = _signMail(SIGNER_PK, signer, recipient, "Hi", 0);
        assertFalse(verifier.verifyMail(signer, recipient, "Hi!", 0, sig, signer));
        assertFalse(verifier.verifyMail(signer, address(0xDEAD), "Hi", 0, sig, signer));
        assertFalse(verifier.verifyMail(signer, recipient, "Hi", 1, sig, signer));
    }

    function test_InvalidSignature_Rejected() public view {
        bytes memory sig = new bytes(65); // all zeros: r=0, s=0, v=0
        assertFalse(verifier.verifyMail(signer, recipient, "Hi", 0, sig, signer));
    }

    function test_InvalidSignatureLength_Rejected() public view {
        bytes memory shortSig = new bytes(64);
        assertFalse(verifier.verifyMail(signer, recipient, "Hi", 0, shortSig, signer));

        bytes memory longSig = new bytes(66);
        assertFalse(verifier.verifyMail(signer, recipient, "Hi", 0, longSig, signer));
    }

    function test_HighS_MalleableSignature_Rejected() public view {
        bytes memory sig = _signMail(SIGNER_PK, signer, recipient, "Hi", 0);
        // Build the malleated signature with s' = n - s and flipped v.
        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly {
            r := mload(add(sig, 32))
            s := mload(add(sig, 64))
            v := byte(0, mload(add(sig, 96)))
        }
        uint256 n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
        bytes32 highS = bytes32(n - uint256(s));
        uint8 flippedV = v == 27 ? 28 : 27;
        bytes memory malleated = abi.encodePacked(r, highS, flippedV);
        assertFalse(verifier.verifyMail(signer, recipient, "Hi", 0, malleated, signer));
    }

    // ---------- nonces / replay ----------

    function test_Nonce_InitializesToZero() public view {
        assertEq(verifier.nonces(signer), 0);
    }

    function test_ExecuteMail_IncrementsNonce() public {
        bytes memory sig = _signMail(SIGNER_PK, signer, recipient, "Hi", 0);
        verifier.executeMail(signer, recipient, "Hi", 0, sig);
        assertEq(verifier.nonces(signer), 1);
    }

    function test_ExecuteMail_ReplayReverts() public {
        bytes memory sig = _signMail(SIGNER_PK, signer, recipient, "Hi", 0);
        verifier.executeMail(signer, recipient, "Hi", 0, sig);

        vm.expectRevert(abi.encodeWithSelector(EIP712Verifier.InvalidNonce.selector, 0, 1));
        verifier.executeMail(signer, recipient, "Hi", 0, sig);
    }

    function test_ExecuteMail_WrongSignerReverts_NonceUnchanged() public {
        bytes memory sig = _signMail(OTHER_PK, signer, recipient, "Hi", 0);
        vm.expectRevert();
        verifier.executeMail(signer, recipient, "Hi", 0, sig);
        assertEq(verifier.nonces(signer), 0);
    }

    function test_ExecuteMail_InvalidSignatureReverts_NonceUnchanged() public {
        bytes memory bad = new bytes(65);
        vm.expectRevert();
        verifier.executeMail(signer, recipient, "Hi", 0, bad);
        assertEq(verifier.nonces(signer), 0);
    }

    function test_ExecuteMail_SequentialNonces() public {
        bytes memory sig0 = _signMail(SIGNER_PK, signer, recipient, "one", 0);
        verifier.executeMail(signer, recipient, "one", 0, sig0);

        bytes memory sig1 = _signMail(SIGNER_PK, signer, recipient, "two", 1);
        verifier.executeMail(signer, recipient, "two", 1, sig1);

        assertEq(verifier.nonces(signer), 2);
    }

    // ---------- domain separation ----------

    function test_ChainId_DomainSeparation() public {
        bytes32 before = verifier.getDomainSeparator();
        vm.chainId(999);
        bytes32 afterChain = verifier.getDomainSeparator();
        assertTrue(before != afterChain);

        // A signature made on one chain must not verify on another.
        vm.chainId(1);
        bytes32 digestOnChain1 = verifier.getDigest(signer, recipient, "Hi", 0);
        bytes memory sig = _sign(SIGNER_PK, digestOnChain1);
        assertTrue(verifier.verifyMail(signer, recipient, "Hi", 0, sig, signer));

        vm.chainId(2);
        assertFalse(verifier.verifyMail(signer, recipient, "Hi", 0, sig, signer));
    }

    function test_VerifyingContract_DomainSeparation() public {
        EIP712Verifier other2 = new EIP712Verifier(NAME, VERSION);
        assertTrue(verifier.getDomainSeparator() != other2.getDomainSeparator());

        bytes memory sig = _signMail(SIGNER_PK, signer, recipient, "Hi", 0);
        assertTrue(verifier.verifyMail(signer, recipient, "Hi", 0, sig, signer));
        assertFalse(other2.verifyMail(signer, recipient, "Hi", 0, sig, signer));
    }

    function test_DomainVersion_Affects_DomainSeparator() public {
        EIP712Verifier v2 = new EIP712Verifier(NAME, "2");
        assertTrue(verifier.getDomainSeparator() != v2.getDomainSeparator());

        bytes memory sig = _signMail(SIGNER_PK, signer, recipient, "Hi", 0);
        assertFalse(v2.verifyMail(signer, recipient, "Hi", 0, sig, signer));
    }

    function test_DomainName_Affects_DomainSeparator() public {
        EIP712Verifier renamed = new EIP712Verifier("OtherName", VERSION);
        assertTrue(verifier.getDomainSeparator() != renamed.getDomainSeparator());
    }
}
