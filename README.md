# EIP-712 Typed Structured Data Verifier

A smart-contract-only Foundry project demonstrating EIP-712 typed data hashing,
ECDSA signature recovery, chain/contract domain binding, and nonce-based replay
protection.

> **Status:** Not independently audited. This is an educational implementation.

---

## 1. What is EIP-712?

EIP-712 is an Ethereum standard for signing **structured, human-readable data**
instead of opaque byte strings. A wallet shows the user the field names and
values they are signing, and a contract can verify the signature on-chain.

Without EIP-712, users often sign hex blobs they cannot read. EIP-712 fixes that
by defining:

1. A **type string** describing the struct (e.g. `Mail(address from,address to,string contents,uint256 nonce)`).
2. A **domain** binding the signature to a specific application, chain, and contract.
3. A **hashing procedure** that turns the data into a 32-byte digest.

## 2. Why typed structured signatures?

- **Readability:** wallets render fields such as "from", "to", "contents".
- **Safety:** the domain stops a signature for one dApp being reused on another.
- **Determinism:** every implementation hashes data the same way.

## 3. The EIP-712 pipeline

```
 Mail struct                Type string
 (from, to, contents,  ─┐   "Mail(address from,...,uint256 nonce)"
  nonce)                 │          │
                         │          ▼ keccak256
                         │     TYPEHASH (bytes32)
                         │          │
                         ▼          ▼
                  abi.encode(TYPEHASH, from, to,
                             keccak256(contents), nonce)
                                    │ keccak256
                                    ▼
                              STRUCT HASH (bytes32)
                                    │
 Domain (name, version,             │
  chainId, verifyingContract)       │
        │ abi.encode + keccak256     │
        ▼                            │
  DOMAIN SEPARATOR (bytes32)         │
        │                            │
        └──────────┬─────────────────┘
                   ▼
   keccak256( 0x19 0x01 || domainSeparator || structHash )
                   │
                   ▼
            FINAL DIGEST  ──► sign (ECDSA) ──► (v, r, s)
```

### Step by step

| Step | Function | What it produces |
|------|----------|------------------|
| Type hash | `getMailTypeHash()` | `keccak256` of the type string |
| Struct hash | `hashMail(...)` | `keccak256(typeHash ‖ encoded fields)`; `string` fields are hashed first |
| Domain separator | `getDomainSeparator()` | Binds name, version, chainId, contract address |
| Final digest | `getDigest(...)` | `keccak256(0x1901 ‖ domainSeparator ‖ structHash)` |

## 4. ECDSA signature components

An Ethereum signature is three values:

- `r` (32 bytes) and `s` (32 bytes): the signature curve points.
- `v` (1 byte): the recovery id, 27 or 28.

They are packed as `abi.encodePacked(r, s, v)` into 65 bytes.

### `ecrecover` and OpenZeppelin ECDSA

`ecrecover` is a raw EVM precompile. It returns `address(0)` on failure rather
than reverting, and it accepts **malleable** signatures (a high-`s` value
signs the same message as `n - s`). Misusing it is a common source of bugs.

This project uses OpenZeppelin's `ECDSA` library, which:

- Rejects high-`s` values (canonical form, EIP-2).
- Rejects invalid `v` values.
- Reverts on malformed signature length.
- Exposes `tryRecover` for non-reverting checks.

## 5. Nonces and replay protection

A signature is valid forever unless the contract rejects it. Without a nonce,
anyone could resubmit the same signed mail again.

- `nonces(signer)` starts at `0`.
- `executeMail` requires the supplied nonce to equal the stored nonce.
- The nonce increments **only after** the signature passes all checks.
- The nonce is part of the signed struct, so it cannot be altered.

## 6. EIP-191 vs EIP-712

| Aspect | EIP-191 (`personal_sign`) | EIP-712 (typed data) |
|--------|---------------------------|----------------------|
| Prefix | `"\x19Ethereum Signed Message:\n" + len` | `"\x19\x01" + domainSeparator + structHash` |
| Content | Arbitrary bytes, often hex | Structured, typed fields |
| Wallet UI | Shows raw text or hex | Shows named fields |
| Domain binding | None | Yes: name, version, chainId, contract |
| Replay across chains/contracts | Possible | Prevented by the domain |

## 7. Why chain ID and verifying contract matter

- **Chain ID** prevents a signature made on mainnet from being replayed on a
  testnet or a fork where the same contract address exists.
- **Verifying contract** prevents a signature meant for contract A from being
  accepted by contract B that happens to use the same name and version.
- **Version** lets you invalidate old signature formats by changing the domain.

This repository tests all three properties.

## 8. Project layout

```
src/EIP712Verifier.sol               Core contract
test/EIP712VerifierTest.t.sol        Foundry tests
script/DeployEIP712Verifier.s.sol    Deployment script
foundry.toml                         Foundry config
.env.example                         Environment template
```

## 9. Installation

Requires [Foundry](https://book.getfoundry.sh/getting-started/installation).

```bash
curl -L https://foundry.paradigm.xyz | bash
foundryup

forge init --no-git eip712-verifier   # or clone this repo
cd eip712-verifier

forge install foundry-rs/forge-std --no-git
forge install OpenZeppelin/openzeppelin-contracts --no-git
```

Make sure `remappings.txt` (or `forge remappings`) maps:

```
@openzeppelin/=lib/openzeppelin-contracts/
forge-std/=lib/forge-std/src/
```

## 10. Configuration

```bash
cp .env.example .env
# edit .env, then:
set -a && source .env && set +a
```

Never commit `.env`. It is already listed in `.gitignore`.

## 11. Build and test

```bash
forge fmt
forge build
forge test -vvv
```

Run a single test:

```bash
forge test --match-test test_ValidSignature_Verifies -vvvv
```

## 12. Local deployment (Anvil)

Terminal 1:

```bash
anvil
```

Terminal 2 (use one of Anvil's default keys for local testing only):

```bash
export PRIVATE_KEY=0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80
export ANVIL_RPC_URL=http://127.0.0.1:8545

forge script script/DeployEIP712Verifier.s.sol \
  --rpc-url $ANVIL_RPC_URL --broadcast
```

## 13. Sepolia deployment

```bash
# In .env, set PRIVATE_KEY to a funded Sepolia test key (never a mainnet key),
# SEPOLIA_RPC_URL to your provider, and ETHERSCAN_API_KEY for verification.
set -a && source .env && set +a

forge script script/DeployEIP712Verifier.s.sol \
  --rpc-url $SEPOLIA_RPC_URL --broadcast --verify
```

## 14. Example verification flow

```
1. Signer computes digest = verifier.getDigest(from, to, "Hi", nonce)
2. Signer signs digest with their key  →  signature (65 bytes)
3. Anyone calls verifier.executeMail(from, to, "Hi", nonce, signature)
4. Contract checks nonce == nonces[from]
5. Contract recovers signer from digest + signature
6. recovered == from ?  yes → nonces[from]++ and emit MailExecuted
                        no  → revert InvalidSigner
7. Replaying step 3 reverts because the nonce has advanced
```

## 15. Security notes

- Signatures bind to `chainId` and `verifyingContract` through the domain.
- Signatures bind to `nonce`, so they are single-use per signer.
- OpenZeppelin ECDSA enforces canonical `s` and `v`.
- The nonce advances only after successful validation.
- No private keys are stored in the repository.
- This code has **not** been independently audited. Do not use it to protect
  real funds without a professional review.

## 16. Verification status

Foundry was not available in the environment where this project was authored,
so `forge fmt`, `forge build`, and `forge test -vvv` are **pending**. Run the
commands in section 11 locally to verify.

## License

MIT. See `LICENSE`.
