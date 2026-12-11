// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {Script, console2} from "forge-std/Script.sol";
import {EIP712Verifier} from "../src/EIP712Verifier.sol";

/// @notice Deploys EIP712Verifier. Private key is read from the environment,
///         never hardcoded. Use with --rpc-url and --broadcast.
///
/// Local (Anvil):
///   forge script script/DeployEIP712Verifier.s.sol --rpc-url $ANVIL_RPC_URL --broadcast
///
/// Sepolia:
///   forge script script/DeployEIP712Verifier.s.sol --rpc-url $SEPOLIA_RPC_URL --broadcast --verify
contract DeployEIP712Verifier is Script {
    function run() external returns (EIP712Verifier verifier) {
        uint256 deployerKey = vm.envUint("PRIVATE_KEY");
        string memory name = vm.envOr("EIP712_NAME", string("EIP712Verifier"));
        string memory version = vm.envOr("EIP712_VERSION", string("1"));

        vm.startBroadcast(deployerKey);
        verifier = new EIP712Verifier(name, version);
        vm.stopBroadcast();

        console2.log("EIP712Verifier deployed at:", address(verifier));
        console2.log("Chain ID:", block.chainid);
    }
}
