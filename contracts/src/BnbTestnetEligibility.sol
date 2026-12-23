// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// Eligibility for the isolated chain-97 faucet pool only. No real-world identity claims.
contract BnbTestnetEligibility {
    constructor() {
        require(block.chainid == 97, "TESTNET_ONLY");
    }

    function isVerified(address account) external pure returns (bool) {
        return account != address(0);
    }

    function investorCountry(address) external pure returns (uint16) {
        return 0;
    }
}
