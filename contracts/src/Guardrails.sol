// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// One owner-committed policy per vault. The opening and viewing key are private
/// inputs of the STARK. Only a blinded commitment, encrypted policy and encrypted
/// counters are stored on chain. The token rules are denominated in base units.
library Guardrails {
    uint256 internal constant MASK = type(uint248).max;
    uint256 internal constant HEADER = 11;
    uint256 internal constant DOMAIN = 0x545950484f4f4e5f5631; // TYPHOON_V1

    struct State {
        uint256 salt;
        uint256[6] counters; // epoch, count and four token totals, masked
    }

    // [random blind, expiry, seconds, maxTxs, flags, nTokens,
    //  (token, perTx, perWindow) * 4, ...recipients]. flags: withdraw=1, enforce list=2.
    function charge(
        uint256[] calldata policy,
        uint256[6] memory used,
        uint256 token,
        uint256 amount,
        uint256 recipient,
        bool withdrawal
    ) internal view returns (uint256 deadline) {
        require(policy.length >= 18 && policy.length <= 118 && policy[0] != 0, "TY_POLICY");
        uint256 expiry = policy[1];
        uint256 period = policy[2];
        require(period != 0 && period <= type(uint64).max && expiry <= type(uint64).max, "TY_PERIOD");
        require(expiry == 0 || block.timestamp <= expiry, "TY_EXPIRED");
        require(policy[4] < 4 && policy[5] > 0 && policy[5] <= 4, "TY_POLICY");
        require(!withdrawal || policy[4] & 1 != 0, "TY_WITHDRAW");
        if (policy[4] & 2 != 0) {
            bool listed;
            for (uint256 i = 18; i < policy.length; ++i) {
                if (recipient == policy[i]) listed = true;
            }
            require(listed, "TY_RECIPIENT");
        }
        uint256 epoch = block.timestamp / period;
        deadline = (epoch + 1) * period - 1;
        if (expiry != 0 && expiry < deadline) deadline = expiry;
        if (used[0] != epoch) {
            used[0] = epoch;
            for (uint256 i = 1; i < 6; ++i) used[i] = 0;
        }
        ++used[1];
        require(policy[3] == 0 || used[1] <= policy[3], "TY_COUNT");
        require(amount > 0 && amount <= type(uint128).max, "TY_AMOUNT");
        for (uint256 j; j < policy[5]; ++j) {
            uint256 at = 6 + 3 * j;
            if (token != policy[at]) continue;
            uint256 single = policy[at + 1];
            uint256 total = policy[at + 2];
            require(single == 0 || amount <= single, "TY_PER_TX");
            used[2 + j] += amount;
            require(used[2 + j] <= MASK && (total == 0 || used[2 + j] <= total), "TY_WINDOW");
            return deadline;
        }
        revert("TY_TOKEN");
    }

    /// Each output uses a fresh salt bound to the secret call, sequence and
    /// proving timestamp. Competing proofs must not reuse a counter mask.
    function mask(uint256 key, uint256 salt, uint256 index) internal view returns (uint256) {
        return uint256(keccak256(abi.encode(DOMAIN, block.chainid, address(this), key, salt, index))) & MASK;
    }
}
