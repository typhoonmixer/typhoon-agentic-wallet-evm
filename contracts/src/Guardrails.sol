// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// Payment path for the Cairo policy layout. The private envelope prefixes one
/// random blinding word to the Cairo words. Never interpret legacy seconds as blocks.
library Guardrails {
    uint256 internal constant MASK = type(uint248).max;
    uint256 internal constant HEADER = 16;
    uint256 internal constant DOMAIN = 0x545950484f4f4e; // 'TYPHOON'

    struct State {
        uint256 salt;
        // last_block, count, four (asset, spent) pairs, unruled USD spend.
        uint256[11] counters;
    }

    function validAddress(uint256 a) private pure returns (bool) {
        return a != 0 && a <= type(uint160).max;
    }

    function validate(uint256[] calldata p) internal pure returns (uint256 tradingAt) {
        require(p.length >= 34, "TY_GUARDRAILS_BAD_LEN");
        require(p[0] >= 5 && p[0] <= 7, "TY_GUARDRAILS_BAD_VERSION");
        require(
            p[1] <= type(uint64).max && p[2] != 0 && p[2] <= type(uint64).max && p[3] <= type(uint32).max && p[4] < 4
                && p[5] <= 4,
            "TY_GUARDRAILS_MALFORMED"
        );
        for (uint256 i; i < 4; ++i) {
            uint256 j = 6 + 3 * i;
            if (i >= p[5]) {
                require((p[j] | p[j + 1] | p[j + 2]) == 0, "TY_GUARDRAILS_MALFORMED");
                continue;
            }
            require(
                validAddress(p[j]) && p[j + 1] <= p[j + 2] && p[j + 2] <= type(uint128).max, "TY_GUARDRAILS_MALFORMED"
            );
            for (uint256 k = 6; k < j; k += 3) require(p[k] != p[j], "TY_GUARDRAILS_MALFORMED");
        }
        require(p[18] <= 12 && p[33] <= 100, "TY_GUARDRAILS_MALFORMED");
        for (uint256 i; i < 12; ++i) {
            require(i < p[18] ? validAddress(p[19 + i]) : p[19 + i] == 0, "TY_GUARDRAILS_MALFORMED");
        }
        require((p[31] == 0) == (p[32] == 0) && p[31] <= p[32] && p[32] <= type(uint128).max, "TY_GUARDRAILS_MALFORMED");
        uint256 services = 34 + 2 * p[33];
        require(p[0] == 5 ? p.length == services : p.length > services, "TY_GUARDRAILS_BAD_LEN");
        for (uint256 i = 34; i < services; i += 2) {
            require(validAddress(p[i]) && p[i + 1] <= type(uint128).max, "TY_GUARDRAILS_MALFORMED");
        }
        if (p[0] == 5) return services;
        require(p[services] <= 8, "TY_GUARDRAILS_MALFORMED");
        tradingAt = services + 1 + p[services] * 4;
        require(p[0] == 6 ? p.length == tradingAt : p.length >= tradingAt + 32, "TY_GUARDRAILS_BAD_LEN");
        for (uint256 j = services + 1; j < tradingAt; j += 4) {
            require(
                p[j] != 0 && p[j] <= type(uint32).max && validAddress(p[j + 1]) && p[j + 2] != 0
                    && p[j + 2] <= type(uint128).max && p[j + 3] <= p[j + 2],
                "TY_GUARDRAILS_MALFORMED"
            );
            for (uint256 k = services + 1; k < j; k += 4) {
                require(p[k] != p[j] && p[k + 1] != p[j + 1], "TY_GUARDRAILS_MALFORMED");
            }
        }
        if (p[0] == 7) {
            uint256 n = p[tradingAt + 31];
            require(n <= 12 && p.length == tradingAt + 32 + n, "TY_GUARDRAILS_BAD_LEN");
        }
    }

    function recipientLimit(uint256[] calldata p, uint256 recipient) internal pure returns (uint256 cap) {
        if ((p[4] & 2) == 0) return 0;
        bool listed;
        for (uint256 i = 34; i < 34 + 2 * p[33]; i += 2) {
            if (p[i] != recipient) continue;
            listed = true;
            uint256 limit = p[i + 1];
            if (limit != 0 && (cap == 0 || limit < cap)) cap = limit;
        }
        require(listed, "TY_RECIPIENT");
    }

    // Retain removed asset totals while slots remain. Rule order must never
    // reassign a balance or grant a refund within a window.
    function carry(uint256[] calldata p, uint256[11] memory used, uint256 height) internal pure {
        uint256[8] memory old;
        if (used[0] < height - height % p[2]) {
            used[1] = 0;
            used[10] = 0;
        } else {
            for (uint256 i; i < 8; i++) old[i] = used[2 + i];
        }
        used[0] = height;
        require(used[1] < type(uint32).max && (p[3] == 0 || used[1] < p[3]), "TY_COUNT");
        used[1]++;
        for (uint256 i; i < 8; i++) used[2 + i] = 0;
        uint256 slot = 2;
        for (uint256 i; i < p[5]; i++) {
            uint256 token = p[6 + 3 * i];
            used[slot] = token;
            for (uint256 j; j < 8; j += 2) {
                if (old[j] == token) {
                    used[slot + 1] = old[j + 1];
                    old[j + 1] = 0;
                    break;
                }
            }
            slot += 2;
        }
        for (uint256 j; j < 8 && slot < 10; j += 2) {
            if (old[j + 1] == 0) continue;
            used[slot] = old[j];
            used[slot + 1] = old[j + 1];
            slot += 2;
        }
    }

    // Priced amounts are only supplied by a trusted in-proof price reader.
    // A missing price is distinct from zero and cannot be supplied in calldata.
    function chargeValue(uint256[] calldata p, uint256[11] memory used, uint256 token, uint256 amount, uint256 usd)
        internal
        pure
    {
        require(amount > 0 && amount <= type(uint128).max, "TY_AMOUNT");
        for (uint256 i; i < p[5]; i++) {
            uint256 j = 6 + 3 * i;
            if (token != p[j]) continue;
            require(amount <= p[j + 1], "TY_PER_TX");
            uint256 total = used[3 + 2 * i] + amount;
            require(total <= type(uint128).max, "TY_AMOUNT_OVERFLOW");
            require(total <= p[j + 2], "TY_WINDOW");
            used[3 + 2 * i] = total;
            return;
        }
        require(p[32] != 0, "TY_TOKEN");
        require(usd > 0, "TY_TOKEN_NOT_PRICED");
        require(usd <= p[31], "TY_USDC_MAX_PER_TX");
        used[10] += usd;
        require(used[10] <= p[32], "TY_USDC_MAX_PER_WINDOW");
    }

    function charge(
        uint256[] calldata p,
        uint256[11] memory used,
        uint256 token,
        uint256 amount,
        uint256 recipient,
        bool withdrawal,
        uint256 height
    ) internal pure returns (uint256 deadline) {
        validate(p);
        // A v7 policy must also pass the trading state transition, including
        // exit-first locks, even for a plain payment. Never silently downgrade.
        require(p[0] != 7, "TY_TRADING_ENGINE_REQUIRED");
        require(p[1] == 0 || height <= p[1], "TY_EXPIRED");
        require(!withdrawal || p[4] & 1 != 0, "TY_WITHDRAW");
        require(recipientLimit(p, recipient) == 0, "TY_TOKEN_NOT_PRICED");
        carry(p, used, height);
        chargeValue(p, used, token, amount, 0);
        deadline = height - height % p[2] + p[2] - 1;
        if (p[1] != 0 && p[1] < deadline) deadline = p[1];
    }

    /// The mask of counter `index` of `vault`'s record: only the viewing key reads it, and each
    /// write's fresh salt gives fresh masks.
    function mask(uint256 key, address vault, uint256 salt, uint256 index) internal view returns (uint256) {
        return uint256(keccak256(abi.encode(DOMAIN, block.chainid, vault, key, salt, index))) & MASK;
    }
}
