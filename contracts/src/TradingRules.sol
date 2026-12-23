// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// Pure policy and market decisions from trading.cairo. r[0..31] is the
/// Cairo fixed part, followed by up to twelve unique EVM token addresses.
/// This library does not authorize a swap or accept a fill.
library TradingRules {
    uint256 constant BPS = 10000;
    uint256 constant DAY = 86400;
    uint256 constant Q128 = 1 << 128;
    string constant BAD = "TY_GUARDRAILS_MALFORMED";

    struct Mark {
        uint256 mark;
        uint256 value;
        uint256 hourAgo;
        uint256 dailyRange;
        uint128 depth;
        bool fullDay;
        bool hasDepth;
    }

    struct Position {
        uint256 entry;
        uint256 peak;
        uint256 stop;
        uint64 openedAt;
        uint128 depth;
    }

    function validate(uint256[] memory r) internal pure {
        require(r.length >= 32 && r[31] <= 12 && r.length == 32 + r[31], BAD);
        require(r[0] <= 63 && r[1] <= 2592000 && r[6] != 0 && r[8] > 0 && r[8] <= 8 && r[9] > 0 && r[9] <= 1000, BAD);
        require(r[4] <= BPS && r[5] <= BPS && r[7] <= BPS && r[11] <= BPS && r[12] < DAY, BAD);
        require(r[16] < BPS && r[20] < BPS && r[24] < BPS && r[30] < BPS && r[21] <= 1000, BAD);
        require(r[5] == 0 || r[20] != 0 || r[21] != 0, BAD);
        require(
            (r[13] == 0 || r[14] > 0) && (r[23] == 0 || r[24] > 0) && (r[26] == 0 || r[25] > 0)
                && ((r[27] == 0) == (r[28] == 0)),
            BAD
        );
        for (uint256 i = 2; i <= 30; i++) {
            if (i == 2 || i == 3 || i == 6 || i == 10 || i == 19) require(r[i] <= type(uint128).max, BAD);
            else if (i == 17) require(r[i] <= type(uint64).max, BAD);
            else if (i == 14 || i == 15 || i == 25 || i == 27 || i == 29) require(r[i] <= 315360000, BAD);
            else require(r[i] <= type(uint32).max, BAD);
        }
        for (uint256 i = 32; i < r.length; i++) {
            require(r[i] != 0 && r[i] <= type(uint160).max, BAD);
            for (uint256 j = 32; j < i; j++) require(r[j] != r[i], BAD);
        }
    }

    function contains(uint256[] memory r, uint256 token) private pure returns (bool) {
        for (uint256 i = 32; i < r.length; i++) if (r[i] == token) return true;
        return false;
    }

    function mayBuy(uint256[] memory r, uint256 token) internal pure returns (bool) {
        return contains(r, token) != ((r[0] & 1) != 0);
    }

    function lesser(uint256 a, uint256 b) private pure returns (uint256) {
        return a < b ? a : b;
    }

    function larger(uint256 a, uint256 b) private pure returns (uint256) {
        return a > b ? a : b;
    }

    function cap(uint256 a, uint256 b) private pure returns (uint256) {
        return a == 0 ? b : b == 0 ? a : lesser(a, b);
    }

    /// Apply stricter edits immediately. A looser policy, restart or change of
    /// day boundary waits for the original delay, including trading disablement.
    function effective(uint256[] memory a, uint256[] memory b, uint64 savedAt, uint64 nowAt)
        internal
        pure
        returns (uint256[] memory r)
    {
        if (a.length > 0) validate(a);
        if (b.length > 0) validate(b);
        if (a.length == 0 || nowAt >= uint256(savedAt) + a[1]) return b;
        if (b.length == 0) return a;
        uint256[12] memory tokens;
        uint256 n;
        bool denyA = (a[0] & 1) != 0;
        bool denyB = (b[0] & 1) != 0;
        bool deny = denyA && denyB;
        if (deny) {
            for (uint256 i = 32; i < a.length; i++) tokens[n++] = a[i];
            for (uint256 i = 32; i < b.length; i++) {
                if (!contains(a, b[i])) {
                    if (n == 12) {
                        n = 0;
                        deny = false;
                        break;
                    }
                    tokens[n++] = b[i];
                }
            }
        } else {
            uint256[] memory list = denyA ? b : a;
            uint256[] memory filter = denyA ? a : b;
            for (uint256 i = 32; i < list.length; i++) if (mayBuy(filter, list[i])) tokens[n++] = list[i];
        }
        r = new uint256[](32 + n);
        r[0] = ((a[0] | b[0]) & 50) | ((a[0] & b[0]) & 12) | (deny ? 1 : 0);
        for (uint256 i = 1; i < 31; i++) r[i] = cap(a[i], b[i]);
        r[1] = larger(a[1], b[1]);
        r[2] = lesser(a[2], b[2]);
        r[12] = a[12];
        r[17] = a[17];
        r[15] = larger(a[15], b[15]);
        r[19] = larger(a[19], b[19]);
        r[14] = a[13] == 0 ? b[14] : b[13] == 0 ? a[14] : larger(a[14], b[14]);
        r[23] = a[24] == 0 ? b[23] : b[24] == 0 ? a[23] : lesser(a[23], b[23]);
        r[26] = a[25] == 0 ? b[26] : b[25] == 0 ? a[26] : larger(a[26], b[26]);
        r[28] = a[27] == 0 ? b[28] : b[27] == 0 ? a[28] : larger(a[28], b[28]);
        r[31] = n;
        for (uint256 i; i < n; i++) r[32 + i] = tokens[i];
    }

    // Compare products with their full 512 bits, including 128.128 market prices.
    function product(uint256 a, uint256 b) private pure returns (uint256 hi, uint256 lo) {
        assembly ("memory-safe") {
            let mm := mulmod(a, b, not(0))
            lo := mul(a, b)
            hi := sub(sub(mm, lo), lt(mm, lo))
        }
    }

    function ge(uint256 a, uint256 b, uint256 c, uint256 d) internal pure returns (bool) {
        (uint256 ah, uint256 al) = product(a, b);
        (uint256 bh, uint256 bl) = product(c, d);
        return ah == bh ? al >= bl : ah > bh;
    }

    function usd(uint128 amount, uint256 price, uint8 decimals, bool up) internal pure returns (uint128) {
        require(decimals <= 36, "TY_BAD_PRICE_CONFIG");
        (uint256 hi, uint256 lo) = product(amount, price);
        uint256 units = (hi << 128) | (lo >> 128);
        if (up && uint128(lo) != 0) units++;
        if (decimals >= 6) {
            uint256 scale = 10 ** uint256(decimals - 6);
            units = units / scale + (up && units % scale != 0 ? 1 : 0);
        } else {
            units *= 10 ** uint256(6 - decimals);
        }
        require(units <= type(uint128).max, "TY_AMOUNT_OVERFLOW");
        return uint128(units);
    }

    function fraction(uint256 x, uint256 n, uint256 d) private pure returns (uint256) {
        return (x / d) * n + (x % d) * n / d;
    }

    function initialStop(uint256[] memory r, Mark memory m) internal pure returns (uint256 stop) {
        if (r[20] != 0) stop = fraction(m.mark, BPS - r[20], BPS);
        if (r[21] != 0) {
            require(m.fullDay, "TY_PRICE_STALE");
            uint256 drop = fraction(m.dailyRange, r[21], 10);
            if (drop < m.mark) stop = larger(stop, m.mark - drop);
        }
    }

    function raisedStop(uint256[] memory r, Position memory p) internal pure returns (uint256 stop) {
        stop = p.stop;
        if (r[22] != 0 && ge(p.peak, BPS, p.entry, BPS + r[22])) stop = larger(stop, p.entry);
        if (r[24] != 0 && ge(p.peak, BPS, p.entry, BPS + r[23])) {
            stop = larger(stop, fraction(p.peak, BPS - r[24], BPS));
        }
    }

    function hit(uint256[] memory r, Position memory p, Mark memory m, uint64 time) internal pure returns (bool) {
        uint256 held = time - p.openedAt;
        uint256 stop = raisedStop(r, p);
        if (stop != 0 && m.mark <= stop) return true;
        if (r[25] != 0 && held >= r[25] && !ge(m.mark, BPS, p.entry, BPS + r[26])) return true;
        uint256 moved = m.mark > p.entry ? m.mark - p.entry : p.entry - m.mark;
        if (r[27] != 0 && held >= r[27] && !ge(moved, BPS, p.entry, r[28])) return true;
        if (r[29] != 0 && held >= r[29]) return true;
        return r[30] != 0 && m.hasDepth && p.depth != 0 && m.depth <= fraction(p.depth, BPS - r[30], BPS);
    }

    function checkMarket(uint256[] memory r, Mark memory m, address token, uint128 amount, uint128 minOut, bool buy)
        internal
        pure
    {
        require(m.mark != 0 && m.value != 0, "TY_PRICE_STALE");
        if (buy) {
            require(mayBuy(r, uint160(token)), "TY_TOKEN_NOT_TRADABLE");
            if (r[18] != 0) {
                require(m.hourAgo != 0, "TY_PRICE_STALE");
                require(ge(m.hourAgo, BPS + r[18], m.mark, BPS), "TY_LATE_ENTRY");
            }
            if (r[19] != 0) require(m.hasDepth && m.depth >= r[19], "TY_LOW_LIQUIDITY");
            if (r[30] != 0) require(m.hasDepth && m.depth != 0, "TY_LOW_LIQUIDITY");
        }
        require(
            ge(minOut * BPS, buy ? lesser(m.mark, m.value) : Q128, amount * (BPS - r[9]), buy ? Q128 : m.mark),
            "TY_MIN_OUT_TOO_LOW"
        );
    }

    enum Approval {
        None,
        DailyLoss,
        LossStreak,
        Reentry,
        Manual
    }

    // Built from the previous authenticated portfolio and the kept prices.
    // None of these values may be taken on trust from the agent.
    struct BuyState {
        int128 equity;
        int128 highWater;
        int128 openingEquity;
        int128 dayPnl;
        uint128 openLoss;
        uint128 currentCost;
        uint128 currentQty;
        uint128 totalCost;
        uint128 fee;
        uint64 pausedUntil;
        uint64 reenterAt;
        uint8 count;
        bool exitFirst;
        bool drawdownStopped;
    }

    struct Buy {
        address token;
        uint128 input;
        uint128 minOut;
        uint64 time;
        uint8 decimals;
    }

    function positive(int128 amount) private pure returns (uint256) {
        return amount > 0 ? uint128(amount) : 0;
    }

    function checkBuy(uint256[] memory r, Mark memory m, BuyState memory book, Buy memory buy)
        internal
        pure
        returns (Approval)
    {
        validate(r);
        require(!book.exitFirst, "TY_STOP_HIT");
        checkMarket(r, m, buy.token, buy.input, buy.minOut, true);
        uint128 cost = usd(buy.input, Q128, buy.decimals, true);
        uint128 value = usd(buy.minOut, lesser(m.mark, m.value), buy.decimals, false);
        uint256 worst = cost > value ? cost - value : 0;
        if (book.currentQty > 0) {
            require(
                (r[0] & 16) == 0 && usd(book.currentQty, m.mark, buy.decimals, false) >= book.currentCost,
                "TY_AVERAGING_DOWN"
            );
        } else {
            require(book.count < r[8], "TY_MAX_POSITIONS");
        }
        uint256 equity = positive(book.equity);
        uint128 exposure = book.totalCost + cost;
        require(exposure <= r[6] && (r[7] == 0 || equity * r[7] >= exposure * BPS), "TY_MAX_EXPOSURE");
        uint256 stop = initialStop(r, m);
        uint128 positionCost = book.currentCost + cost;
        uint256 base = (r[0] & 8) != 0 ? equity : lesser(equity, r[6]);
        require(r[3] == 0 || positionCost <= r[3], "TY_POSITION_TOO_LARGE");
        require(r[4] == 0 || base * r[4] >= positionCost * BPS, "TY_POSITION_TOO_LARGE");
        require(r[5] == 0 || ge(base * r[5], m.mark, positionCost * BPS, m.mark - stop), "TY_POSITION_TOO_LARGE");
        require(!book.drawdownStopped, "TY_DRAWDOWN_STOP");
        int256 worstAndFees = int256(worst + book.fee);
        if (r[16] != 0) {
            uint256 floor = positive(book.highWater) * (BPS - r[16]) / BPS;
            require(int256(book.equity) - worstAndFees > int256(floor), "TY_DRAWDOWN_STOP");
        }
        uint256 lossCap = r[10];
        if (r[11] != 0) {
            uint256 share = positive(book.openingEquity) * r[11] / BPS;
            lossCap = r[10] == 0 ? share : lesser(r[10], share);
        }
        if (
            (r[10] != 0 || r[11] != 0)
                && int256(book.dayPnl) - int256(uint256(book.openLoss)) - worstAndFees < -int256(lossCap)
        ) return Approval.DailyLoss;
        if (buy.time < book.pausedUntil) return Approval.LossStreak;
        if (buy.time < book.reenterAt) return Approval.Reentry;
        if ((r[0] & 4) == 0 || cost > r[2]) return Approval.Manual;
        return Approval.None;
    }
}
