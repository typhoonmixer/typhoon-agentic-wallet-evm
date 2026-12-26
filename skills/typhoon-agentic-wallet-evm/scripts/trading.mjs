// The owner's trading rules and where the agent stands under them: the arithmetic of the contracts
// (EVM-next/contracts/src/TradingRules.sol, TradingBook.sol), which enforce them inside the proof of
// every transaction. Here they only tell the agent its limits: nothing computed here lets a trade
// through. The same rules as the Starknet skill's (scripts/trading.js); on BNB a record keeps prices
// to 48 significant bits (guardrails.mjs).
export const MAX_TRADING_TOKENS = 12;
export const MAX_POSITIONS = 8;
export const MAX_COOLDOWNS = 8;
/** The widest slippage an owner may allow: 10%. */
export const MAX_SLIPPAGE_BPS = 1_000;
/** The longest cool-off: 30 days. */
export const MAX_COOL_OFF = 2592000n;
/** The longest other duration: 10 years. */
export const MAX_DURATION = 315360000n;
export const BPS = 10_000;
export const HOUR = 3600n;
export const DAY = 86400n;
/** The mark's averaging period (2 minutes), the hours of history kept, the trade deadline. */
export const MARK_PERIOD = 120n;
export const HISTORY_HOURS = 24n;
export const TRADE_DEADLINE = 300n;
/** The oldest market a trading transaction accepts: 5 minutes. */
export const MAX_MARKET_AGE = 300n;
export const FLAG_BLOCK_LIST = 1n;
export const FLAG_NO_WITHDRAWALS = 2n;
export const FLAG_AUTO = 4n;
export const FLAG_WINS_GROW = 8n;
export const FLAG_NO_ADDS = 16n;
export const FLAG_REENTRY_SAME_DAY = 32n;
const ALL_FLAGS = 63n;
export const RULES_FIXED_LEN = 32;
export const PENDING_NONE = 0;
export const PENDING_BUY = 1;
export const PENDING_SELL = 2;
const U32_MAX = 2n ** 32n - 1n;
const U64_MAX = 2n ** 64n - 1n;
const U88_MAX = 2n ** 88n - 1n;
const ADDRESS_BOUND = 2n ** 160n;
const ONE_X128 = 1n << 128n;
function malformed(detail) {
    return new Error(`TY_GUARDRAILS_MALFORMED: ${detail}`);
}
function check(condition, detail) {
    if (!condition)
        throw malformed(detail);
}
/** The rules the owner may save (`assert_rules_well_formed`). */
export function assertTradingRulesWellFormed(r) {
    const u32 = (x) => Number.isInteger(x) && x >= 0 && BigInt(x) <= U32_MAX;
    const u64 = (x) => x >= 0n && x <= U64_MAX;
    const usd = (x) => x >= 0n && x <= U88_MAX;
    for (const [name, v] of [
        ["sizeBps", r.sizeBps], ["riskBps", r.riskBps], ["exposureBps", r.exposureBps], ["maxPositions", r.maxPositions],
        ["slippageBps", r.slippageBps], ["dayLossBps", r.dayLossBps], ["dayStartSecs", r.dayStartSecs],
        ["streakLosses", r.streakLosses], ["drawdownBps", r.drawdownBps], ["lateBps", r.lateBps], ["stopBps", r.stopBps],
        ["stopRangeTenths", r.stopRangeTenths], ["breakevenBps", r.breakevenBps], ["trailStartBps", r.trailStartBps],
        ["trailBps", r.trailBps], ["timeStopGainBps", r.timeStopGainBps], ["flatBandBps", r.flatBandBps], ["drainBps", r.drainBps],
    ])
        check(u32(v), name);
    for (const [name, v] of [
        ["coolOffSecs", r.coolOffSecs], ["streakPauseSecs", r.streakPauseSecs], ["reentrySecs", r.reentrySecs],
        ["restart", r.restart], ["timeStopSecs", r.timeStopSecs], ["flatSecs", r.flatSecs], ["maxHoldSecs", r.maxHoldSecs],
    ])
        check(u64(v), name);
    for (const [name, v] of [
        ["autoMaxUsd", r.autoMaxUsd], ["sizeUsd", r.sizeUsd], ["bankUsd", r.bankUsd], ["dayLossUsd", r.dayLossUsd],
        ["minLiquidityUsd", r.minLiquidityUsd],
    ])
        check(usd(v), name);
    check(r.bankUsd !== 0n, "a trading bank is needed");
    check(r.maxPositions >= 1 && r.maxPositions <= MAX_POSITIONS, "1 to 8 positions");
    check(r.slippageBps >= 1 && r.slippageBps <= MAX_SLIPPAGE_BPS, "slippage between 0.01% and 10%");
    check(r.coolOffSecs <= MAX_COOL_OFF, "a cool-off of 30 days at most");
    check(BigInt(r.dayStartSecs) < DAY, "the day starts within 24 hours of midnight");
    check(r.sizeBps <= BPS && r.riskBps <= BPS && r.exposureBps <= BPS, "a share over 100%");
    check(r.dayLossBps <= BPS && r.drawdownBps < BPS, "a loss share over 100%");
    check(r.stopBps < BPS && r.trailBps < BPS && r.drainBps < BPS, "a stop at 100%");
    check(r.stopRangeTenths <= 1_000, "stopRangeTenths");
    check(r.riskBps === 0 || r.stopBps !== 0 || r.stopRangeTenths !== 0, "risk sizing needs a stop at the buy");
    check(r.streakLosses === 0 || r.streakPauseSecs !== 0n, "a loss streak needs its pause");
    check(r.flatSecs === 0n || r.flatBandBps !== 0, "a flat stop needs its band");
    check(r.trailBps !== 0 || r.trailStartBps === 0, "a trailing start needs the trail");
    check(r.timeStopSecs !== 0n || r.timeStopGainBps === 0, "a time stop's gain needs its time");
    check(r.flatSecs !== 0n || r.flatBandBps === 0, "a flat band needs its time");
    check(r.streakPauseSecs <= MAX_DURATION && r.reentrySecs <= MAX_DURATION, "durations of 10 years at most");
    check(r.timeStopSecs <= MAX_DURATION && r.flatSecs <= MAX_DURATION && r.maxHoldSecs <= MAX_DURATION, "durations of 10 years at most");
    check(r.tokens.length <= MAX_TRADING_TOKENS, `at most ${MAX_TRADING_TOKENS} tokens`);
    const seen = new Set();
    for (const t of r.tokens) {
        check(t > 0n && t < ADDRESS_BOUND, "token");
        check(!seen.has(t), "a token listed twice");
        seen.add(t);
    }
}
const flag = (on, bit) => (on ? bit : 0n);
/** `encode_rules`: RULES_FIXED_LEN + tokens.length words. */
export function encodeTradingRules(r) {
    assertTradingRulesWellFormed(r);
    const flags = flag(r.blockList, FLAG_BLOCK_LIST) +
        flag(r.noWithdrawals, FLAG_NO_WITHDRAWALS) +
        flag(r.auto, FLAG_AUTO) +
        flag(r.winsGrow, FLAG_WINS_GROW) +
        flag(r.noAdds, FLAG_NO_ADDS) +
        flag(r.reentrySameDay, FLAG_REENTRY_SAME_DAY);
    const n = (x) => BigInt(x);
    return [
        flags, r.coolOffSecs, r.autoMaxUsd, r.sizeUsd, n(r.sizeBps), n(r.riskBps), r.bankUsd, n(r.exposureBps),
        n(r.maxPositions), n(r.slippageBps), r.dayLossUsd, n(r.dayLossBps), n(r.dayStartSecs), n(r.streakLosses),
        r.streakPauseSecs, r.reentrySecs, n(r.drawdownBps), r.restart, n(r.lateBps), r.minLiquidityUsd, n(r.stopBps),
        n(r.stopRangeTenths), n(r.breakevenBps), n(r.trailStartBps), n(r.trailBps), r.timeStopSecs, n(r.timeStopGainBps),
        r.flatSecs, n(r.flatBandBps), r.maxHoldSecs, n(r.drainBps), n(r.tokens.length), ...r.tokens,
    ];
}
/** `decode_rules`: the rules at the start of `words`, and how many words they took. */
export function decodeTradingRules(words) {
    check(words.length >= RULES_FIXED_LEN, "trading rules too short");
    const u32 = (i) => {
        check(words[i] <= U32_MAX, `rule ${i}`);
        return Number(words[i]);
    };
    const u64 = (i) => {
        check(words[i] <= U64_MAX, `rule ${i}`);
        return words[i];
    };
    const usd = (i) => {
        check(words[i] <= U88_MAX, `rule ${i}`);
        return words[i];
    };
    const flags = words[0];
    check(flags <= ALL_FLAGS, "flags");
    const nTokens = u32(31);
    check(nTokens <= MAX_TRADING_TOKENS, "n_tokens");
    check(words.length >= RULES_FIXED_LEN + nTokens, "tokens");
    const tokens = words.slice(RULES_FIXED_LEN, RULES_FIXED_LEN + nTokens);
    const rules = {
        blockList: (flags & FLAG_BLOCK_LIST) !== 0n,
        tokens,
        noWithdrawals: (flags & FLAG_NO_WITHDRAWALS) !== 0n,
        auto: (flags & FLAG_AUTO) !== 0n,
        autoMaxUsd: usd(2),
        coolOffSecs: u64(1),
        sizeUsd: usd(3),
        sizeBps: u32(4),
        riskBps: u32(5),
        winsGrow: (flags & FLAG_WINS_GROW) !== 0n,
        bankUsd: usd(6),
        exposureBps: u32(7),
        maxPositions: u32(8),
        noAdds: (flags & FLAG_NO_ADDS) !== 0n,
        slippageBps: u32(9),
        dayLossUsd: usd(10),
        dayLossBps: u32(11),
        dayStartSecs: u32(12),
        streakLosses: u32(13),
        streakPauseSecs: u64(14),
        reentrySecs: u64(15),
        reentrySameDay: (flags & FLAG_REENTRY_SAME_DAY) !== 0n,
        drawdownBps: u32(16),
        restart: u64(17),
        lateBps: u32(18),
        minLiquidityUsd: usd(19),
        stopBps: u32(20),
        stopRangeTenths: u32(21),
        breakevenBps: u32(22),
        trailStartBps: u32(23),
        trailBps: u32(24),
        timeStopSecs: u64(25),
        timeStopGainBps: u32(26),
        flatSecs: u64(27),
        flatBandBps: u32(28),
        maxHoldSecs: u64(29),
        drainBps: u32(30),
    };
    assertTradingRulesWellFormed(rules);
    return { rules, used: RULES_FIXED_LEN + nTokens };
}
// ── The cool-off (4)
const minNonZero = (a, b) => (a === 0 || a === 0n ? b : b === 0 || b === 0n || a < b ? a : b);
const min = (a, b) => (a < b ? a : b);
const max = (a, b) => (a > b ? a : b);
function tighterTokens(a, b) {
    if (!a.blockList && !b.blockList)
        return { blockList: false, tokens: a.tokens.filter((t) => b.tokens.includes(t)) };
    if (a.blockList && b.blockList) {
        const union = [...a.tokens, ...b.tokens.filter((t) => !a.tokens.includes(t))];
        return union.length > MAX_TRADING_TOKENS ? { blockList: false, tokens: [] } : { blockList: true, tokens: union };
    }
    if (!a.blockList)
        return { blockList: false, tokens: a.tokens.filter((t) => !b.tokens.includes(t)) };
    return { blockList: false, tokens: b.tokens.filter((t) => !a.tokens.includes(t)) };
}
function pair(a, b, pick) {
    if (a[0] === 0 || a[0] === 0n)
        return b;
    if (b[0] === 0 || b[0] === 0n)
        return a;
    return pick(a, b);
}
/** Every rule of `a` and `b` at its tighter setting (`tighter`). */
export function tighterRules(a, b) {
    const [trailBps, trailStartBps] = pair([a.trailBps, a.trailStartBps], [b.trailBps, b.trailStartBps], (x, y) => [min(x[0], y[0]), min(x[1], y[1])]);
    const [timeStopSecs, timeStopGainBps] = pair([a.timeStopSecs, a.timeStopGainBps], [b.timeStopSecs, b.timeStopGainBps], (x, y) => [min(x[0], y[0]), max(x[1], y[1])]);
    const [flatSecs, flatBandBps] = pair([a.flatSecs, a.flatBandBps], [b.flatSecs, b.flatBandBps], (x, y) => [min(x[0], y[0]), max(x[1], y[1])]);
    const [streakLosses, streakPauseSecs] = pair([a.streakLosses, a.streakPauseSecs], [b.streakLosses, b.streakPauseSecs], (x, y) => [min(x[0], y[0]), max(x[1], y[1])]);
    return {
        ...tighterTokens(a, b),
        noWithdrawals: a.noWithdrawals || b.noWithdrawals,
        auto: a.auto && b.auto,
        autoMaxUsd: min(a.autoMaxUsd, b.autoMaxUsd),
        coolOffSecs: max(a.coolOffSecs, b.coolOffSecs),
        sizeUsd: minNonZero(a.sizeUsd, b.sizeUsd),
        sizeBps: minNonZero(a.sizeBps, b.sizeBps),
        riskBps: minNonZero(a.riskBps, b.riskBps),
        winsGrow: a.winsGrow && b.winsGrow,
        bankUsd: min(a.bankUsd, b.bankUsd),
        exposureBps: minNonZero(a.exposureBps, b.exposureBps),
        maxPositions: min(a.maxPositions, b.maxPositions),
        noAdds: a.noAdds || b.noAdds,
        slippageBps: min(a.slippageBps, b.slippageBps),
        dayLossUsd: minNonZero(a.dayLossUsd, b.dayLossUsd),
        dayLossBps: minNonZero(a.dayLossBps, b.dayLossBps),
        dayStartSecs: a.dayStartSecs,
        streakLosses,
        streakPauseSecs,
        reentrySecs: max(a.reentrySecs, b.reentrySecs),
        reentrySameDay: a.reentrySameDay || b.reentrySameDay,
        drawdownBps: minNonZero(a.drawdownBps, b.drawdownBps),
        restart: a.restart,
        lateBps: minNonZero(a.lateBps, b.lateBps),
        minLiquidityUsd: max(a.minLiquidityUsd, b.minLiquidityUsd),
        stopBps: minNonZero(a.stopBps, b.stopBps),
        stopRangeTenths: minNonZero(a.stopRangeTenths, b.stopRangeTenths),
        breakevenBps: minNonZero(a.breakevenBps, b.breakevenBps),
        trailStartBps,
        trailBps,
        timeStopSecs,
        timeStopGainBps,
        flatSecs,
        flatBandBps,
        maxHoldSecs: minNonZero(a.maxHoldSecs, b.maxHoldSecs),
        drainBps: minNonZero(a.drainBps, b.drainBps),
    };
}
/** The rules in force at `now` (`effective_rules`): a looser save applies once the cool-off has passed. */
export function effectiveRules(inForce, latest, savedAt, now) {
    if (!inForce)
        return latest;
    if (now >= savedAt + inForce.coolOffSecs)
        return latest;
    return latest ? tighterRules(inForce, latest) : inForce;
}
/** When the saved rules apply in full (undefined: already). */
export function fullyAppliesAt(inForce, savedAt, now) {
    if (!inForce)
        return undefined;
    const at = savedAt + inForce.coolOffSecs;
    return now >= at ? undefined : at;
}
// ── Where the agent stands (for the owner's Trading screen)
/** The owner's day `now` falls in, and when the next one starts. */
export const ownerDay = (now, dayStartSecs) => (now - BigInt(dayStartSecs)) / DAY;
export const nextDayStart = (t, dayStartSecs) => (ownerDay(t, dayStartSecs) + 1n) * DAY + BigInt(dayStartSecs);
/** The USD value (6 decimals) of `amount` base units at `priceX128` (USDC base units per base unit), rounded down. */
export function usdDown(amount, priceX128, usdcDecimals) {
    const units = (priceX128 * amount) / ONE_X128;
    return usdcDecimals >= 6 ? units / 10n ** BigInt(usdcDecimals - 6) : units * 10n ** BigInt(6 - usdcDecimals);
}
function stopHitOf(r, p, mark, market, now) {
    const held = now - p.openedAt;
    const b = BigInt(BPS);
    if (p.stopX128 !== 0n && mark <= p.stopX128)
        return "stop";
    if (r.timeStopSecs !== 0n && held >= r.timeStopSecs && mark * b < p.entryX128 * (b + BigInt(r.timeStopGainBps)))
        return "time";
    if (r.flatSecs !== 0n && held >= r.flatSecs) {
        const moved = mark >= p.entryX128 ? mark - p.entryX128 : p.entryX128 - mark;
        if (moved * b < p.entryX128 * BigInt(r.flatBandBps))
            return "flat";
    }
    if (r.maxHoldSecs !== 0n && held >= r.maxHoldSecs)
        return "max-hold";
    if (r.drainBps !== 0 && market?.hasDepth && p.depthUsd !== 0n && market.depthUsd !== undefined) {
        if (market.depthUsd <= (p.depthUsd * BigInt(BPS - r.drainBps)) / b)
            return "drain";
    }
    return undefined;
}
/** A cooldown for `token` until `until` (the later one stands); past `MAX_COOLDOWNS`, the soonest ends as a pause (`add_cooldown`). */
function addCooldown(cooldowns, pausedUntil, token, until) {
    let found = false;
    let out = cooldowns.map((c) => {
        if (c.token !== token)
            return c;
        found = true;
        return { token, until: max(c.until, until) };
    });
    if (!found)
        out = [...out, { token, until }];
    if (out.length > MAX_COOLDOWNS) {
        let first = 0;
        for (let i = 1; i < out.length; i++)
            if (out[i].until < out[first].until)
                first = i;
        pausedUntil = max(pausedUntil, out[first].until);
        out = out.filter((_, k) => k !== first);
    }
    return { cooldowns: out, pausedUntil };
}
/**
 * The record's last trade booked at its real fill, as the next transaction's derive does before
 * anything else (`settle_pending`). A buy, booked at its minimum, gets what the fill brought above
 * it. A sale, booked at its worst, gets its result corrected up to what it really brought; a losing
 * one counts in the streak (and its pause) and starts its token's re-entry cooldown. `fill` is the
 * registry's `record` for its slot, `rules` the rules in force.
 */
export function settlePending(record, rules, fill, usdcDecimals) {
    const pending = record.pending;
    const next = { ...record, pending: { kind: PENDING_NONE, token: 0n, amount: 0n, tracked: 0n, booked: 0n, cost: 0n } };
    if (pending.kind === PENDING_BUY) {
        const extra = fill > pending.amount ? fill - pending.amount : 0n;
        next.positions = record.positions.map((p) => (p.token === pending.token ? { ...p, qty: p.qty + extra } : p));
    }
    else if (pending.kind === PENDING_SELL && pending.tracked !== 0n) {
        const proceeds = (fill * pending.tracked) / pending.amount;
        const proceedsUsd = usdDown(proceeds, ONE_X128, usdcDecimals);
        if (proceedsUsd > pending.booked) {
            next.realized += proceedsUsd - pending.booked;
            next.dayPnl += proceedsUsd - pending.booked;
        }
        const soldAt = record.lastAt;
        if (proceedsUsd < pending.cost) {
            // A losing sale.
            next.streak += 1;
            if (rules.streakLosses !== 0 && next.streak >= rules.streakLosses) {
                next.pausedUntil = max(next.pausedUntil, soldAt + rules.streakPauseSecs);
                next.streak = 0;
            }
            let until = 0n;
            if (rules.reentrySecs !== 0n)
                until = soldAt + rules.reentrySecs;
            if (rules.reentrySameDay)
                until = max(until, nextDayStart(soldAt, rules.dayStartSecs));
            if (until !== 0n) {
                const added = addCooldown(next.cooldowns, next.pausedUntil, pending.token, until);
                next.cooldowns = added.cooldowns;
                next.pausedUntil = added.pausedUntil;
            }
        }
        else {
            next.streak = 0;
        }
    }
    return next;
}
/**
 * Where the agent stands at `now`: its last record, under the rules in force, at the marks known
 * (a position without a mark counts at its cost). What the next transaction will see, before its
 * own trade: the derive's checks stay the only ones that count. `fill` is the registry's
 * `record` for its slot (0 when the record has no pending trade): the record's
 * last trade is booked at it first, as the derive does.
 */
export function tradingView(record, rules, now, markets, usdcDecimals, fill) {
    // The last trade at its real fill (step 0 of `apply_trading`).
    if (record.pending.kind !== PENDING_NONE)
        record = settlePending(record, rules, fill, usdcDecimals);
    const bank = rules.bankUsd;
    // A bank the owner changed (step 1 of `apply_trading`): the equity's high and the day's start
    // move by the change, which is no gain or loss.
    const moved = bank - record.rules.bankUsd;
    if (moved !== 0n)
        record = { ...record, hwm: record.hwm + moved, dayStartEquity: record.dayStartEquity + moved };
    // The owner's restart (step 2 of `apply_trading`): positions written off at their marks, the
    // stops, the streak, the pause, the cooldowns and the day cleared.
    const restartPending = rules.restart > record.rules.restart;
    if (restartPending) {
        let writtenOff = 0n;
        for (const p of record.positions) {
            const market = markets.get(p.token);
            if (market)
                writtenOff += usdDown(p.qty, market.markX128, usdcDecimals) - p.cost;
        }
        const realized = record.realized + writtenOff;
        record = {
            ...record,
            realized,
            positions: [],
            cooldowns: [],
            streak: 0,
            pausedUntil: 0n,
            ddStopped: false,
            hwm: bank + realized,
            dayPnl: 0n,
            dayStartEquity: bank + realized,
        };
    }
    let openLoss = 0n;
    let locked = false;
    const positions = record.positions.map((p) => {
        const market = markets.get(p.token);
        if (!market)
            return { ...p };
        const valueUsd = usdDown(p.qty, market.markX128, usdcDecimals);
        if (valueUsd < p.cost)
            openLoss -= p.cost - valueUsd;
        // The stop as the next transaction tightens it from the peak.
        const peak = [market.markX128, market.highX128 ?? 0n].reduce(max, p.peakX128);
        let stop = p.stopX128;
        const b = BigInt(BPS);
        if (rules.breakevenBps !== 0 && peak * b >= p.entryX128 * (b + BigInt(rules.breakevenBps)) && p.entryX128 > stop)
            stop = p.entryX128;
        if (rules.trailBps !== 0 && peak * b >= p.entryX128 * (b + BigInt(rules.trailStartBps))) {
            const trail = (peak * BigInt(BPS - rules.trailBps)) / b;
            if (trail > stop)
                stop = trail;
        }
        const tightened = { ...p, peakX128: peak, stopX128: stop };
        const stopHit = stopHitOf(rules, tightened, market.markX128, market, now);
        if (stopHit)
            locked = true;
        return { ...tightened, valueUsd, openPnl: valueUsd - p.cost, stopHit };
    });
    const equity = bank + record.realized + openLoss;
    const today = ownerDay(now, rules.dayStartSecs);
    const newDay = today !== record.day;
    const dayPnl = newDay ? 0n : record.dayPnl;
    const dayStartEquity = newDay ? equity : record.dayStartEquity;
    const hwm = equity > record.hwm ? equity : record.hwm;
    let dayCap;
    if (rules.dayLossUsd !== 0n)
        dayCap = rules.dayLossUsd;
    if (rules.dayLossBps !== 0) {
        const share = ((dayStartEquity > 0n ? dayStartEquity : 0n) * BigInt(rules.dayLossBps)) / BigInt(BPS);
        dayCap = dayCap === undefined ? share : min(dayCap, share);
    }
    const dayResult = dayPnl + openLoss;
    const dayCapLeft = dayCap === undefined ? undefined : max(0n, dayCap + dayResult);
    const drawdownFloor = rules.drawdownBps === 0 ? undefined : hwm <= 0n ? 0n : (hwm * BigInt(BPS - rules.drawdownBps)) / BigInt(BPS);
    const ddStopped = record.ddStopped || (drawdownFloor !== undefined && equity <= drawdownFloor);
    const cooldowns = record.cooldowns.filter((c) => c.until > now);
    const paused = now < record.pausedUntil;
    const buysNeedApproval = dayCapLeft !== undefined && dayCapLeft === 0n ? "daily-cap" : paused ? "pause" : !rules.auto ? "mode" : undefined;
    return {
        rules,
        restartPending,
        positions,
        equity,
        hwm,
        realized: record.realized,
        dayResult,
        dayCap,
        dayCapLeft,
        drawdownFloor,
        ddStopped,
        streak: record.streak,
        pausedUntil: paused ? record.pausedUntil : undefined,
        cooldowns,
        locked,
        buysNeedApproval,
        buysStopped: ddStopped || locked,
    };
}
/** The record a first trading transaction starts from (`fresh_record`). */
export function freshRecord(rules, now) {
    return {
        rules,
        day: ownerDay(now, rules.dayStartSecs),
        dayPnl: 0n,
        dayStartEquity: rules.bankUsd,
        realized: 0n,
        hwm: rules.bankUsd,
        streak: 0,
        pausedUntil: 0n,
        ddStopped: false,
        lastAt: 0n,
        pending: { kind: PENDING_NONE, token: 0n, amount: 0n, tracked: 0n, booked: 0n, cost: 0n },
        positions: [],
        cooldowns: [],
    };
}
/** Whether `token` is on the owner's list (allowed) or off it (when the list blocks). */
export function mayTrade(rules, token) {
    return rules.blockList ? !rules.tokens.includes(token) : rules.tokens.includes(token);
}
/**
 * What the derive will say about the agent's next transaction, from where it stands (`view`, at
 * fresh marks): the refusal it will raise, or, for a buy one of the soft limits stops, the owner's
 * approval it takes instead (`approvalFor`). Only the rules that need no new arithmetic are checked
 * here; sizes, exposure, floors, late and shallow markets are left to the proof, which decides.
 */
export function checkTrade(view, intent, now) {
    const r = view.rules;
    const hit = view.positions.filter((p) => p.stopHit).map((p) => p.token);
    if (intent.kind === "other") {
        if (intent.movesOut && r.noWithdrawals)
            return { refuse: "TY_TRADING_ONLY" };
        return hit.length ? { refuse: "TY_STOP_HIT" } : {};
    }
    if (intent.kind === "sell")
        return hit.length && !hit.includes(intent.token) ? { refuse: "TY_STOP_HIT" } : {};
    if (!mayTrade(r, intent.token))
        return { refuse: "TY_TOKEN_NOT_TRADABLE" };
    if (hit.length)
        return { refuse: "TY_STOP_HIT" };
    if (view.ddStopped)
        return { refuse: "TY_DRAWDOWN_STOP" };
    const held = view.positions.find((p) => p.token === intent.token);
    // Never into a position worth less than its cost at the mark; with no adds, never into one held.
    if (held && (r.noAdds || (held.valueUsd !== undefined && held.valueUsd < held.cost)))
        return { refuse: "TY_AVERAGING_DOWN" };
    if (!held && view.positions.length >= r.maxPositions)
        return { refuse: "TY_MAX_POSITIONS" };
    let reason;
    // A buy also counts at the worst it may be filled at.
    const overCap = view.dayCap !== undefined && view.dayResult - (intent.worst ?? 0n) < -view.dayCap;
    if (view.buysNeedApproval === "daily-cap" || overCap)
        reason = "TY_DAILY_LOSS_CAP";
    else if (view.buysNeedApproval === "pause")
        reason = "TY_LOSS_STREAK_PAUSE";
    else if (view.cooldowns.some((c) => c.token === intent.token && c.until > now))
        reason = "TY_REENTRY_COOLDOWN";
    else if (!r.auto || intent.usd > r.autoMaxUsd)
        reason = "TY_APPROVAL_REQUIRED";
    return reason ? { approvalFor: { token: intent.token, valueUsd: intent.usd, reason } } : {};
}
// ── The owner's approval of one buy
const toB64url = (text) => {
    let bin = "";
    for (const b of new TextEncoder().encode(text))
        bin += String.fromCharCode(b);
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
};
const hexOf = (x) => `0x${x.toString(16).padStart(40, "0")}`;
/** The owner's dashboard, on BNB testnet. */
export const APP_URL = "https://typhoon-ui.vercel.app/app/?network=bnb-testnet";
/** The link the agent sends for a buy the trading rules hold back. */
export function tradeApprovalLink(r) {
    const body = { v: hexOf(r.vault), t: hexOf(r.token), m: r.maxUsdc.toString(), ...(r.reason ? { why: r.reason } : {}) };
    return `${APP_URL}#/approve?t=${toB64url(JSON.stringify(body))}`;
}

/**
 * The rules in force and where the agent stands, as `limits` prints them: `usd` prints an amount of
 * dollars, `amount(token, x)` an amount of a token. Times are Unix seconds, shares basis points.
 */
export function tradingReport({ view, now, appliesAt }, usd, amount) {
    const r = view.rules;
    const secs = (n) => (n === 0n ? null : Number(n));
    return {
        // What the agent may buy: only the listed tokens, or any priced one but them.
        tokens: { [r.blockList ? "blocked" : "allowed"]: r.tokens.map(hexOf) },
        buysNeedApproval: r.auto ? { aboveUsd: usd(r.autoMaxUsd) } : "always",
        noWithdrawals: r.noWithdrawals,
        bankUsd: usd(r.bankUsd),
        positionSize: { maxUsd: r.sizeUsd ? usd(r.sizeUsd) : null, bankBps: r.sizeBps || null, riskBps: r.riskBps || null, winsGrow: r.winsGrow },
        maxExposureBps: r.exposureBps || null,
        maxPositions: r.maxPositions,
        noAdds: r.noAdds,
        slippageBps: r.slippageBps,
        dailyLoss: { maxUsd: r.dayLossUsd ? usd(r.dayLossUsd) : null, bps: r.dayLossBps || null, dayStartsAtSecond: r.dayStartSecs },
        lossStreak: r.streakLosses ? { losses: r.streakLosses, pauseSecs: secs(r.streakPauseSecs) } : null,
        reentry: { cooldownSecs: secs(r.reentrySecs), untilNextDay: r.reentrySameDay },
        drawdownStopBps: r.drawdownBps || null,
        lateFilterBps: r.lateBps || null,
        minLiquidityUsd: r.minLiquidityUsd ? usd(r.minLiquidityUsd) : null,
        stops: {
            stopBps: r.stopBps || null, dailyRangeTenths: r.stopRangeTenths || null, breakevenBps: r.breakevenBps || null,
            trail: r.trailBps ? { startBps: r.trailStartBps, bps: r.trailBps } : null,
            timeStop: r.timeStopSecs ? { secs: secs(r.timeStopSecs), gainBps: r.timeStopGainBps } : null,
            flat: r.flatSecs ? { secs: secs(r.flatSecs), bandBps: r.flatBandBps } : null,
            maxHoldSecs: secs(r.maxHoldSecs), drainBps: r.drainBps || null,
        },
        // Looser rules the owner saved apply in full from then on.
        ...(appliesAt !== undefined ? { looserRulesApplyAt: Number(appliesAt) } : {}),
        now: Number(now),
        equityUsd: usd(view.equity),
        highUsd: usd(view.hwm),
        realizedUsd: usd(view.realized),
        todayUsd: usd(view.dayResult),
        ...(view.dayCap !== undefined ? { dailyCapUsd: usd(view.dayCap), dailyCapLeftUsd: usd(view.dayCapLeft ?? 0n) } : {}),
        ...(view.drawdownFloor !== undefined ? { drawdownFloorUsd: usd(view.drawdownFloor) } : {}),
        drawdownStopped: view.ddStopped,
        restartPending: view.restartPending,
        losingStreak: view.streak,
        ...(view.pausedUntil !== undefined ? { pausedUntil: Number(view.pausedUntil) } : {}),
        cooldowns: view.cooldowns.map((c) => ({ token: hexOf(c.token), until: Number(c.until) })),
        positions: view.positions.map((q) => ({
            token: hexOf(q.token),
            amount: amount(q.token, q.qty),
            costUsd: usd(q.cost),
            openedAt: Number(q.openedAt),
            // Missing while its prices are too old to use: `prices --send` brings them up to date.
            ...(q.valueUsd !== undefined ? { valueUsd: usd(q.valueUsd), resultUsd: usd(q.openPnl) } : {}),
            ...(q.stopHit ? { stopHit: q.stopHit } : {}),
        })),
        // While a stop is hit, the agent may only sell that position.
        mustSellFirst: view.locked,
        buysStopped: view.buysStopped,
        ...(view.buysNeedApproval ? { buysNeedApprovalNow: view.buysNeedApproval } : {}),
    };
}
