/// M16 state verifier — public virtual code, the top-level program of a PROOF2 statement that
/// is anchored to an Ethereum block's stateRoot.
///
/// It reads the PRIVATE proof data from its calldata, checks every account and storage proof
/// against the public state root (virtual opcode STATEROOT, 0x0e, pushes it), attests each
/// verified fact with a virtual opcode the AIR turns into the bus tuples the derive consumes,
/// then STATICCALLs the target contract (a pool: its derives run as the pool, M17) with the
/// derive's calldata and returns uint256(target) ++ its return data. The called address leads
/// the public output, written here, so a proof always says WHICH contract produced the output
/// (a settle accepts only its own address there):
///   ATTEST_ACCT  0x0c  (addr, codeHash, storageRoot, codeId, sid)  -> ACCT(addr, codeId, size, sid)
///                      [the AIR binds codeId to codeHash / size via the public CODEHASH table and
///                       gives every sid one owner]
///   ATTEST_STORE 0x0d  (sid, storageRoot, key, value)               -> STORE(sid, key, value)
///                      [the AIR binds storageRoot to the account attested with that sid]
/// The AIR only executes these opcodes inside this (canonical) code, so every ACCT / STORE
/// tuple a derive reads comes from a proof checked here.
///
/// calldata (32-byte big-endian words; offsets are calldata offsets):
///   [0] nN  [1] dirOff  [2] nA  [3] aOff  [4] nS  [5] sOff  [6] cdOff  [7] cdLen  [8] target
///   node directory at dirOff: nN × (off, len)          — every distinct proof node once
///   accounts at aOff: nA × (addr, codeId, n, n × node index)   (sid = account index)
///   slots at sOff:    nS × (sid, key, n, n × node index)
///   derive calldata at cdOff (cdLen bytes); the rest is zero padding (fixed public length)
/// A proof is the list of nodes from the root along keccak(key) (eth_getProof); n = 0 means the
/// empty trie. Inline (< 32-byte) child nodes are rejected (they need a 9+ level secure trie).
object "State" {
    code {
        // memory: 0x00 keccak scratch | 0x80 nN | 0xa0 dirOff | 0xc0 arena end | 0xe0 SR (storage
        // root per sid) | 0x100..0x220 the parsed node's items | 0x220 walk result |
        // 0x400 HT: per node (hash, start << 128 | length) | SR (nA × 32) | node arena (every
        // node copied once) | derive calldata
        function fail() { revert(0, 0) }
        function req(c) { if iszero(c) { fail() } }

        // RLP item at p (p < end): payload start s, payload length l, is-list flag, next item
        function item(p, end) -> s, l, isl, nx {
            req(lt(p, end))
            let b0 := shr(248, mload(p))
            switch lt(b0, 0x80)
            case 1 {
                s := p
                l := 1
            }
            default {
                switch lt(b0, 0xb8)
                case 1 {
                    s := add(p, 1)
                    l := sub(b0, 0x80)
                }
                default {
                    switch lt(b0, 0xc0)
                    case 1 {
                        let ll := sub(b0, 0xb7)
                        req(lt(ll, 3))
                        req(iszero(gt(add(p, add(1, ll)), end)))
                        l := shr(sub(256, mul(8, ll)), mload(add(p, 1)))
                        s := add(p, add(1, ll))
                    }
                    default {
                        isl := 1
                        switch lt(b0, 0xf8)
                        case 1 {
                            s := add(p, 1)
                            l := sub(b0, 0xc0)
                        }
                        default {
                            let ll := sub(b0, 0xf7)
                            req(lt(ll, 3))
                            req(iszero(gt(add(p, add(1, ll)), end)))
                            l := shr(sub(256, mul(8, ll)), mload(add(p, 1)))
                            s := add(p, add(1, ll))
                        }
                    }
                }
            }
            nx := add(s, l)
            req(iszero(gt(nx, end)))
        }

        // nibble i (0..63) of a 32-byte key
        function nibble(hk, i) -> v {
            v := and(shr(sub(252, mul(4, i)), hk), 15)
        }

        // the hex-prefix path of a 2-item node at s0 (l0 bytes): (flag, nibble count, path value)
        function hp(s0, l0) -> flag, plen, pv {
            req(gt(l0, 0))
            req(lt(l0, 34))
            let b0 := shr(248, mload(s0))
            flag := shr(4, b0)
            req(lt(flag, 4))
            let odd := and(flag, 1)
            let nb := sub(l0, 1)
            pv := shr(sub(256, mul(8, nb)), mload(add(s0, 1)))
            switch odd
            case 1 { pv := or(shl(mul(8, nb), and(b0, 15)), pv) }
            default { req(iszero(and(b0, 15))) }
            plen := add(mul(2, nb), odd)
        }

        // do the key nibbles [nib, nib + plen) equal the path value pv?
        function matchpath(hk, nib, plen, pv) -> m {
            if iszero(gt(add(nib, plen), 64)) {
                switch plen
                case 0 { m := 1 }
                default { m := eq(pv, shr(sub(256, mul(4, plen)), shl(mul(4, nib), hk))) }
            }
        }

        // node idx (in the arena) after checking its hash; returns its RLP list payload [ps, end)
        function node(idx, want) -> ps, end {
            req(lt(idx, mload(0x80)))
            let e := add(0x400, mul(idx, 64))
            req(eq(mload(e), want))
            let pl := mload(add(e, 32))
            let nb := shr(128, pl)
            end := add(nb, and(pl, 0xffffffffffffffffffffffffffffffff))
            let s, l, isl, nx := item(nb, end)
            req(isl)
            req(eq(nx, end))
            ps := s
        }

        // child k of a branch (the node's bytes are fixed by its hash, so they are a canonical
        // branch: 16 children, each empty 0x80 or a 32-byte hash 0xa0 .., then the value).
        // Items 0..k are read; an inline (list) child is rejected. Records child k (start, length).
        function branchscan(q, end, k) {
            for { let j := 0 } 1 { j := add(j, 1) } {
                req(lt(q, end))
                let b := shr(248, mload(q))
                if eq(j, k) {
                    mstore(0x100, add(q, 1))
                    switch b
                    case 0x80 { mstore(0x120, 0) }
                    case 0xa0 { mstore(0x120, 32) }
                    default { fail() }
                    leave
                }
                switch b
                case 0x80 { q := add(q, 1) }
                case 0xa0 { q := add(q, 33) }
                default { fail() }
            }
        }

        // branch node: follow child k (nibble nib of the key) or end (absent)
        function branch(nib, last) -> nwant, nnib, done {
            req(lt(nib, 64))
            let kl := mload(0x120)
            switch kl
            case 0 {
                req(last)
                done := 1
            }
            default {
                nwant := mload(mload(0x100))
                nnib := add(nib, 1)
            }
        }

        // leaf / extension node; a leaf ends the walk (result at 0x220: found, value start, length)
        function short(hk, nib, last) -> nwant, nnib, done {
            req(iszero(mload(0x1a0)))
            let flag, plen, pv := hp(mload(0x160), mload(0x180))
            let m := matchpath(hk, nib, plen, pv)
            switch lt(flag, 2)
            case 0 {
                req(last)
                req(iszero(mload(0x200)))
                done := 1
                if and(m, eq(add(nib, plen), 64)) {
                    mstore(0x220, 1)
                    mstore(0x240, mload(0x1c0))
                    mstore(0x260, mload(0x1e0))
                }
            }
            default {
                switch m
                case 0 {
                    req(last)
                    done := 1
                }
                default {
                    req(gt(plen, 0))
                    req(iszero(mload(0x200)))
                    req(eq(mload(0x1e0), 32))
                    nwant := mload(mload(0x1c0))
                    nnib := add(nib, plen)
                }
            }
        }

        // items 0 and 1 of a node payload into memory; is2 = the node has exactly these 2 items
        function twoitems(ps, end) -> is2 {
            let s0, l0, i0, n0 := item(ps, end)
            mstore(0x160, s0)
            mstore(0x180, l0)
            mstore(0x1a0, i0)
            let s1, l1, i1, n1 := item(n0, end)
            mstore(0x1c0, s1)
            mstore(0x1e0, l1)
            mstore(0x200, i1)
            is2 := eq(n1, end)
        }

        function stepnode(idx, want, hk, nib, last) -> nwant, nnib, done {
            let ps, end := node(idx, want)
            // a leaf / extension has exactly 2 items, a branch 17
            switch twoitems(ps, end)
            case 1 { nwant, nnib, done := short(hk, nib, last) }
            default {
                req(lt(nib, 64))
                branchscan(ps, end, nibble(hk, nib))
                nwant, nnib, done := branch(nib, last)
            }
        }

        // Walk a proof (n node indices at calldata recp) for hashed key hk from root. Result at
        // 0x220: found (1 / 0 = key absent) and the leaf value at memory [0x240, + 0x260).
        function walk(root, hk, recp, n) {
            mstore(0x220, 0)
            switch n
            case 0 {
                // the empty trie
                req(eq(root, 0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421))
            }
            default {
                let want := root
                let nib := 0
                let done := 0
                for { let i := 0 } iszero(done) { i := add(i, 1) } {
                    req(lt(i, n))
                    let idx := calldataload(add(recp, mul(i, 32)))
                    let last := eq(add(i, 1), n)
                    want, nib, done := stepnode(idx, want, hk, nib, last)
                }
            }
        }

        // account leaf value (RLP list [nonce, balance, storageRoot, codeHash])
        function account(vs, vl) -> sroot, chash {
            let end := add(vs, vl)
            let ps, pl, isl, pnx := item(vs, end)
            req(isl)
            req(eq(pnx, end))
            let s, l, il, nx := item(ps, end)
            req(iszero(il))
            req(lt(l, 33))
            s, l, il, nx := item(nx, end)
            req(iszero(il))
            req(lt(l, 33))
            s, l, il, nx := item(nx, end)
            req(iszero(il))
            req(eq(l, 32))
            sroot := mload(s)
            s, l, il, nx := item(nx, end)
            req(iszero(il))
            req(eq(l, 32))
            chash := mload(s)
            req(eq(nx, end))
        }

        // storage leaf value: RLP string of the minimal big-endian value
        function slotvalue(vs, vl) -> v {
            let end := add(vs, vl)
            let s, l, il, nx := item(vs, end)
            req(iszero(il))
            req(lt(l, 33))
            req(eq(nx, end))
            v := shr(sub(256, mul(8, l)), mload(s))
        }

        // 1. copy every node once into the arena and hash it (a node is at most 1088 bytes: a
        //    full branch is 532)
        function hashnodes(arena) {
            for { let i := 0 } lt(i, mload(0x80)) { i := add(i, 1) } {
                let d := add(mload(0xa0), mul(i, 64))
                let len := calldataload(add(d, 32))
                req(lt(len, 1089))
                calldatacopy(arena, calldataload(d), len)
                let e := add(0x400, mul(i, 64))
                mstore(e, keccak256(arena, len))
                mstore(add(e, 32), or(shl(128, arena), len))
                arena := add(arena, len)
            }
            mstore(0xc0, arena)
        }

        // 2. one account record (addr, codeId, n, n node indices); sid = its index a
        function oneaccount(root, a, p) -> np {
            let addr := calldataload(p)
            req(iszero(shr(160, addr)))
            let n := calldataload(add(p, 64))
            req(lt(n, 65))
            mstore(0, shl(96, addr))
            walk(root, keccak256(0, 20), add(p, 96), n)
            let sroot := 0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421
            let chash := 0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470
            if mload(0x220) { sroot, chash := account(mload(0x240), mload(0x260)) }
            mstore(add(mload(0xe0), mul(a, 32)), sroot)
            verbatim_5i_0o(hex"0c", addr, chash, sroot, calldataload(add(p, 32)), a)
            np := add(p, add(96, mul(n, 32)))
        }

        // 3. one storage record (sid, key, n, n node indices)
        function oneslot(nA, p) -> np {
            let sid := calldataload(p)
            req(lt(sid, nA))
            let key := calldataload(add(p, 32))
            let n := calldataload(add(p, 64))
            req(lt(n, 65))
            let sroot := mload(add(mload(0xe0), mul(sid, 32)))
            mstore(0, key)
            walk(sroot, keccak256(0, 32), add(p, 96), n)
            let v := 0
            if mload(0x220) { v := slotvalue(mload(0x240), mload(0x260)) }
            verbatim_4i_0o(hex"0d", sid, sroot, key, v)
            np := add(p, add(96, mul(n, 32)))
        }

        // 4. the derive: STATICCALL the target, return uint256(target) ++ its output
        function callderive(target, cdOff, cdLen) {
            req(lt(cdLen, 0x2000))
            req(iszero(shr(160, target)))
            let cd := mload(0xc0)
            calldatacopy(cd, cdOff, cdLen)
            req(staticcall(0xffffffff, target, cd, cdLen, 0, 0))
            mstore(0, target)
            returndatacopy(32, 0, returndatasize())
            return(0, add(32, returndatasize()))
        }

        let nN := calldataload(0)
        let nA := calldataload(64)
        let nS := calldataload(128)
        // capacities: the top frame's memory (canonical layout) holds the node table and arena
        req(lt(nN, 256))
        req(lt(nA, 64))
        req(lt(nS, 1024))
        mstore(0x80, nN)
        mstore(0xa0, calldataload(32))
        mstore(0xe0, add(0x400, mul(nN, 64)))
        hashnodes(add(mload(0xe0), mul(nA, 32)))
        let root := verbatim_0i_1o(hex"0e")
        let p := calldataload(96)
        for { let a := 0 } lt(a, nA) { a := add(a, 1) } { p := oneaccount(root, a, p) }
        p := calldataload(160)
        for { let j := 0 } lt(j, nS) { j := add(j, 1) } { p := oneslot(nA, p) }
        callderive(calldataload(256), calldataload(192), calldataload(224))
    }
}
