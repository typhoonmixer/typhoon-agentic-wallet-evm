//! Prove a Typhoon agent's Veil derive against a pinned Ethereum block, entirely locally: the
//! vault's registration, a shield of its public funds, or a guarded private transfer
//! (`private_transfer_with_compute_derive`, the registry computing the guardrails in the proof).
//! Read the private call from stdin. Never preview it through eth_call, log it,
//! or persist a tx.json. Only the public settlement bundle goes to stdout.
use proof2_evm::chain::{self, Deployment, Rpc, hx};
use proof2_evm::vm::prove::build_traces;
use proof2_evm::vm::wit::run_world;
use proof2_evm::{exec::Word, poseidon, vm::wit::from_be};
use proof2_evm::{p2, p2k, p2k_sol};
use serde_json::json;
use std::io::Read;
use std::path::Path;
use std::time::Instant;

fn rss_gb() -> f64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("VmHWM"))
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|x| x.parse::<f64>().ok())
        })
        .unwrap_or(0.0)
        / 1e6
}

fn main() {
    const USAGE: &str = "Usage: typhoon-evm-prover DEPLOYMENT.json\n\
        Set TYPHOON_EVM_RPC_URL to a node supporting eth_getProof.\n\
        Pipe one private JSON request with block, calldata (a Veil pool derive) and programHash to stdin.\n\
        The public settlement bundle goes to stdout. Progress goes to stderr.";
    let args: Vec<String> = std::env::args().collect();
    if matches!(args.get(1).map(String::as_str), Some("-h" | "--help")) {
        println!("{USAGE}");
        return;
    }
    if args.len() != 2 {
        eprintln!("{USAGE}");
        std::process::exit(2);
    }
    // freed column buffers go back to the kernel at once (allocation only: same proof; M20)
    proof2_evm::p2k_lean::release_freed_memory_at_once();
    let url = std::env::var("TYPHOON_EVM_RPC_URL").unwrap_or_default();
    if let Err(e) = run(Path::new(&args[1]), &Rpc::new(&url)) {
        eprintln!("typhoon-evm-prover: {e}");
        std::process::exit(1);
    }
}

fn run(deployment: &Path, rpc: &Rpc) -> Result<(), String> {
    let t0 = Instant::now();
    let d = Deployment::load(deployment)?;
    let req: serde_json::Value = serde_json::from_reader(std::io::stdin().take(65536))
        .map_err(|_| "invalid local proof request")?;
    let data = chain::unhex(req["calldata"].as_str().ok_or("missing calldata")?)?;
    let block = req["block"].as_u64().ok_or("missing block")?;
    let pinned = chain::unhex(req["programHash"].as_str().ok_or("missing programHash")?)?;
    // The derives a Typhoon vault's agent signs (its IVeilAccount refuses every other one), under
    // the state verifier's 8 KB calldata bound.
    const DERIVES: [&[u8]; 3] = [
        b"register_viewing_key_derive(uint256,uint256,uint256,uint256,uint256,uint256,uint256[])",
        b"deposit_derive(uint256,uint256,uint256,uint128,uint128,uint256,uint256,uint256[],uint256[])",
        b"private_transfer_with_compute_derive(uint256,uint256,uint256,uint256,uint128,uint256,uint256,uint256,uint128,uint128,uint256,uint64,uint256[],uint256[],uint256,uint256[],uint256[])",
    ];
    if data.len() >= 8192
        || !DERIVES.iter().any(|sig| data.get(..4) == Some(&proof2_evm::exec::keccak(sig)[..4]))
    {
        return Err("expected a Typhoon agent's Veil derive under 8192 bytes".into());
    }
    if d.layout != p2::Layout::Compute || d.extension.len() != 2 {
        return Err("expected Typhoon's compute deployment: layout compute, extension [registry, vault]".into());
    }
    let t = Instant::now();
    let (run, rounds) = chain::call_run(rpc, &d, &data, Some(block))?;
    eprintln!(
        "[1] block {} ({}): read set {} accounts + {} slots, {} trie nodes ({} B), private input {} of {} B ({:.1} s, {} discovery runs)",
        run.header.number,
        hx(&run.header.hash),
        run.accts.len(),
        run.slots.len(),
        run.n_nodes,
        run.node_bytes,
        run.input_used,
        p2::CD_CAP,
        t.elapsed().as_secs_f64(),
        rounds
    );

    // the statement, from PUBLIC data only (what the on-chain verifier rebuilds)
    let pub_in = p2::public_input(&run.world, run.top, &run.expected)?;
    let words = p2::public_words_for(&pub_in)?;
    let digest = words.digest();
    let cfg = p2::proof_config();
    let key = p2k::keccak_key(&cfg);
    let lay = p2k_sol::layout(&key);
    let program = p2k_sol::program_bytes(&words);
    let program_hash = p2k_sol::program_hash(&key.root.0, &program);
    if pinned != program_hash {
        return Err(format!(
            "Typhoon compute program {} does not match the pinned program",
            hx(&program_hash)
        ));
    }
    eprintln!(
        "[2] statement: {} words, program hash {}",
        words.all().len(),
        hx(&program_hash)
    );

    // execution + inner proof
    let t = Instant::now();
    let mut w = run_world(&run.world, run.top, run.calldata.clone(), 50_000_000)
        .map_err(|e| format!("anchored run: {e:?}"))?;
    p2::prepare(&mut w)?;
    let p = w.pubin.clone().unwrap();
    if p.output != run.expected {
        return Err("anchored run: output differs from the client's".into());
    }
    if p2::public_words_for(&p)? != words {
        return Err("prover and verifier statements differ".into());
    }
    let tr = build_traces(&w);
    // as prove_evm (M21): the execution state and, inside the inner proof, the traces freed early
    w.release_execution_state();
    // the key's preprocessed trace (≈ 0.38 GB) is not needed by the inner proof: dropped for it and
    // rebuilt after (M21; +1.4 s, the same key)
    let root = key.root;
    drop(key);
    let inner = p2::prove_inner_consuming(&w, tr)?;
    drop(w);
    eprintln!(
        "[3] execution + inner proof: {:.1} s",
        t.elapsed().as_secs_f64()
    );
    let key = p2k::keccak_key(&cfg);
    if key.root != root {
        return Err("the rebuilt verification key differs".into());
    }

    // verifier circuit + ZK outer proof (Keccak)
    let fc = p2::build_circuit(&inner, &words, &cfg);
    if !fc.is_circuit_valid() {
        return Err("the verifier circuit rejects the inner proof".into());
    }
    drop(inner);
    let t = Instant::now();
    let outer = p2k::prove_outer_keccak(&key, fc)?;
    eprintln!(
        "[4] ZK outer proof (Keccak): {:.1} s, peak RSS {:.2} GB",
        t.elapsed().as_secs_f64(),
        rss_gb()
    );
    if p2k::statement_digest(&outer) != digest {
        return Err("outer proof: public output is not the statement digest".into());
    }
    let bytes = p2k_sol::encode_proof(&lay, &p2k_sol::parts_of(&outer));

    // what the Solidity verifier reads, decoded and verified natively
    let parts = p2k_sol::decode_proof(&lay, &bytes)?;
    if p2k_sol::encode_proof(&lay, &parts) != bytes {
        return Err("proof encoding is not canonical".into());
    }
    let ic = circuit_verifier::circuit_claim::CircuitInteractionClaim {
        claimed_sums: p2k_sol::per_component(parts.claimed_sums),
    };
    p2k::verify_outer_keccak_parts(&key, digest, &ic, parts.interaction_pow, 0, parts.stark)?;
    let os_config_hash = p2k_sol::os_config_hash(d.chain_id);
    // Native encoding of the Veil loader envelope and SNIP-36 facts.

    let w: Vec<Word> = run.expected.chunks(32).map(from_be).collect();
    let pool = from_be(&run.pool);
    let chain_id = Word::from(d.chain_id);
    if w.len() < 5
        || w[0] != pool
        || w[1] != Word::from(32)
        || w[2] != Word::from(w.len() - 3)
        || w[3] != chain_id
        || w[4] != pool
    {
        return Err(
            "the derive's output is not [pool] ++ abi.encode([chain id, pool, payload...])".into(),
        );
    }
    let payload = &w[5..];
    let mut xs = vec![
        pool,
        Word::ZERO,
        Word::from(payload.len() + 2),
        chain_id,
        pool,
    ];
    xs.extend_from_slice(payload);
    let message_hash = poseidon::hash_many(&xs)?;
    let facts = [
        poseidon::short_string("PROOF2"),
        poseidon::short_string("VIRTUAL_SNOS"),
        from_be(&program_hash),
        poseidon::short_string("VIRTUAL_SNOS0"),
        Word::from(run.header.number),
        from_be(&run.header.hash),
        from_be(&os_config_hash),
        Word::from(1),
        message_hash,
    ];
    let header_len =
        u16::try_from(run.header.rlp.len()).map_err(|_| "block header over 65,535 bytes")?;
    let mut envelope = header_len.to_be_bytes().to_vec();
    envelope.extend(&run.header.rlp);
    envelope.extend(&program);
    envelope.extend(&bytes);
    let word_hex = |x: &Word| hx(&x.to_be_bytes::<32>());

    let st = json!({
        "chain_id": d.chain_id, "pool": hx(&run.pool), "block_number": run.header.number,
        "program_hash": hx(&program_hash), "digest": digest, "discovery_runs": rounds,
        "payload": payload.iter().map(word_hex).collect::<Vec<_>>(),
        "facts": facts.iter().map(word_hex).collect::<Vec<_>>(),
        "envelope": hx(&envelope),
    });
    eprintln!(
        "[5] proof {} B verified natively ({:.1} s total)",
        bytes.len(),
        t0.elapsed().as_secs_f64()
    );
    println!("{}", st);
    Ok(())
}
