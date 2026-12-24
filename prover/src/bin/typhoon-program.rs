//! Compute Typhoon's compute program: the Veil pool's universe (address order), then the Typhoon
//! registry, then the shared vault runtime, under the compute frame layout (frame 4, the
//! registry's guardrails derive, gets the derive module's capacity). The pool keeps its own
//! program; its owner allows this one beside it with `setProgramAllowed(program, true)`.
//! Every vault has the same runtime (no immutables), so one program covers them all.
use proof2_evm::chain::{self, Rpc, hx};
use proof2_evm::{p2, p2k, p2k_sol};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::path::Path;

fn main() {
    const USAGE: &str = "Usage: typhoon-program DEPLOYMENT.json [TyphoonVault.json]\n\
        Set TYPHOON_EVM_RPC_URL. The manifest names the pool, its universe and registryTyphoon.\n\
        With a vault build artifact the program is computed from its runtime (before any vault\n\
        exists); otherwise from the manifest's `vault`.";
    let path = std::env::args().nth(1).unwrap_or_else(|| {
        eprintln!("{USAGE}");
        std::process::exit(2)
    });
    if matches!(path.as_str(), "-h" | "--help") {
        println!("{USAGE}");
        return;
    }
    let url = std::env::var("TYPHOON_EVM_RPC_URL").unwrap_or_else(|_| {
        eprintln!("set TYPHOON_EVM_RPC_URL");
        std::process::exit(2)
    });
    if let Err(e) = run(Path::new(&path), &Rpc::new(&url)) {
        eprintln!("typhoon-program: {e}");
        std::process::exit(1);
    }
}

fn run(path: &Path, rpc: &Rpc) -> Result<(), String> {
    let local = std::env::args().nth(2);
    let read = |p: &Path| -> Result<Value, String> {
        let raw = std::fs::read(p).map_err(|e| format!("{}: {e}", p.display()))?;
        serde_json::from_slice(&raw).map_err(|e| e.to_string())
    };
    let manifest = read(path)?;
    let chain_id = rpc.chain_id()?;
    if manifest["chain_id"].as_u64() != Some(chain_id) {
        return Err(format!("wrong chain, RPC serves {chain_id}"));
    }
    let block = rpc.block_number()?;
    let address = |key: &str| -> Result<[u8; 20], String> {
        chain::address_of(manifest[key].as_str().ok_or(format!("manifest: no {key}"))?)
    };
    let pool = address("pool")?;
    let registry = address("registryTyphoon")?;
    let mut set = BTreeSet::new();
    for a in manifest["universe"].as_array().ok_or("no universe")? {
        set.insert(chain::address_of(a.as_str().ok_or("expected address")?)?);
    }
    if !set.contains(&pool) || set.contains(&registry) {
        return Err("expected the pool in the universe and the registry outside it".into());
    }
    let mut universe = Vec::new();
    for a in set.iter().chain(std::iter::once(&registry)) {
        let code = rpc.code(a, block)?;
        if code.is_empty() {
            return Err(format!("{} has no code at block {block}", hx(a)));
        }
        universe.push((*a, code));
    }
    let vault_runtime = if let Some(file) = &local {
        let artifact = read(Path::new(file))?;
        chain::unhex(artifact["deployedBytecode"]["object"].as_str().ok_or("missing Foundry runtime")?)?
    } else {
        rpc.code(&address("vault")?, block)?
    };
    if vault_runtime.is_empty() || vault_runtime.len() > 24576 || universe.iter().any(|(_, c)| c == &vault_runtime) {
        return Err("expected a separate deployable Typhoon vault runtime".into());
    }
    // A vault's address is bound by its state proof, not by the code table: any address stands in.
    let vault_at = if local.is_some() { [0xffu8; 20] } else { address("vault")? };
    universe.push((vault_at, vault_runtime));
    p2::set_layout(p2::Layout::Compute);
    let key = p2k::keccak_key(&p2::proof_config());
    let (program, hash) = chain::program(&universe, &key.root.0)?;
    let os = p2k_sol::os_config_hash(chain_id);
    let n = universe.len();
    let codes: Vec<_> = universe
        .iter()
        .enumerate()
        .map(|(i, (a, c))| json!({"address": if local.is_some() && i + 1 == n {None} else {Some(hx(a))}, "code_id": i + 2, "size": c.len(), "code_hash": hx(&proof2_evm::exec::keccak(c))}))
        .collect();
    let code_bytes: usize = universe.iter().map(|(_, c)| c.len()).sum();
    let out = json!({
        "chain_id": chain_id,
        "block": block,
        "layout": "compute",
        "local_vault_runtime": local.is_some(),
        "vk_root": hx(&key.root.0),
        "program": hx(&program),
        "program_hash": hx(&hash),
        "os_config_hash": hx(&os),
        "universe": codes,
    });
    let dst = path.with_file_name(if local.is_some() { "typhoon-preview.json" } else { "typhoon-program.json" });
    std::fs::write(&dst, serde_json::to_string_pretty(&out).unwrap()).map_err(|e| e.to_string())?;
    println!("universe: {} contracts, {code_bytes} bytes of code (block {block})", universe.len());
    println!("compute program hash {}", hx(&hash));
    println!("OS config hash       {}", hx(&os));
    println!("wrote {}", dst.display());
    Ok(())
}
