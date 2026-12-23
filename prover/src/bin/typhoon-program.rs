//! Compute the Typhoon program to pin in the registry. The original
//! Veil pool keeps its existing program. Use a vault deployed by this registry.
use proof2_evm::chain::{self, Deployment, Rpc, hx};
use proof2_evm::{p2, p2k, p2k_sol};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::path::Path;

fn main() {
    const USAGE: &str = "Usage: typhoon-program DEPLOYMENT.json [TyphoonVault.json]\n\
        Set TYPHOON_EVM_RPC_URL. Supply a vault build artifact to preview a pin\n\
        before deployment, or omit it to use the vault in the deployment manifest.";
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
    let universe = if let Some(file) = &local {
        // The code table commits to runtime bytes in order. Account addresses
        // are bound separately by the state proofs. A build can be pinned
        // before the first vault is created. Use no dummy address on chain.
        let base = read(&path.with_file_name("program.json"))?;
        let mut set = BTreeSet::new();
        for a in manifest["universe"].as_array().ok_or("no universe")? {
            set.insert(chain::address_of(a.as_str().ok_or("expected address")?)?);
        }
        let records = base["universe"].as_array().ok_or("missing base program")?;
        if records.len() != set.len() {
            return Err("universe size mismatch".into());
        }
        let mut codes = Vec::new();
        for (a, record) in set.iter().zip(records) {
            let code = rpc.code(a, block)?;
            if code.is_empty()
                || record["address"] != hx(a)
                || record["code_hash"] != hx(&proof2_evm::exec::keccak(&code))
            {
                return Err(format!("Veil runtime mismatch at {}", hx(a)));
            }
            codes.push((*a, code));
        }
        let artifact = read(Path::new(file))?;
        let runtime = chain::unhex(
            artifact["deployedBytecode"]["object"]
                .as_str()
                .ok_or("missing Foundry runtime")?,
        )?;
        if runtime.is_empty() || runtime.len() > 24576 || codes.iter().any(|(_, c)| c == &runtime) {
            return Err("expected a separate deployable Typhoon runtime".into());
        }
        // Zero is a virtual account in the AIR. A preview needs a regular address.
        codes.push(([0xffu8; 20], runtime));
        codes
    } else {
        chain::universe_codes(rpc, &Deployment::load(path)?, block)?
    };
    let key = p2k::keccak_key(&p2::proof_config());
    let (program, hash) = chain::program(&universe, &key.root.0)?;
    let os = p2k_sol::os_config_hash(chain_id);
    let codes: Vec<_> = universe
        .iter()
        .enumerate()
        .map(|(i, (a, c))| json!({"address": if local.is_some() && i+1==universe.len() {None} else {Some(hx(a))}, "code_id": i + 2, "size": c.len(), "code_hash": hx(&proof2_evm::exec::keccak(c))}))
        .collect();
    let code_bytes: usize = universe.iter().map(|(_, c)| c.len()).sum();
    let out = json!({
        "chain_id": chain_id,
        "block": block,
        "local_vault_runtime":local.is_some(),
        "vk_root": hx(&key.root.0),
        "program": hx(&program),
        "program_hash": hx(&hash),
        "os_config_hash": hx(&os),
        "universe": codes,
    });
    let dst = path.with_file_name(if local.is_some() {
        "typhoon-preview.json"
    } else {
        "typhoon-program.json"
    });
    std::fs::write(&dst, serde_json::to_string_pretty(&out).unwrap()).map_err(|e| e.to_string())?;
    println!(
        "universe: {} contracts, {code_bytes} bytes of code (block {block})",
        universe.len()
    );
    println!("program hash   {}", hx(&hash));
    println!("OS config hash {}", hx(&os));
    println!("wrote {}", dst.display());
    Ok(())
}
