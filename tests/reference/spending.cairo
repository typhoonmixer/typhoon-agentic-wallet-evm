
#[test]
fn typhoon_evm_spending_reference() {
    let p = policy();
    let a = apply_spend(@p, @SpendStateTrait::genesis(), 1000, spend(usdc(), 150));
    let b = apply_spend(@p, @a, 1020, spend(wbtc(), 1));
    let c = apply_spend(@p, @b, 1099, spend(usdc(), 150));
    let d = apply_spend(@p, @c, 1100, spend(wbtc(), 1));
    println!("policy={:?}", encode_guardrails(@p));
    println!("s1={:?}", encode_state(@a));
    println!("s2={:?}", encode_state(@b));
    println!("s3={:?}", encode_state(@c));
    println!("s4={:?}", encode_state(@d));
}
