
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

    // Preserve the amount spent while the rule disappears and then returns.
    let removed = apply_spend(@wbtc_only(), @a, 1005, spend(wbtc(), 1));
    let restored = apply_spend(@p, @removed, 1006, spend(usdc(), 150));
    let wide = apply_spend(@with_window(1000), @a, 1100, spend(usdc(), 80));
    let before = apply_spend(@with_window(1000), @wide, 1999, spend(usdc(), 70));
    let after = apply_spend(@with_window(1000), @before, 2000, spend(usdc(), 150));
    let short = apply_spend(@with_window(10), @wide, 1110, spend(usdc(), 150));
    println!("wbtcOnly={:?}", encode_guardrails(@wbtc_only()));
    println!("s5={:?}", encode_state(@removed));
    println!("s6={:?}", encode_state(@restored));
    println!("s7={:?}", encode_state(@wide));
    println!("s8={:?}", encode_state(@before));
    println!("s9={:?}", encode_state(@after));
    println!("s10={:?}", encode_state(@short));
}
