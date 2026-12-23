
#[test]
fn typhoon_evm_trading_reference() {
    let a = every_rule_set();
    let b = rules();
    let c = tighter(@a, @b);
    let d = tighter(@b, @a);
    println!("ra={:?}", encode_rules(@a));
    println!("rb={:?}", encode_rules(@b));
    println!("rc={:?}", encode_rules(@c));
    println!("rd={:?}", encode_rules(@d));
}
