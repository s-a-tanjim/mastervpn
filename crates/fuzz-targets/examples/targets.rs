//! Prints each fuzz target and its longest input, for `scripts/fuzz.sh`.
fn main() {
    for target in pyxis_fuzz_targets::TARGETS {
        println!("{} {}", target.name, target.max_len);
    }
}
