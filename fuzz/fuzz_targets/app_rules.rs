#![no_main]
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    mastervpn_fuzz_targets::app_rules(data);
});
