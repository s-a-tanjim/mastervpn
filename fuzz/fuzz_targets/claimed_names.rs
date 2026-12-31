#![no_main]
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    pyxis_fuzz_targets::claimed_names(data);
});
