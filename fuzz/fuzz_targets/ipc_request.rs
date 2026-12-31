#![no_main]
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    pyxis_fuzz_targets::ipc_request(data);
});
