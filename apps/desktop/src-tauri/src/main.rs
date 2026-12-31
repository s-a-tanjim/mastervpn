#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    pyxis_ipc::crash::disable_dumps();
    pyxis_desktop::run();
}
