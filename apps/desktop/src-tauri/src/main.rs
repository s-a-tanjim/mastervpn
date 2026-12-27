#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    mastervpn_ipc::crash::disable_dumps();
    mastervpn_desktop::run();
}
