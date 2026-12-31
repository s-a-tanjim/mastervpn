# Rust finds its methods by name, and they name its functions.
-keep class app.pyxis.vpn.NativeBridge { *; }
# Tauri makes the plugin and finds its commands by name.
-keep class app.pyxis.vpn.VpnPlugin { *; }
