// UNVERIFIED: written on Linux; never compiled, signed or run. See docs/macos.md.
//
// Entry point of the MasterVPN Network Extension *system extension*
// (CFBundlePackageType SYSX). The system loads PacketTunnelProvider from the
// NEProviderClasses entry in Extension/Info.plist.

import Foundation
import NetworkExtension

autoreleasepool {
    NEProvider.startSystemExtensionMode()
}
dispatchMain()
