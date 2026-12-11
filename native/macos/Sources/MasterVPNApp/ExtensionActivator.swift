// UNVERIFIED: written on Linux; never compiled, signed or run. See docs/macos.md.
//
// Installs or updates the MasterVPN system extension from the app bundle
// (Contents/Library/SystemExtensions). The first activation needs user
// approval in System Settings > General > Login Items & Extensions (macOS 15)
// or Privacy & Security (macOS 14); the app must explain that and show the
// pending state rather than claiming the VPN is ready.
//
// Replacement policy (PLAN.md section 14): never replace a running networking
// controller without a guarded disconnect. If the tunnel is active, the
// replacement is cancelled and reported; the app asks the user to disconnect
// and retries.

import Foundation
import SystemExtensions

public enum ActivationState: Equatable {
    case idle
    case awaitingUserApproval
    case activated
    case willCompleteAfterReboot
    case refusedWhileConnected
    case failed(code: Int)
}

public final class ExtensionActivator: NSObject, OSSystemExtensionRequestDelegate {
    /// PLACEHOLDER: must be the app identifier plus a suffix, and match the
    /// extension's CFBundleIdentifier and NE entitlements.
    public static let extensionIdentifier = "app.mastervpn.desktop.tunnel"

    private let isTunnelActive: () -> Bool
    private let onChange: (ActivationState) -> Void

    public init(
        isTunnelActive: @escaping () -> Bool,
        onChange: @escaping (ActivationState) -> Void
    ) {
        self.isTunnelActive = isTunnelActive
        self.onChange = onChange
    }

    public func activate() {
        let request = OSSystemExtensionRequest.activationRequest(
            forExtensionWithIdentifier: Self.extensionIdentifier, queue: .main)
        request.delegate = self
        OSSystemExtensionManager.shared.submitRequest(request)
    }

    /// Removal for uninstall. Only after the tunnel has been disconnected.
    public func deactivate() {
        let request = OSSystemExtensionRequest.deactivationRequest(
            forExtensionWithIdentifier: Self.extensionIdentifier, queue: .main)
        request.delegate = self
        OSSystemExtensionManager.shared.submitRequest(request)
    }

    public func request(
        _ request: OSSystemExtensionRequest,
        actionForReplacingExtension existing: OSSystemExtensionProperties,
        withExtension replacement: OSSystemExtensionProperties
    ) -> OSSystemExtensionRequest.ReplacementAction {
        if isTunnelActive() {
            onChange(.refusedWhileConnected)
            return .cancel
        }
        return .replace
    }

    public func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {
        onChange(.awaitingUserApproval)
    }

    public func request(
        _ request: OSSystemExtensionRequest,
        didFinishWithResult result: OSSystemExtensionRequest.Result
    ) {
        switch result {
        case .completed: onChange(.activated)
        case .willCompleteAfterReboot: onChange(.willCompleteAfterReboot)
        @unknown default: onChange(.failed(code: -1))
        }
    }

    public func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
        onChange(.failed(code: (error as NSError).code))
    }
}
