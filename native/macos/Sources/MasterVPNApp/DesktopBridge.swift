// UNVERIFIED: written on Linux; never compiled, signed or run. See docs/macos.md.
//
// C entry points for the Tauri host (apps/desktop/src-tauri). The Rust side
// would declare them `extern "C"` behind `cfg(target_os = "macos")` and link
// the `MasterVPNApp` static library; that Rust half is NOT written yet.
//
// Every call takes the same request JSON the Linux/Windows client writes to
// the socket/pipe and returns the same response JSON, so the desktop keeps a
// single message model. Results are delivered on the main queue through
// `callback(context, bytes, length, ok)`; the bytes are valid only during the
// callback.

import Foundation
import MasterVPNShared

public typealias MasterVPNCallback = @convention(c) (
    UnsafeMutableRawPointer?, UnsafePointer<UInt8>?, Int, Bool
) -> Void

private let tunnel = TunnelManager()
private var activator: ExtensionActivator?

private func deliver(
    _ callback: MasterVPNCallback, _ context: UnsafeMutableRawPointer?, _ data: Data, _ ok: Bool
) {
    data.withUnsafeBytes { buffer in
        callback(context, buffer.bindMemory(to: UInt8.self).baseAddress, buffer.count, ok)
    }
}

/// Start (or update) system extension activation. Progress is reported as a
/// short ASCII state name, e.g. `awaitingUserApproval`.
@_cdecl("mastervpn_macos_activate")
public func mastervpn_macos_activate(
    _ context: UnsafeMutableRawPointer?, _ callback: MasterVPNCallback
) {
    DispatchQueue.main.async {
        let created = ExtensionActivator(isTunnelActive: { tunnel.isActive }) { state in
            deliver(callback, context, Data(String(describing: state).utf8), true)
        }
        activator = created
        created.activate()
    }
}

/// Send one request (Status, Connect or Disconnect). Connect additionally
/// takes the routing intent the desktop already validated; the provider
/// revalidates it.
@_cdecl("mastervpn_macos_request")
public func mastervpn_macos_request(
    _ bytes: UnsafePointer<UInt8>, _ length: Int,
    _ context: UnsafeMutableRawPointer?, _ callback: MasterVPNCallback
) {
    guard length > 0, length <= ControlMessages.maxMessageBytes else {
        deliver(callback, context, Data(), false)
        return
    }
    let data = Data(bytes: bytes, count: length)
    Task { @MainActor in
        do {
            let request = try JSONDecoder().decode(ControlRequest.self, from: data)
            switch request.command {
            case .connect(let input):
                let routing = try TunnelPolicy.routing(for: input)
                try await tunnel.connect(request, routing: routing, allowLan: input.allowLan)
                // Like the Linux controller, acceptance is not Connected:
                // the desktop polls Status.
                let status = try await tunnel.send(ControlRequest(requestId: request.requestId, command: .status))
                deliver(callback, context, status, true)
            default:
                deliver(callback, context, try await tunnel.send(request), true)
            }
        } catch {
            deliver(callback, context, Data(), false)
        }
    }
}
