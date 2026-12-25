// The controller in the tunnel extension of iOS: the C interface of
// libmastervpn_mobile.a. Rust's side is crates/mobile/src/ios.rs; a change here
// is a change there. UNVERIFIED: never compiled by Apple's tools.
//
// Text is JSON or a message, in UTF-8 and with an explicit length. No function
// may be called on a queue that a MasterVpnHost function waits for.
#ifndef MASTERVPN_MOBILE_H
#define MASTERVPN_MOBILE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifndef __clang__
#define _Nonnull
#define _Nullable
#endif

// Bytes that Rust made, or nothing (`data` is null). Whoever is given some
// hands them to mastervpn_bytes_free once, or on to Rust as an answer below.
typedef struct {
  uint8_t *_Nullable data;
  size_t length;
} MasterVpnBytes;

// What the extension does for the controller. The controller calls on threads
// of its own, which may wait, and gives `context` back with each call.
typedef struct {
  // Lives as long as the process.
  void *_Nullable context;
  // Applies `TunnelSettings` (crates/service/src/mobile/host.rs) and returns
  // once the system did. Rust then finds the utun, which stays the system's and
  // open until `release`. `false` if nothing is in force; `failure` then takes
  // a message.
  bool (*_Nonnull establish)(void *_Nullable context,
                             const uint8_t *_Nonnull settings, size_t length,
                             MasterVpnBytes *_Nonnull failure);
  // The settings in force, byte for byte as `establish` got them, or nothing.
  MasterVpnBytes (*_Nonnull applied)(void *_Nullable context);
  // `Underlying` of the same file.
  MasterVpnBytes (*_Nonnull underlying)(void *_Nullable context);
  // Takes the settings back. The session can go on with another attempt.
  void (*_Nonnull release)(void *_Nullable context);
  // The session is over, and with it the extension's work.
  void (*_Nonnull end)(void *_Nullable context);
} MasterVpnHost;

// Starts the controller, once in a process: later calls change nothing.
// `false` leaves a message in `failure`.
bool mastervpn_start(const MasterVpnHost *_Nonnull host,
                     MasterVpnBytes *_Nonnull failure);

// The `Response` to one `Request` (crates/ipc/src/lib.rs), both JSON. Nothing
// before mastervpn_start and for what is no request. Waits for the controller.
MasterVpnBytes mastervpn_answer(const uint8_t *_Nullable request,
                                size_t length);

// The system stops the VPN: disconnects the session. `false` if that takes
// longer than the caller can wait.
bool mastervpn_disconnect(uint32_t milliseconds);

// The device moved to another network, or lost or found one.
void mastervpn_network_changed(void);

// A copy for an answer to Rust.
MasterVpnBytes mastervpn_bytes_copy(const uint8_t *_Nullable data,
                                    size_t length);

// Wipes and frees them.
void mastervpn_bytes_free(MasterVpnBytes bytes);

#endif
