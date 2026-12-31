// The controller in the tunnel extension of iOS: the C interface of
// libpyxis_mobile.a. Rust's side is crates/mobile/src/ios.rs; a change here
// is a change there. UNVERIFIED on a device.
//
// Text is JSON or a message, in UTF-8 and with an explicit length. No function
// may be called on a queue that a PyxisHost function waits for.
#ifndef PYXIS_MOBILE_H
#define PYXIS_MOBILE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifndef __clang__
#define _Nonnull
#define _Nullable
#endif

// Bytes that Rust made, or nothing (`data` is null). Whoever is given some
// hands them to pyxis_bytes_free once, or on to Rust as an answer below.
typedef struct {
  uint8_t *_Nullable data;
  size_t length;
} PyxisBytes;

// What the extension does for the controller. The controller calls on threads
// of its own, which may wait, and gives `context` back with each call.
typedef struct {
  // Lives as long as the process.
  void *_Nullable context;
  // Applies `TunnelSettings` (crates/service/src/mobile/host.rs) and returns
  // once the system did. Rust then finds the utun, which stays the system's and
  // open until `release`. `false` if it did not; `failure` then takes a message,
  // and `applied` is nothing unless some settings may still be in force.
  bool (*_Nonnull establish)(void *_Nullable context,
                             const uint8_t *_Nonnull settings, size_t length,
                             PyxisBytes *_Nonnull failure);
  // The settings in force, byte for byte as `establish` got them, or nothing.
  // Those that the system did not take back count as in force.
  PyxisBytes (*_Nonnull applied)(void *_Nullable context);
  // `Underlying` of the same file.
  PyxisBytes (*_Nonnull underlying)(void *_Nullable context);
  // Takes the settings back. The session can go on with another attempt.
  void (*_Nonnull release)(void *_Nullable context);
  // The session's settings are in force for the first time, so the start that
  // iOS waits for is complete. At most once for each pyxis_start.
  void (*_Nonnull started)(void *_Nullable context);
  // The session is over and nothing of it has to stay in force; what still is
  // goes with the extension, whose work ends: a start that is not complete
  // fails, a tunnel that runs ends. `reason` is the `FailureCode`
  // (crates/core/src/connection/model.rs) of a session that failed, and empty
  // for one that was disconnected. At most once for each pyxis_start, and
  // the last call for it. pyxis_answer gives nothing from then on. Must not wait for a thread that is in pyxis_answer.
  void (*_Nonnull end)(void *_Nullable context,
                       const uint8_t *_Nonnull reason, size_t length);
} PyxisHost;

// Before each session: starts the controller if this process has none, with the
// first `host` for good, and ends a session that an earlier start left. The
// next request is the Connect. `on_demand`: iOS started it by itself, and that
// Connect is the one of pyxis_stored_request; its session then ends too when
// it failed and iOS can try again, though its settings are in force. `false`
// leaves a message in `failure`.
bool pyxis_start(const PyxisHost *_Nonnull host, bool on_demand,
                     PyxisBytes *_Nonnull failure);

// What a start by iOS connects with. One of them is set, and after a fault in
// Rust none.
typedef struct {
  // The `Request` that the app left for "Connect On Demand".
  PyxisBytes request;
  // The `FailureCode` of a sign-in that the server refused. It is not asked
  // again until the user acts.
  PyxisBytes refused;
  // Why there is no request, in words.
  PyxisBytes failure;
} PyxisStoredRequest;

// Reads it from the keychain that the app and the extension share, and counts
// an attempt. Contacts nothing. Needs no pyxis_start.
PyxisStoredRequest pyxis_stored_request(void);

// The `Response` to one `Request` (crates/ipc/src/lib.rs), both JSON. Nothing
// before pyxis_start, after `end` or pyxis_disconnect, and for what is
// no request. Waits for the controller.
PyxisBytes pyxis_answer(const uint8_t *_Nullable request,
                                size_t length);

// The system stops the VPN: disconnects the session. `false` if that takes
// longer than the caller can wait.
bool pyxis_disconnect(uint32_t milliseconds);

// The device moved to another network, or lost or found one.
void pyxis_network_changed(void);

// A copy for an answer to Rust.
PyxisBytes pyxis_bytes_copy(const uint8_t *_Nullable data,
                                    size_t length);

// Wipes and frees them.
void pyxis_bytes_free(PyxisBytes bytes);

#endif
