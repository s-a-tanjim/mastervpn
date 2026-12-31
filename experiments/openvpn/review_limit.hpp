#pragma once
#include <chrono>

// How long Core waits for the host's answer to one offer. A phone's answer can
// include the system replacing the VPN's settings, which alone may take 10 s.
#if defined(PYXIS_OVPN_PHONE)
inline constexpr std::chrono::seconds review_limit{25};
#else
inline constexpr std::chrono::seconds review_limit{10};
#endif
