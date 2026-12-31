/* build-openvpn.sh links this with a phone's libraries. */
#include "adapter.h"

int main(void) { return pyxis_ovpn_abi_version() != 0 ? 0 : 1; }
