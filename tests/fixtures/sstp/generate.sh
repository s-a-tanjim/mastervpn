#!/usr/bin/env bash
# Writes the TLS certificates of the SSTP tests beside this script (OpenSSL 3.4 or later).
# The key is public test data: never trust these authorities. The authorities' own keys are not kept.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
dates=(-not_before 20260101000000Z -not_after 21000101000000Z)

authority() { # NAME
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc -keyout "$work/$1.key" -out "$1.crt" \
    "${dates[@]}" -subj "/CN=MasterVPN test $1" \
    -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign
}

leaf() { # NAME SUBJECT-ALT-NAME USAGE DATE-ARGUMENTS...
  local name=$1 san=$2 usage=$3
  shift 3
  openssl req -new -key server.key -subj "/CN=$name" -out "$work/$name.csr"
  printf 'subjectAltName=%s\nextendedKeyUsage=%s\nbasicConstraints=critical,CA:FALSE\n' "$san" "$usage" >"$work/$name.ext"
  openssl x509 -req -in "$work/$name.csr" -CA ca.crt -CAkey "$work/ca.key" -extfile "$work/$name.ext" "$@" -out "$name.crt"
}

authority ca
authority other-ca
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out server.key
chmod 644 server.key
leaf server DNS:vpn.example.com serverAuth "${dates[@]}"
leaf other-name DNS:other.example.com serverAuth "${dates[@]}"
leaf address IP:192.0.2.10 serverAuth "${dates[@]}"
leaf client-only DNS:vpn.example.com clientAuth "${dates[@]}"
leaf expired DNS:vpn.example.com serverAuth -not_before 20200101000000Z -not_after 20210101000000Z
