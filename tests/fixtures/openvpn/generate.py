"""Regenerate synthetic PUBLIC test credentials with Python cryptography.

These private keys are intentionally committed. Never use them for a VPN.
Existing RSA keys are reused to keep regeneration stable; Ed25519/EC test keys
are deterministic. Certificate signatures may change for ECDSA issuers.
"""
from datetime import datetime, timezone
from hashlib import sha256
from base64 import b64encode
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID as EKU, NameOID, ObjectIdentifier

ROOT = Path(__file__).parent
START = datetime(2020, 1, 1, tzinfo=timezone.utc)
END = datetime(2050, 1, 1, tzinfo=timezone.utc)
issuer_key = ed25519.Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'MasterVPN public test issuer')])


def certificate(name, key, *, ca=False, eku=EKU.CLIENT_AUTH, digital=True,
                start=START, end=END, unknown=False, malformed=False):
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Public test ' + name)])
    builder = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer)
               .public_key(key.public_key()).serial_number(int.from_bytes(sha256(name.encode()).digest()[:16], 'big'))
               .not_valid_before(start).not_valid_after(end)
               .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
    usage = (x509.UnrecognizedExtension(ObjectIdentifier('2.5.29.15'), b'\x05\x00') if malformed else
             x509.KeyUsage(digital_signature=digital, content_commitment=False, key_encipherment=not digital,
                           data_encipherment=False, key_agreement=False, key_cert_sign=ca,
                           crl_sign=ca, encipher_only=None, decipher_only=None))
    builder = builder.add_extension(usage, critical=True)
    if eku:
        builder = builder.add_extension(x509.ExtendedKeyUsage([eku]), critical=False)
    if unknown:
        builder = builder.add_extension(x509.UnrecognizedExtension(ObjectIdentifier('1.2.3.4'), b'\x05\x00'), critical=True)
    cert = builder.sign(issuer_key, algorithm=None)
    (ROOT / (name + '.crt')).write_bytes(cert.public_bytes(ser.Encoding.PEM))


def save_key(name, key, form=ser.PrivateFormat.PKCS8):
    (ROOT / (name + '.key')).write_bytes(key.private_bytes(ser.Encoding.PEM, form, ser.NoEncryption()))


for name, key in [('ed25519', ed25519.Ed25519PrivateKey.from_private_bytes(bytes(range(1, 33)))),
                  ('p256', ec.derive_private_key(42, ec.SECP256R1())),
                  ('p384', ec.derive_private_key(43, ec.SECP384R1())),
                  ('p521', ec.derive_private_key(44, ec.SECP521R1()))]:
    save_key(name, key)
    certificate(name, key)
    if name == 'p256':
        save_key('p256-sec1', key, ser.PrivateFormat.TraditionalOpenSSL)
    if name == 'ed25519':
        for case, options in [('server-only', {'eku': EKU.SERVER_AUTH}), ('wrong-usage', {'digital': False}),
                              ('expired', {'end': datetime(2021, 1, 1, tzinfo=timezone.utc)}),
                              ('future', {'start': datetime(2040, 1, 1, tzinfo=timezone.utc)}),
                              ('unknown-critical', {'unknown': True}), ('malformed-usage', {'malformed': True}),
                              ('unrestricted', {'eku': None})]:
            certificate(case, key, **options)
for name, bits in [('rsa', 2048), ('rsa-weak', 1024)]:
    path = ROOT / (name + '.key')
    key = ser.load_pem_private_key(path.read_bytes(), None) if path.exists() else rsa.generate_private_key(public_exponent=65537, key_size=bits)
    save_key(name, key)
    certificate(name, key)
    if name == 'rsa':
        save_key('rsa-pkcs1', key, ser.PrivateFormat.TraditionalOpenSSL)
    else:
        certificate('weak-ca', key, ca=True, eku=EKU.SERVER_AUTH)
certificate('client-ca', issuer_key, ca=True, eku=EKU.CLIENT_AUTH)
certificate('server-ca', issuer_key, ca=True, eku=EKU.SERVER_AUTH)

# Revocation lists from the same issuer; `expired.crl` ended in 2021.
for name, end in [('current', END), ('expired', datetime(2021, 1, 1, tzinfo=timezone.utc))]:
    revoked = (x509.RevokedCertificateBuilder().serial_number(42).revocation_date(START).build())
    crl = (x509.CertificateRevocationListBuilder().issuer_name(issuer).last_update(START)
           .next_update(end).add_revoked_certificate(revoked).sign(issuer_key, algorithm=None))
    (ROOT / (name + '.crl')).write_bytes(crl.public_bytes(ser.Encoding.PEM))

# Preserve well-formed DER while adding a duplicate extension. This changes the
# signature too; import checks extensions, while trust-path signatures belong to
# connection-time verification. This helper only operates on generated fixtures.
def tlv(tag, body):
    n = len(body)
    length = bytes([n]) if n < 128 else (bytes([0x80 + (n.bit_length() + 7) // 8]) + n.to_bytes((n.bit_length() + 7) // 8, 'big'))
    return bytes([tag]) + length + body


def split(data):
    result = []
    while data:
        tag, first = data[0], data[1]
        width = first & 0x7f if first & 0x80 else 0
        length = int.from_bytes(data[2:2+width], 'big') if width else first
        offset = 2 + width
        result.append((tag, data[offset:offset+length]))
        data = data[offset+length:]
    return result


raw = x509.load_pem_x509_certificate((ROOT / 'ed25519.crt').read_bytes()).public_bytes(ser.Encoding.DER)
outer = split(split(raw)[0][1])
tbs = split(outer[0][1])
assert tbs[-1][0] == 0xa3
extensions = split(split(tbs[-1][1])[0][1])
extensions.append(extensions[0])
tbs[-1] = (0xa3, tlv(0x30, b''.join(tlv(*part) for part in extensions)))
outer[0] = (0x30, b''.join(tlv(*part) for part in tbs))
def write_pem(name, der, label=b'CERTIFICATE'):
    encoded = b64encode(der)
    (ROOT / name).write_bytes(b'-----BEGIN ' + label + b'-----\n' + b'\n'.join(encoded[i:i+64] for i in range(0, len(encoded), 64)) + b'\n-----END ' + label + b'-----\n')


write_pem('duplicate-extension.crt', tlv(0x30, b''.join(tlv(*part) for part in outer)))

# X.509 v1: no version field and no extensions, as older SoftEther/VPN Gate
# profiles ship. cryptography always writes v3, so drop the version and re-sign
# the shorter TBSCertificate; unlike the fixture above, its signature is valid.
v1_key = ed25519.Ed25519PrivateKey.from_private_bytes(bytes(range(1, 33)))
v1 = (x509.CertificateBuilder()
      .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Public test v1')]))
      .issuer_name(issuer).public_key(v1_key.public_key())
      .serial_number(int.from_bytes(sha256(b'v1').digest()[:16], 'big'))
      .not_valid_before(START).not_valid_after(END)
      .sign(issuer_key, algorithm=None).public_bytes(ser.Encoding.DER))
outer = split(split(v1)[0][1])
tbs = split(outer[0][1])
assert tbs[0][0] == 0xa0 and all(tag != 0xa3 for tag, _ in tbs)
body = tlv(0x30, b''.join(tlv(*part) for part in tbs[1:]))
write_pem('v1.crt', tlv(0x30, body + tlv(*outer[1]) + tlv(0x03, b'\x00' + issuer_key.sign(body))))

# A v1 revocation list, as `openssl ca -gencrl` writes without `crlnumber`:
# `current.crl` without its version, signed again.
outer = split(split(x509.load_pem_x509_crl((ROOT / 'current.crl').read_bytes()).public_bytes(ser.Encoding.DER))[0][1])
tbs = split(outer[0][1])
assert tbs[0] == (0x02, b'\x01') and all(tag != 0xa0 for tag, _ in tbs)
body = tlv(0x30, b''.join(tlv(*part) for part in tbs[1:]))
write_pem('v1.crl', tlv(0x30, body + tlv(*outer[1]) + tlv(0x03, b'\x00' + issuer_key.sign(body))), b'X509 CRL')
print('Generated public test certificates and intentionally disclosed test keys.')
