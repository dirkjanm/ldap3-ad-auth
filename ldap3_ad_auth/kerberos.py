"""Kerberos GSS wrap tokens with explicit receive integrity and sequence checks."""

import hashlib
import hmac
import struct

from Cryptodome.Cipher import ARC4
from impacket.krb5.gssapi import GSSAPI, KG_USAGE_ACCEPTOR_SEAL, KRB_OID

from .transport import ProtectionError


def _md5_mac(key, data):
    return hmac.new(key, data, 'md5').digest()


def _rc4_payload(token):
    if not token or token[0] != 0x60 or len(token) < 2:
        raise ProtectionError('invalid Kerberos RC4 token')
    first = token[1]
    if first < 0x80:
        length, start = first, 2
    else:
        count = first & 0x7f
        if not 1 <= count <= 4 or len(token) < 2 + count:
            raise ProtectionError('invalid Kerberos token length')
        length = int.from_bytes(token[2:2 + count], 'big')
        start = 2 + count
    if length != len(token) - start or token[start:start + len(KRB_OID)] != KRB_OID:
        raise ProtectionError('invalid Kerberos token envelope')
    return token[start + len(KRB_OID):]


class KerberosProtection:
    def __init__(self, cipher, session_key):
        self.gss = GSSAPI(cipher)
        self.key = session_key
        self.rc4 = cipher.enctype == 23
        self.send_sequence = 0
        self.recv_sequence = 0

    def wrap(self, data):
        body, header = self.gss.GSS_Wrap_LDAP(self.key, data, self.send_sequence)
        self.send_sequence += 1
        return header + body

    def unwrap_and_verify(self, token):
        if self.rc4:
            plain = self._unwrap_rc4(token)
        else:
            plain = self._unwrap_aes(token)
        self.recv_sequence += 1
        return plain

    def _unwrap_aes(self, token):
        if len(token) < 44 or token[:2] != b'\x05\x04' or token[3] != 0xff:
            raise ProtectionError('invalid Kerberos AES wrap header')
        flags = token[2]
        if flags & 3 != 3 or flags & ~7:
            raise ProtectionError('wrong Kerberos token direction or protection')
        if int.from_bytes(token[8:16], 'big') != self.recv_sequence:
            raise ProtectionError('wrong Kerberos receive sequence')
        ec, rrc = struct.unpack('!HH', token[4:8])
        ciphertext = token[16:]
        if ec > len(ciphertext) or not ciphertext:
            raise ProtectionError('invalid Kerberos token padding')
        try:
            rotated = self.gss.unrotate(ciphertext, rrc + ec)
            clear = self.gss.cipherType().decrypt(self.key, KG_USAGE_ACCEPTOR_SEAL, rotated)
        except Exception as exc:
            raise ProtectionError('invalid Kerberos AES token integrity') from exc
        if len(clear) < 16 + ec:
            raise ProtectionError('short Kerberos AES plaintext')
        inner = clear[-16:]
        if inner != token[:6] + b'\x00\x00' + token[8:16]:
            raise ProtectionError('Kerberos AES wrap headers differ')
        return clear[:-(16 + ec)]

    def _unwrap_rc4(self, token):
        payload = _rc4_payload(token)
        if len(payload) < 34 or payload[:8] != b'\x02\x01\x11\x00\x10\x00\xff\xff':
            raise ProtectionError('invalid Kerberos RC4 wrap header')
        key = self.key.contents
        checksum = payload[16:24]
        sequence_key = _md5_mac(_md5_mac(key, struct.pack('<I', 0)), checksum)
        sequence = ARC4.new(sequence_key).decrypt(payload[8:16])
        if sequence != struct.pack('>I', self.recv_sequence) + b'\xff' * 4:
            raise ProtectionError('wrong Kerberos receive sequence or direction')
        crypt_key = bytes(byte ^ 0xf0 for byte in key)
        crypt_key = _md5_mac(_md5_mac(crypt_key, struct.pack('<I', 0)), sequence[:4])
        clear = ARC4.new(crypt_key).decrypt(payload[24:])
        if len(clear) < 10:
            raise ProtectionError('short Kerberos RC4 plaintext')
        confounder, padded = clear[:8], clear[8:]
        expected = _md5_mac(_md5_mac(key, b'signaturekey\x00'),
                            hashlib.md5(struct.pack('<I', 13) + payload[:8] +
                                        confounder + padded).digest())[:8]
        if not hmac.compare_digest(checksum, expected):
            raise ProtectionError('invalid Kerberos RC4 token integrity')
        pad = padded[-1]
        if not 1 <= pad <= 8 or padded[-pad:] != bytes([pad]) * pad:
            raise ProtectionError('invalid Kerberos RC4 padding')
        return padded[:-pad]
