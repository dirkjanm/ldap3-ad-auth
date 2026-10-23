"""NTLM session protection using Impacket's NTLM primitives."""

import hmac

from Cryptodome.Cipher import ARC4
from impacket.ntlm import (NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY,
                           NTLMSSP_NEGOTIATE_SEAL, NTLMSSP_NEGOTIATE_SIGN,
                           SEAL, SEALKEY, SIGN, SIGNKEY)

from .transport import ProtectionError


class NtlmProtection:
    def __init__(self, flags, session_key):
        required = (NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY |
                    NTLMSSP_NEGOTIATE_SIGN | NTLMSSP_NEGOTIATE_SEAL)
        if flags & required != required or len(session_key) != 16:
            raise ProtectionError('NTLM signing and sealing were not negotiated')
        self.flags = flags
        self.send_key = SIGNKEY(flags, session_key, 'Client')
        self.recv_key = SIGNKEY(flags, session_key, 'Server')
        self.send_cipher = ARC4.new(SEALKEY(flags, session_key, 'Client')).encrypt
        self.recv_cipher = ARC4.new(SEALKEY(flags, session_key, 'Server')).encrypt
        self.send_sequence = 0
        self.recv_sequence = 0

    def wrap(self, data):
        sealed, signature = SEAL(self.flags, self.send_key, None, data, data,
                                 self.send_sequence, self.send_cipher)
        self.send_sequence += 1
        return signature.getData() + sealed

    def unwrap_and_verify(self, token):
        if len(token) < 17:
            raise ProtectionError('short NTLM protected message')
        received, sealed = token[:16], token[16:]
        plain = self.recv_cipher(sealed)
        expected = SIGN(self.flags, self.recv_key, plain,
                        self.recv_sequence, self.recv_cipher).getData()
        if not hmac.compare_digest(received, expected):
            raise ProtectionError('invalid NTLM message signature or sequence')
        self.recv_sequence += 1
        return plain
