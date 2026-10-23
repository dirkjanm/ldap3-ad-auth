import struct
import unittest

from Cryptodome.Cipher import ARC4
from impacket.krb5 import crypto
from impacket.krb5.gssapi import GSSAPI, KG_USAGE_ACCEPTOR_SEAL
from impacket.ntlm import (NTLMSSP_NEGOTIATE_128, NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY,
                           NTLMSSP_NEGOTIATE_KEY_EXCH, NTLMSSP_NEGOTIATE_SEAL,
                           NTLMSSP_NEGOTIATE_SIGN, SEAL, SEALKEY, SIGNKEY)
from ldap3 import ALL, Connection, NTLM, Server
from ldap3.core.exceptions import LDAPSocketReceiveError

from ldap3_ad_auth.bind import _finish, _prepare, _split_hashes
from ldap3_ad_auth.kerberos import KerberosProtection
from ldap3_ad_auth.ntlm import NtlmProtection
from ldap3_ad_auth.transport import ProtectedSocket, ProtectionError


class FragmentedSocket:
    def __init__(self, data=b''):
        self.data = data
        self.written = b''
        self.closed = False

    def recv(self, size):
        part, self.data = self.data[:min(size, 3)], self.data[min(size, 3):]
        return part

    def sendall(self, data):
        self.written += data

    def close(self):
        self.closed = True


class ProtectionTests(unittest.TestCase):
    def test_ntlm_password_and_hash_inputs(self):
        self.assertEqual(_split_hashes('password', '', ''), ('password', '', ''))
        self.assertEqual(_split_hashes(':' + 'a' * 32, '', ''),
                         ('', '', bytes.fromhex('a' * 32)))

    def test_protection_precedes_server_info(self):
        connection = Connection(Server('example.test', get_info=ALL), user='D\\u',
                                authentication=NTLM, auto_referrals=False)
        sock = FragmentedSocket()

        def open_socket(read_server_info=False):
            self.assertFalse(read_server_info)
            connection.socket = sock
            connection.closed = False

        class Context:
            def wrap(self, data):
                return b'protected:' + data

        def refresh():
            self.assertIsInstance(connection.socket, ProtectedSocket)
            connection.socket.sendall(b'rootdse')

        connection.open = open_socket
        connection.refresh_server_info = refresh
        prior_info = _prepare(connection)
        _finish(connection, prior_info, Context())
        self.assertEqual(sock.written[4:], b'protected:rootdse')
        with self.assertRaises(ProtectionError):
            connection.open()

    def test_ntlm_frames_and_tampering(self):
        flags = (NTLMSSP_NEGOTIATE_128 | NTLMSSP_NEGOTIATE_KEY_EXCH |
                 NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY |
                 NTLMSSP_NEGOTIATE_SIGN | NTLMSSP_NEGOTIATE_SEAL)
        key = b'k' * 16
        sign_key = SIGNKEY(flags, key, 'Server')
        cipher = ARC4.new(SEALKEY(flags, key, 'Server')).encrypt
        frames = []
        for seq, data in enumerate((b'first', b'second')):
            sealed, signature = SEAL(flags, sign_key, None, data, data, seq, cipher)
            token = signature.getData() + sealed
            frames.append(struct.pack('!I', len(token)) + token)
        sock = FragmentedSocket(b''.join(frames))
        wrapped = ProtectedSocket(sock, NtlmProtection(flags, key))
        wrapped.sendall(b'ldap-request')
        self.assertEqual(struct.unpack('!I', sock.written[:4])[0], len(sock.written) - 4)
        self.assertNotIn(b'ldap-request', sock.written)
        self.assertEqual(wrapped.recv(2) + wrapped.recv(20), b'first')
        self.assertEqual(wrapped.recv(20), b'second')
        sock.data = frames[0]
        with self.assertRaises(ProtectionError):
            wrapped.recv(20)
        replay = FragmentedSocket(frames[0])
        with self.assertRaises(ProtectionError):
            ProtectedSocket(replay, NtlmProtection(flags, b'x' * 16)).recv(20)
        self.assertTrue(replay.closed)
        altered = bytearray(frames[0])
        altered[-1] ^= 1
        with self.assertRaises(ProtectionError):
            ProtectedSocket(FragmentedSocket(bytes(altered)), NtlmProtection(flags, key)).recv(20)

    def test_kerberos_aes_receive(self):
        cipher = crypto._enctype_table[18]
        key = crypto.Key(18, b'k' * 32)
        gss = GSSAPI(cipher)
        header = gss.WRAP()
        header['Flags'] = 3
        header['EC'] = 0
        header['RRC'] = 0
        header['SND_SEQ'] = struct.pack('>Q', 0)
        sealed = gss.cipherType().encrypt(key, KG_USAGE_ACCEPTOR_SEAL,
                                          b'ldap-pdu' + header.getData(), None)
        header['RRC'] = 28
        token = header.getData() + gss.rotate(sealed, 28)
        context = KerberosProtection(cipher, key)
        self.assertEqual(context.unwrap_and_verify(token), b'ldap-pdu')
        with self.assertRaises(ProtectionError):
            context.unwrap_and_verify(token)
        changed = bytearray(token)
        changed[-1] ^= 1
        with self.assertRaises(ProtectionError):
            KerberosProtection(cipher, key).unwrap_and_verify(bytes(changed))

    def test_kerberos_rc4_receive(self):
        cipher = crypto._enctype_table[23]
        key = crypto.Key(23, b'k' * 16)
        gss = GSSAPI(cipher)
        body, header = gss.GSS_Wrap_LDAP(key, b'ldap-pdu', 0, direction='accept')
        token = header + body
        context = KerberosProtection(cipher, key)
        self.assertEqual(context.unwrap_and_verify(token), b'ldap-pdu')
        with self.assertRaises(ProtectionError):
            context.unwrap_and_verify(token)
        changed = bytearray(token)
        changed[-1] ^= 1
        with self.assertRaises(ProtectionError):
            KerberosProtection(cipher, key).unwrap_and_verify(bytes(changed))

    def test_frame_limits(self):
        context = NtlmProtection(NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY |
                                 NTLMSSP_NEGOTIATE_SIGN | NTLMSSP_NEGOTIATE_SEAL,
                                 b'k' * 16)
        for data in (b'\x00\x00\x00\x00', b'\xff\xff\xff\xff', b'\x00\x00'):
            sock = FragmentedSocket(data)
            with self.assertRaises(ProtectionError):
                ProtectedSocket(sock, context).recv(10)
            self.assertTrue(sock.closed)

    def test_ldap3_receives_protection_failure_as_socket_error(self):
        connection = Connection(Server('example.test'), auto_referrals=False)
        sock = FragmentedSocket(b'\x00\x00\x00\x00')
        connection.socket = ProtectedSocket(sock, object())
        connection.closed = False
        with self.assertRaises(LDAPSocketReceiveError):
            connection.strategy.receiving()
        self.assertTrue(sock.closed)

    def test_context_failures_close_the_socket(self):
        class BrokenContext:
            def wrap(self, data):
                raise ValueError('failed to wrap')

            def unwrap_and_verify(self, token):
                raise ValueError('failed to unwrap')

        send_socket = FragmentedSocket()
        with self.assertRaises(ProtectionError):
            ProtectedSocket(send_socket, BrokenContext()).sendall(b'ldap-request')
        self.assertTrue(send_socket.closed)

        recv_socket = FragmentedSocket(b'\x00\x00\x00\x01x')
        with self.assertRaises(ProtectionError):
            ProtectedSocket(recv_socket, BrokenContext()).recv(10)
        self.assertTrue(recv_socket.closed)


if __name__ == '__main__':
    unittest.main()
