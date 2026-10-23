"""TLS server-end-point binding, adapted from BloodHound.py's MIT code."""

import hashlib
import ssl
import struct

from cryptography import x509
from cryptography.hazmat.primitives import hashes

from .transport import ProtectionError


def channel_bindings(connection):
    sock = connection.socket
    if not isinstance(sock, ssl.SSLSocket):
        raise ProtectionError('channel binding requires a TLS socket')
    peer_der = sock.getpeercert(binary_form=True)
    if not peer_der:
        raise ProtectionError('LDAPS peer certificate is missing')
    signature_hash = x509.load_der_x509_certificate(peer_der).signature_hash_algorithm
    if signature_hash is None:
        raise ProtectionError('unsupported certificate signature hash')
    hash_type = hashes.SHA256() if isinstance(signature_hash, (hashes.MD5, hashes.SHA1)) else signature_hash
    digest = hashlib.new(hash_type.name, peer_der).digest()
    application_data = b'tls-server-end-point:' + digest
    gss_bindings = b'\x00' * 16 + struct.pack('<I', len(application_data)) + application_data
    return hashlib.md5(gss_bindings).digest()
