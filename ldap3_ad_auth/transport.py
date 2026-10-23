"""Framed SASL protection between ldap3's SYNC strategy and its socket."""

import struct


MAX_FRAME = 16 * 1024 * 1024


class ProtectionError(OSError):
    """Authentication or integrity protection failed."""


class ProtectedSocket:
    def __init__(self, sock, context):
        self._sock = sock
        self._context = context
        self._plain = b''

    def __getattr__(self, name):
        if name in ('close', 'getpeername', 'getsockname', 'settimeout',
                    'gettimeout', 'shutdown', 'fileno', 'family', 'type', 'proto'):
            return getattr(self._sock, name)
        raise AttributeError(name)

    def sendall(self, data, *args, **kwargs):
        try:
            if not data or len(data) > MAX_FRAME:
                raise ProtectionError('invalid LDAP message size')
            token = self._context.wrap(data)
            if not token or len(token) > MAX_FRAME:
                raise ProtectionError('invalid protected message size')
            self._sock.sendall(struct.pack('!I', len(token)) + token, *args, **kwargs)
        except Exception as exc:
            self._sock.close()
            if isinstance(exc, OSError):
                raise
            raise ProtectionError('could not protect LDAP message') from exc

    def _exact(self, size):
        chunks = bytearray()
        while len(chunks) < size:
            part = self._sock.recv(size - len(chunks))
            if not part:
                raise ProtectionError('truncated protected LDAP message')
            chunks.extend(part)
        return bytes(chunks)

    def recv(self, size, *args, **kwargs):
        try:
            if args or kwargs or size <= 0:
                raise ProtectionError('unsupported protected socket read')
            if not self._plain:
                length = struct.unpack('!I', self._exact(4))[0]
                if not 1 <= length <= MAX_FRAME:
                    raise ProtectionError('invalid protected LDAP frame length')
                self._plain = self._context.unwrap_and_verify(self._exact(length))
                if not self._plain:
                    raise ProtectionError('empty protected LDAP message')
            result, self._plain = self._plain[:size], self._plain[size:]
            return result
        except Exception as exc:
            self._sock.close()
            if isinstance(exc, OSError):
                raise
            raise ProtectionError('could not verify protected LDAP message') from exc
