"""Manual AD binds that leave ldap3 in charge of subsequent LDAP operations."""

import datetime

from impacket.krb5 import constants
from impacket.krb5.asn1 import AP_REQ, Authenticator, TGS_REP, seq_set
from impacket.krb5.gssapi import (CheckSumField, GSS_C_CONF_FLAG,
                                  GSS_C_INTEG_FLAG, GSS_C_REPLAY_FLAG,
                                  GSS_C_SEQUENCE_FLAG)
from impacket.krb5.kerberosv5 import getKerberosTGT, getKerberosTGS
from impacket.krb5.types import KerberosTime, Principal, Ticket
from impacket.ntlm import (NTLMAuthChallenge, NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY,
                           NTLMSSP_NEGOTIATE_SEAL, NTLMSSP_NEGOTIATE_SIGN,
                           getNTLMSSPType1, getNTLMSSPType3)
from impacket.spnego import SPNEGO_NegTokenInit, TypesMech
from ldap3 import KERBEROS, NONE, SASL, SYNC
from ldap3.operation.bind import bind_operation
from ldap3.protocol.rfc4511 import (AuthenticationChoice, BindRequest,
                                    SicilyNegotiate, SicilyPackageDiscovery,
                                    SicilyResponse, Version)
from pyasn1.codec.der import decoder, encoder
from pyasn1.type.univ import noValue

from .cbt import channel_bindings
from .kerberos import KerberosProtection
from .ntlm import NtlmProtection
from .transport import ProtectedSocket, ProtectionError


def _prepare(connection):
    if connection.strategy_type != SYNC or connection.auto_referrals or connection.bound:
        raise ProtectionError('requires an unbound SYNC connection with auto_referrals=False')
    if connection.server is None or connection.socket is not None:
        raise ProtectionError('requires a new LDAP connection')
    previous_info = connection.server.get_info
    connection.server.get_info = NONE
    try:
        connection.open(read_server_info=False)
    except Exception:
        connection.server.get_info = previous_info
        raise
    return previous_info


def _finish(connection, previous_info, context):
    if context is not None:
        connection.socket = ProtectedSocket(connection.socket, context)
    connection.bound = True
    connection.server.get_info = previous_info
    if previous_info != NONE:
        connection.refresh_server_info()
    original_send = connection.send

    def protected_send(message_type, *args, **kwargs):
        if message_type == 'bindRequest':
            raise ProtectionError('rebind requires a new protected connection')
        return original_send(message_type, *args, **kwargs)

    def no_reconnect(*args, **kwargs):
        raise ProtectionError('open a new connection and perform a new protected bind')

    connection.send = protected_send
    connection.open = no_reconnect
    connection.bind = no_reconnect
    connection.rebind = no_reconnect
    connection.start_tls = no_reconnect
    return connection


def _abort(connection, previous_info):
    connection.server.get_info = previous_info
    if connection.socket is not None:
        connection.socket.close()
    connection.socket = None
    connection.bound = False
    connection.closed = True


def _send(connection, request):
    response = connection.post_send_single_response(connection.send('bindRequest', request, None))[0]
    connection.result = response
    if response['result'] != 0:
        raise ProtectionError('LDAP bind failed with result %s' % response['result'])
    return response


def _sicily(connection, kind, value=b''):
    request = BindRequest()
    request['version'] = Version(connection.version)
    request['name'] = 'NTLM' if kind == 'sicilyNegotiate' else ''
    choices = {
        'sicilyPackageDiscovery': SicilyPackageDiscovery,
        'sicilyNegotiate': SicilyNegotiate,
        'sicilyResponse': SicilyResponse,
    }
    request['authentication'] = AuthenticationChoice().setComponentByName(kind, choices[kind](value))
    return _send(connection, request)


def _split_hashes(password, lm_hash, nt_hash):
    if not nt_hash and isinstance(password, str) and ':' in password:
        lm_hash, nt_hash = password.split(':', 1)
        password = ''
    if nt_hash:
        if len(nt_hash) != 32 or (lm_hash and len(lm_hash) != 32):
            raise ValueError('NTLM hashes must contain 32 hex characters')
        return '', bytes.fromhex(lm_hash) if lm_hash else '', bytes.fromhex(nt_hash)
    return password or '', '', ''


def bind_ntlm(connection, *, domain=None, username=None, password=None,
              lm_hash='', nt_hash=''):
    """Bind with NTLMv2 and CBT on LDAPS, or signing/sealing on LDAP."""
    if domain is None or username is None:
        domain, username = connection.user.split('\\', 1)
    password, lm_hash, nt_hash = _split_hashes(password if password is not None else connection.password,
                                               lm_hash, nt_hash)
    previous_info = _prepare(connection)
    try:
        tls = connection.server.ssl
        cbt = channel_bindings(connection) if tls else b''
        packages = (_sicily(connection, 'sicilyPackageDiscovery').get('server_creds') or b'').split(b';')
        if b'NTLM' not in packages:
            raise ProtectionError('server does not offer NTLM')
        type1 = getNTLMSSPType1('', domain, signingRequired=not tls)
        challenge = _sicily(connection, 'sicilyNegotiate', type1.getData())['server_creds']
        if not challenge:
            raise ProtectionError('server did not supply an NTLM challenge')
        if not tls:
            required = (NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY |
                        NTLMSSP_NEGOTIATE_SIGN | NTLMSSP_NEGOTIATE_SEAL)
            if NTLMAuthChallenge(challenge)['flags'] & required != required:
                raise ProtectionError('server refused NTLM signing and sealing')
        type3, session_key = getNTLMSSPType3(type1, challenge, username, password,
                                             domain, lm_hash, nt_hash,
                                             channel_binding_value=cbt, service='ldap')
        context = None if tls else NtlmProtection(type3['flags'], session_key)
        _sicily(connection, 'sicilyResponse', type3.getData())
        return _finish(connection, previous_info, context)
    except Exception:
        _abort(connection, previous_info)
        raise


def _ticket(username, domain, user_domain, password, lm_hash, nt_hash, aes_key,
            kdc, tgt, tgs, hostname):
    if tgs is not None:
        if isinstance(tgs, dict):
            return tgs['KDC_REP'], tgs['cipher'], tgs['sessionKey']
        return tgs[0], tgs[1], tgs[3]
    if tgt is None:
        principal = Principal(username, type=constants.PrincipalNameType.NT_PRINCIPAL.value)
        rep, cipher, _, key = getKerberosTGT(principal, password, user_domain,
                                             lm_hash, nt_hash, aes_key, kdc)
    elif isinstance(tgt, dict):
        rep, cipher, key = tgt['KDC_REP'], tgt['cipher'], tgt['sessionKey']
    else:
        rep, cipher, _, key = tgt
    service = Principal('ldap/%s' % hostname,
                        type=constants.PrincipalNameType.NT_SRV_INST.value)
    rep, cipher, _, key = getKerberosTGS(service, domain, kdc, rep, cipher, key)
    return rep, cipher, key


def _kerberos_blob(username, user_domain, ticket_rep, cipher, session_key, cbt, tls):
    # Adapted from the MIT-licensed BloodHound.py and krbrelayx Kerberos binds.
    spnego = SPNEGO_NegTokenInit()
    spnego['MechTypes'] = [TypesMech['MS KRB5 - Microsoft Kerberos 5']]
    ticket_asn1 = decoder.decode(ticket_rep, asn1Spec=TGS_REP())[0]
    ticket = Ticket()
    ticket.from_asn1(ticket_asn1['ticket'])
    request = AP_REQ()
    request['pvno'] = 5
    request['msg-type'] = int(constants.ApplicationTagNumbers.AP_REQ.value)
    request['ap-options'] = constants.encodeFlags([])
    seq_set(request, 'ticket', ticket.to_asn1)
    authenticator = Authenticator()
    authenticator['authenticator-vno'] = 5
    authenticator['crealm'] = user_domain
    principal = Principal(username, type=constants.PrincipalNameType.NT_PRINCIPAL.value)
    seq_set(authenticator, 'cname', principal.components_to_asn1)
    now = datetime.datetime.now(datetime.timezone.utc)
    authenticator['cusec'] = now.microsecond
    authenticator['ctime'] = KerberosTime.to_asn1(now)
    authenticator['cksum'] = noValue
    authenticator['cksum']['cksumtype'] = 0x8003
    checksum = CheckSumField()
    checksum['Lgth'] = 16
    if cbt:
        checksum['Bnd'] = cbt
    if not tls:
        checksum['Flags'] = (GSS_C_SEQUENCE_FLAG | GSS_C_REPLAY_FLAG |
                             GSS_C_CONF_FLAG | GSS_C_INTEG_FLAG)
    authenticator['cksum']['checksum'] = checksum.getData()
    request['authenticator'] = noValue
    request['authenticator']['etype'] = cipher.enctype
    request['authenticator']['cipher'] = cipher.encrypt(session_key, 11,
                                                         encoder.encode(authenticator), None)
    spnego['MechToken'] = encoder.encode(request)
    return spnego.getData()


def bind_kerberos(connection, *, hostname, domain, username, user_domain=None,
                  password='', lm_hash='', nt_hash='', aes_key='', kdc=None,
                  tgt=None, tgs=None):
    """Bind with a Kerberos ticket and protect plain LDAP with GSS sealing."""
    user_domain = user_domain or domain
    password, lm_hash, nt_hash = _split_hashes(password, lm_hash, nt_hash)
    previous_info = _prepare(connection)
    try:
        tls = connection.server.ssl
        cbt = channel_bindings(connection) if tls else b''
        rep, cipher, key = _ticket(username, domain, user_domain, password,
                                   lm_hash, nt_hash, aes_key, kdc, tgt, tgs, hostname)
        blob = _kerberos_blob(username, user_domain, rep, cipher, key, cbt, tls)
        request = bind_operation(connection.version, SASL, None, None, KERBEROS, blob)
        _send(connection, request)
        context = None if tls else KerberosProtection(cipher, key)
        return _finish(connection, previous_info, context)
    except Exception:
        _abort(connection, previous_info)
        raise
