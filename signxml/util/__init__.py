"""
SignXML utility functions

bytes_to_long, long_to_bytes copied from https://github.com/dlitz/pycrypto/blob/master/lib/Crypto/Util/number.py
"""

from __future__ import annotations

import math
import re
import struct
import textwrap
from base64 import b64decode, b64encode
from collections.abc import Collection, Iterator
from dataclasses import dataclass
from datetime import datetime
from os import PathLike
from typing import Any, Literal, cast, overload

import certifi
from cryptography import x509
from cryptography.hazmat.primitives import hashes, hmac
from lxml.etree import QName, _Element

from ..exceptions import InvalidCertificate

PEM_HEADER = "-----BEGIN CERTIFICATE-----"
PEM_FOOTER = "-----END CERTIFICATE-----"


class Namespace(dict):  # type: ignore[type-arg]
    def __getattr__(self, a: str) -> str:
        try:
            return cast(str, dict.__getitem__(self, a))
        except KeyError:
            raise AttributeError(a) from None


namespaces = Namespace(
    ds="http://www.w3.org/2000/09/xmldsig#",
    dsig11="http://www.w3.org/2009/xmldsig11#",
    dsig2="http://www.w3.org/2010/xmldsig2#",
    ec="http://www.w3.org/2001/10/xml-exc-c14n#",
    dsig_more="http://www.w3.org/2001/04/xmldsig-more#",
    dsig_more26="http://www.w3.org/2026/08/xmldsig-more#",
    xenc="http://www.w3.org/2001/04/xmlenc#",
    xenc11="http://www.w3.org/2009/xmlenc11#",
    xades="http://uri.etsi.org/01903/v1.3.2#",
    xades141="http://uri.etsi.org/01903/v1.4.1#",
)


def ds_tag(tag: str) -> QName:
    return QName(namespaces.ds, tag)


def dsig11_tag(tag: str) -> QName:
    return QName(namespaces.dsig11, tag)


def ec_tag(tag: str) -> QName:
    return QName(namespaces.ec, tag)


def xades_tag(tag: str) -> QName:
    return QName(namespaces.xades, tag)


def xades141_tag(tag: str) -> QName:
    return QName(namespaces.xades141, tag)


@dataclass
class SigningSettings:
    key: Any
    key_name: str | None
    key_info: Any
    always_add_key_value: bool
    cert_chain: list | None  # type: ignore[type-arg]


@overload
def ensure_bytes(x: str | bytes, encoding: str = "utf-8", none_ok: bool = False) -> bytes: ...


@overload
def ensure_bytes(x: None, encoding: str, none_ok: Literal[True]) -> None: ...


@overload
def ensure_bytes(x: None, encoding: str = "utf-8", *, none_ok: Literal[True]) -> None: ...


def ensure_bytes(x: str | bytes | None, encoding: str = "utf-8", none_ok: bool = False) -> bytes | None:
    if none_ok is True and x is None:
        return x
    if not isinstance(x, bytes):
        x = cast(str, x).encode(encoding)
    return x


@overload
def ensure_str(x: str | bytes | bytearray, encoding: str = "utf-8", none_ok: bool = False) -> str: ...


@overload
def ensure_str(x: None, encoding: str, none_ok: Literal[True]) -> None: ...


@overload
def ensure_str(x: None, encoding: str = "utf-8", *, none_ok: Literal[True]) -> None: ...


def ensure_str(x: str | bytes | bytearray | None, encoding: str = "utf-8", none_ok: bool = False) -> str | None:
    if none_ok is True and x is None:
        return x
    if not isinstance(x, str):
        x = cast("bytes | bytearray", x).decode(encoding)
    return x


def bytes_to_long(s: bytes | bytearray | memoryview | int) -> int:
    """bytes_to_long(string) : long
    Convert a byte string to a long integer.

    This is (essentially) the inverse of long_to_bytes().
    """
    if isinstance(s, int):
        # On Python 2, indexing into a bytearray returns a byte string; on Python 3, an int.
        return s
    acc = 0
    unpack = struct.unpack
    length = len(s)
    if length % 4:
        extra = 4 - length % 4
        s = b"\000" * extra + s
        length = length + extra
    for i in range(0, length, 4):
        acc = (acc << 32) + unpack(b">I", s[i : i + 4])[0]
    return acc


def long_to_bytes(n: int, blocksize: int = 0) -> bytes:
    """long_to_bytes(n:long, blocksize:int) : string
    Convert a long integer to a byte string.

    If optional blocksize is given and greater than zero, pad the front of the
    byte string with binary zeros so that the length is a multiple of
    blocksize.
    """
    # after much testing, this algorithm was deemed to be the fastest
    s = b""
    pack = struct.pack
    while n > 0:
        s = pack(b">I", n & 0xFFFFFFFF) + s
        n = n >> 32
    # strip off leading zeros
    for i in range(len(s)):
        if s[i] != b"\000"[0]:
            break
    else:
        # only happens when n == 0
        s = b"\000"
        i = 0
    s = s[i:]
    # add back some pad bytes.  this could be done more efficiently w.r.t. the
    # de-padding being done above, but sigh...
    if blocksize > 0 and len(s) % blocksize:
        s = (blocksize - len(s) % blocksize) * b"\000" + s
    return s


def bits_to_bytes_unit(num_of_bits: int) -> int:
    """bits_to_bytes_unit(num_of_bits:int) : int
    Convert the unit of measurement for the argument from bits to bytes.

    Rounds up to the nearest whole byte.
    """
    return math.ceil(num_of_bits / 8)


pem_regexp = re.compile(
    "{header}{nl}(.+?){footer}".format(header=PEM_HEADER, nl="\r{0,1}\n", footer=PEM_FOOTER), flags=re.DOTALL
)


def strip_pem_header(cert: str | bytes) -> str:
    search_res = re.search(pem_regexp, ensure_str(cert))
    if search_res:
        return search_res.group(1).replace("\r", "")
    return ensure_str(cert).replace("\r", "")


def add_pem_header(bare_base64_cert: str | bytes) -> bytes:
    bare_base64_cert = ensure_str(bare_base64_cert)
    if bare_base64_cert.startswith(PEM_HEADER):
        return bare_base64_cert.encode()
    cert_with_header = PEM_HEADER + "\n" + textwrap.fill(bare_base64_cert, 64) + "\n" + PEM_FOOTER
    return cert_with_header.encode()


def iterate_pem(certs: str | bytes) -> Iterator[str]:
    yield from re.findall(pem_regexp, ensure_str(certs))


def hmac_sha1(key: bytes, message: bytes) -> bytes:
    hasher = hmac.HMAC(key, hashes.SHA1())
    hasher.update(message)
    return hasher.finalize()


def raw_p_sha1(secret: bytes, seed: bytes, sizes: Collection[int] = ()) -> tuple[bytes, ...]:
    """
    Derive one or more keys from secret and seed.
    (See specs part 6, 6.7.5 and RFC 2246 - TLS v1.0)
    Lengths of keys will match sizes argument

    Source: https://github.com/FreeOpcUa/python-opcua
    key_sizes = (signature_key_size, symmetric_key_size, 16)
    (sigkey, key, init_vec) = p_sha1(nonce2, nonce1, key_sizes)
    """
    full_size = 0
    for size in sizes:
        full_size += size

    result = b""
    accum = seed
    while len(result) < full_size:
        accum = hmac_sha1(secret, accum)
        result += hmac_sha1(secret, accum + seed)

    parts = []
    for size in sizes:
        parts.append(result[:size])
        result = result[size:]
    return tuple(parts)


def p_sha1(client_b64_bytes: str | bytes, server_b64_bytes: str | bytes) -> str:
    client_bytes, server_bytes = b64decode(client_b64_bytes), b64decode(server_b64_bytes)
    return b64encode(raw_p_sha1(client_bytes, server_bytes, (len(client_bytes), len(server_bytes)))[0]).decode()


class X509CertChainVerifier:
    """
    Look at certs in the cert chain and add them to the store one by one.
    Return the cert at the end of the chain. That is the cert to be used by the caller for verifying.
    From https://www.w3.org/TR/xmldsig-core2/#sec-X509Data:
    "All certificates appearing in an X509Data element must relate to the validation key by either containing it
    or being part of a certification chain that terminates in a certificate containing the validation key.
    No ordering is implied by the above constraints"

    Note: SignXML no longer uses OpenSSL for certificate chain verificaiton. The CApath parameter supported by OpenSSL
    is not supported by cryptography. The CApath parameter is used to specify a directory containing CA certificates in
    PEM format. The files each contain one CA certificate. The files are looked up by the CA subject name hash value.
    See https://docs.openssl.org/master/man3/SSL_CTX_load_verify_locations/#notes. If you need CApath support, please
    contact SignXML maintainers.
    """

    def __init__(
        self,
        ca_pem_file: str | bytes | PathLike[str] | PathLike[bytes] | None = None,
        verification_time: datetime | None = None,
        ee_policy: x509.verification.ExtensionPolicy | None = None,
        ca_policy: x509.verification.ExtensionPolicy | None = None,
    ) -> None:
        if ca_pem_file is None:
            ca_pem_file = certifi.where()
        self.ca_pem_file = ca_pem_file
        self.verification_time = verification_time

        if ee_policy is not None:
            if not isinstance(ee_policy, x509.verification.ExtensionPolicy):
                raise ValueError("ee_policy must be an instance of x509.verification.ExtensionPolicy")
            self.ee_policy = ee_policy
        else:
            self.ee_policy = self.get_default_ee_policy()

        if ca_policy is not None:
            if not isinstance(ca_policy, x509.verification.ExtensionPolicy):
                raise ValueError("ca_policy must be an instance of x509.verification.ExtensionPolicy")
            self.ca_policy = ca_policy
        else:
            self.ca_policy = self.get_default_ca_policy()

    def validate_key_usage(
        self, policy: x509.verification.Policy, cert: x509.Certificate, key_usage: x509.KeyUsage
    ) -> None:
        if not key_usage.digital_signature:
            raise ValueError("certificate KeyUsage does not allow digitalSignature")

    def get_default_ee_policy(self) -> x509.verification.ExtensionPolicy:
        return x509.verification.ExtensionPolicy.permit_all().require_present(
            x509.KeyUsage,
            x509.verification.Criticality.AGNOSTIC,
            self.validate_key_usage,
        )

    def get_default_ca_policy(self) -> x509.verification.ExtensionPolicy:
        return x509.verification.ExtensionPolicy.webpki_defaults_ca()

    @property
    def store(self) -> x509.verification.Store:
        with open(self.ca_pem_file, "rb") as pems:
            certs = x509.load_pem_x509_certificates(pems.read())
        return x509.verification.Store(certs)

    @property
    def builder(self) -> x509.verification.PolicyBuilder:
        builder = x509.verification.PolicyBuilder()
        builder = builder.store(self.store)
        builder = builder.extension_policies(
            ee_policy=self.ee_policy,
            ca_policy=self.ca_policy,
        )
        if self.verification_time is not None:
            builder = builder.time(self.verification_time)
        return builder

    @property
    def verifier(self) -> x509.verification.ClientVerifier:
        return self.builder.build_client_verifier()

    def _do_verify(self, cert_chain: list[x509.Certificate]) -> x509.Certificate:
        leaf, intermediates = cert_chain[0], cert_chain[1:]
        result = self.verifier.verify(leaf=leaf, intermediates=intermediates)
        return result.chain[0]

    def verify(self, cert_chain: list[x509.Certificate]) -> x509.Certificate:
        try:
            return self._do_verify(cert_chain)
        except x509.verification.VerificationError:
            try:
                return self._do_verify(list(reversed(cert_chain)))
            except x509.verification.VerificationError as e:
                raise InvalidCertificate(e)


def _remove_sig(signature: _Element, idempotent: bool = False) -> None:
    """
    Remove the signature node from its parent, keeping any tail element.
    This is needed for eneveloped signatures.

    :param signature: Signature to remove from payload
    :type signature: XML ElementTree Element
    :param idempotent:
        If True, don't raise an error if signature is already detached from parent.
    :type idempotent: boolean
    """
    try:
        signaturep = next(signature.iterancestors())
    except StopIteration:
        if idempotent:
            return
        raise ValueError("Can't remove the root signature node")
    if signature.tail is not None:
        try:
            signatures = next(signature.itersiblings(preceding=True))
        except StopIteration:
            if signaturep.text is not None:
                signaturep.text = signaturep.text + signature.tail
            else:
                signaturep.text = signature.tail
        else:
            if signatures.tail is not None:
                signatures.tail = signatures.tail + signature.tail
            else:
                signatures.tail = signature.tail
    signaturep.remove(signature)
