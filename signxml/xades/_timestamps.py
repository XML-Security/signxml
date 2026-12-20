"""XAdES baseline signature timestamps (ETSI EN 319 132-1, clauses 4.5, 5.3 and 6.3)."""

from __future__ import annotations

from base64 import b64decode, b64encode
from datetime import datetime, timedelta, timezone
from email import policy
from typing import TYPE_CHECKING, Literal

import tsp_client
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding
from lxml.etree import SubElement, _Element
from tsp_client.exceptions import InvalidInput as TSPInvalidInput
from tsp_client.exceptions import TSPClientError

from ..algorithms import CanonicalizationMethod, DigestAlgorithm
from ..exceptions import InvalidCertificate, InvalidInput, InvalidSignature
from ..processor import XMLSignatureProcessor
from ..util import SigningSettings, add_pem_header, ds_tag, ec_tag, namespaces, xades_tag
from ..verifier import XMLVerifier

if TYPE_CHECKING:
    from .xades import XAdESSignatureConfiguration

_TIMESTAMP_C14N = CanonicalizationMethod.EXCLUSIVE_XML_CANONICALIZATION_1_0
_DER = "http://uri.etsi.org/01903/v1.2.2#DER"


def _one(parent: _Element, path: str) -> _Element:
    nodes = parent.findall(path, namespaces)
    if len(nodes) != 1:
        raise InvalidInput(f"Expected one {path} for XAdES B-T")
    return nodes[0]


def _check_baseline(
    signature: _Element,
    properties: _Element,
    certificate: x509.Certificate,
    *,
    allow_legacy_signing_certificate: bool = False,
) -> _Element:
    # Match SignedProperties by Id. The signer adds timestamps under its parent
    # QualifyingProperties element, and the verifier looks for them there.
    if signature.find("ds:Object/xades:QualifyingPropertiesReference", namespaces) is not None:
        raise InvalidInput("XAdES B-T requires directly incorporated qualifying properties")
    qualifying = _one(signature, "ds:Object/xades:QualifyingProperties")
    signed = _one(qualifying, "xades:SignedProperties")
    if not properties.get("Id") or signed.get("Id") != properties.get("Id"):
        raise InvalidInput("Unexpected SignedProperties for XAdES B-T")
    data = _one(signature, "ds:KeyInfo/ds:X509Data")
    der = certificate.public_bytes(Encoding.DER)
    if not any(b64decode(node.text or "") == der for node in data.findall(ds_tag("X509Certificate"))):
        raise InvalidInput("XAdES B-T requires the signing certificate in KeyInfo")

    props = _one(properties, "xades:SignedSignatureProperties")
    time = _one(props, "xades:SigningTime")
    try:
        claimed_time = datetime.fromisoformat((time.text or "").replace("Z", "+00:00"))
    except ValueError as exc:
        raise InvalidInput("Invalid XAdES SigningTime") from exc
    if claimed_time.utcoffset() != timedelta(0):
        raise InvalidInput("XAdES B-T requires a UTC SigningTime")
    cert_property = "SigningCertificateV2"
    if allow_legacy_signing_certificate is True and props.find(xades_tag("SigningCertificate")) is not None:
        cert_property = "SigningCertificate"
    certs = _one(props, f"xades:{cert_property}").findall(xades_tag("Cert"))
    if not certs or any("URI" in node.attrib for node in certs):
        raise InvalidInput(f"Expected {cert_property} certificate digests without URI attributes")
    # Clause 5.2.2 reserves the first reference for the signing certificate.
    # Later references can use different digest algorithms.
    for cert in certs[1:]:
        digest = _one(cert, "xades:CertDigest")
        algorithm = DigestAlgorithm(_one(digest, "ds:DigestMethod").get("Algorithm"))
        value = b64decode(_one(digest, "ds:DigestValue").text or "")
        if value == certificate.fingerprint(algorithm.implementation()):
            raise InvalidInput(f"Duplicate signing certificate reference in {cert_property}")
    for property_name in ("SigningCertificate", "SigningCertificateV2", "SignerRole", "SignatureProductionPlace"):
        if property_name == cert_property:
            continue
        if props.find(xades_tag(property_name)) is not None:
            raise InvalidInput(f"{property_name} is not allowed in XAdES B-T")

    # Every reference except SignedProperties needs its own format, including a signed KeyInfo.
    refs = signature.findall("ds:SignedInfo/ds:Reference", namespaces)
    ids = [ref.get("Id") for ref in refs if ref.get("URI") != f"#{properties.get('Id')}"]
    formats = properties.findall("xades:SignedDataObjectProperties/xades:DataObjectFormat", namespaces)
    if not ids or not all(ids) or len(set(ids)) != len(ids) or len(formats) != len(ids):
        raise InvalidInput("Expected a DataObjectFormat for each signed data object")
    if {fmt.get("ObjectReference") for fmt in formats} != {f"#{ref_id}" for ref_id in ids}:
        raise InvalidInput("DataObjectFormat does not match the signed references")
    for fmt in formats:
        mime_type = _one(fmt, "xades:MimeType").text or ""
        try:
            content_type = policy.default.header_factory("Content-Type", mime_type)
        except (ValueError, RecursionError) as exc:
            raise InvalidInput("Invalid MimeType in DataObjectFormat") from exc
        # The email parser can fall back to text/plain when it encounters malformed input.
        if content_type.defects or not mime_type.isascii() or "*" in (content_type.maintype, content_type.subtype):
            raise InvalidInput("Invalid MimeType in DataObjectFormat")
    return qualifying


def _check_time(certificate: x509.Certificate, instant: datetime) -> None:
    if not certificate.not_valid_before_utc <= instant <= certificate.not_valid_after_utc:
        raise InvalidCertificate("Signature timestamp outside the signing certificate validity period")


def _signing_certificate(signing_settings: SigningSettings) -> x509.Certificate:
    if not signing_settings.cert_chain:
        raise InvalidInput("XAdES requires a signing certificate")
    cert = signing_settings.cert_chain[0]
    if isinstance(cert, x509.Certificate):
        return cert
    return x509.load_pem_x509_certificate(add_pem_header(cert))


def _check_timestamp_settings(
    signature: _Element,
    properties: _Element,
    signing_settings: SigningSettings,
    settings: tsp_client.SigningSettings,
) -> None:
    # Fail before calling an external signing provider or a TSA.
    certificate = _signing_certificate(signing_settings)
    qualifying = _check_baseline(signature, properties, certificate)
    if qualifying.find(xades_tag("UnsignedProperties")) is not None:
        raise InvalidInput("Unexpected existing UnsignedProperties while creating a signature timestamp")
    if not isinstance(settings, tsp_client.SigningSettings):
        raise InvalidInput("Expected tsp_client.SigningSettings for timestamp_settings")
    _check_time(certificate, datetime.now(timezone.utc))


def _add_timestamp(
    processor: XMLSignatureProcessor,
    signature: _Element,
    signing_settings: SigningSettings,
    settings: tsp_client.SigningSettings,
) -> None:
    qualifying = _one(signature, "ds:Object/xades:QualifyingProperties")
    message = processor._c14n(_one(signature, "ds:SignatureValue"), algorithm=_TIMESTAMP_C14N)
    token, result = tsp_client.TSPSigner().sign_with_result(message, signing_settings=settings)
    _check_time(_signing_certificate(signing_settings), result.gen_time)

    unsigned = SubElement(qualifying, xades_tag("UnsignedProperties"))
    props = SubElement(unsigned, xades_tag("UnsignedSignatureProperties"))
    stamp = SubElement(props, xades_tag("SignatureTimeStamp"))
    SubElement(stamp, ds_tag("CanonicalizationMethod"), Algorithm=_TIMESTAMP_C14N.value)
    SubElement(stamp, xades_tag("EncapsulatedTimeStamp")).text = b64encode(token).decode("ascii")


def _verify_timestamp(
    processor: XMLVerifier,
    verifier: tsp_client.TSPVerifier,
    value: _Element,
    stamp: _Element,
    *,
    verification_time: datetime | Literal["gen_time"] | None = None,
) -> tsp_client.VerifyResult:
    # The input is implicit. Include, ReferenceInfo and XMLTimeStamp are not part of this profile.
    method = _one(stamp, "ds:CanonicalizationMethod")
    encoded = _one(stamp, "xades:EncapsulatedTimeStamp")
    if list(stamp) != [method, encoded] or len(encoded) or encoded.get("Encoding", _DER) != _DER:
        raise InvalidInput("Expected a single DER EncapsulatedTimeStamp")
    algorithm = CanonicalizationMethod(method.get("Algorithm"))
    prefixes = None
    if len(method):
        if (
            algorithm not in (_TIMESTAMP_C14N, CanonicalizationMethod.EXCLUSIVE_XML_CANONICALIZATION_1_0_WITH_COMMENTS)
            or len(method) != 1
            or method[0].tag != ec_tag("InclusiveNamespaces")
            or "PrefixList" not in method[0].attrib
        ):
            raise InvalidInput("Unsupported signature timestamp canonicalization parameters")
        prefixes = method[0].attrib["PrefixList"].split()
    message = processor._c14n(value, algorithm=algorithm, inclusive_ns_prefixes=prefixes)
    try:
        token = b64decode("".join((encoded.text or "").split()), validate=True)
        result = verifier.verify(token, message=message, verification_time=verification_time)
    except TSPInvalidInput as exc:
        raise InvalidInput(str(exc)) from exc
    except (TSPClientError, ValueError) as exc:
        raise InvalidSignature("Invalid XAdES signature timestamp") from exc
    processor.check_digest_alg_expected(DigestAlgorithm[result.digest_algorithm.name])
    return result


def _verify_timestamps(
    processor: XMLVerifier,
    signature: _Element,
    properties: _Element,
    certificate: x509.Certificate,
    verifier: tsp_client.TSPVerifier,
    config: XAdESSignatureConfiguration,
) -> tuple[tsp_client.VerifyResult, ...]:
    qualifying = _check_baseline(
        signature, properties, certificate, allow_legacy_signing_certificate=config.allow_legacy_signing_certificate
    )
    unsigned = _one(qualifying, "xades:UnsignedProperties")
    props = _one(unsigned, "xades:UnsignedSignatureProperties")
    # EN 319 132-1, table 2 prohibits these properties in the v1.3.2 namespace only.
    for property_name in (
        "CompleteCertificateRefs",
        "AttributeCertificateRefs",
        "SigAndRefsTimeStamp",
        "RefsOnlyTimeStamp",
        "ArchiveTimeStamp",
    ):
        if props.find(xades_tag(property_name)) is not None:
            raise InvalidInput(f"{property_name} is not allowed in XAdES B-T")
    stamps = props.findall(xades_tag("SignatureTimeStamp"))
    if not stamps:
        raise InvalidInput("Expected at least one SignatureTimeStamp")
    value = _one(signature, "ds:SignatureValue")
    results = []
    for stamp in stamps:
        result = _verify_timestamp(
            processor, verifier, value, stamp, verification_time=config.timestamp_verification_time
        )
        _check_time(certificate, result.gen_time)
        results.append(result)
    return tuple(results)
