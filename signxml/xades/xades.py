"""
Signature and digest algorithms supported by XAdES are described in ETSI TS 119 312.
XAdES signatures require X.509 certificates.

ETSI EN 319 132-1 V1.3.1, clause 6.2.1, recommends the suites in ETSI TS 119 312.
Table A.2 of TS 119 312 V2.1.1 distinguishes issuers from verifiers. Issuers must
support SHA-256. Verifiers must support SHA-256, SHA-384 and SHA-512. SignXML
also supports the recommended SHA3-256, SHA3-384 and SHA3-512 digests.

The required signature families for verification are RSA PKCS#1 v1.5, RSA-PSS,
DSA, ECDSA, EdDSA, ML-DSA and SLH-DSA. SignXML supports all but SLH-DSA.
ML-DSA needs a backend with ML-DSA certificate support. For RSA-PSS, use the
fixed MGF1 methods. The parameterized RSA-PSS URI and the legacy EC-SDSA-opt
scheme are unsupported. SHA-1 is limited to explicitly configured verification
of old signatures.
"""

from __future__ import annotations

import datetime
import os
import secrets
from base64 import b64decode, b64encode
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from functools import wraps
from typing import TYPE_CHECKING, Any, ClassVar, Literal, cast

import tsp_client
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from lxml.etree import Element, SubElement, _Element, strip_elements

from .. import SignatureConfiguration, VerifyResult, XMLSignatureProcessor, XMLSigner, XMLVerifier
from ..algorithms import (
    CanonicalizationMethod,
    DigestAlgorithm,
    SignatureConstructionMethod,
    SignatureMethod,
    _check_signing_algorithms,
    digest_algorithm_implementations,
)
from ..exceptions import InvalidCertificate, InvalidDigest, InvalidInput
from ..util import SigningSettings, add_pem_header, ds_tag, ensure_bytes, namespaces, xades_tag
from ._timestamps import _add_timestamp, _check_timestamp_settings, _verify_timestamps

if TYPE_CHECKING:
    from collections.abc import Callable
    from typing import Concatenate, ParamSpec

    _P = ParamSpec("_P")


_CertificateInputs = str | bytes | Sequence[x509.Certificate | str | bytes]


def _load_certificates(certificates: _CertificateInputs) -> tuple[x509.Certificate, ...]:
    """Normalize caller-supplied certificates used only for XAdES digest references."""
    try:
        if isinstance(certificates, (str, bytes)):
            return tuple(x509.load_pem_x509_certificates(ensure_bytes(certificates)))
        result = []
        for cert in certificates:
            if isinstance(cert, x509.Certificate):
                result.append(cert)
            elif isinstance(cert, (str, bytes)):
                result.append(x509.load_pem_x509_certificate(add_pem_header(cert)))
            else:
                raise TypeError("Expected an X.509 certificate or PEM data")
        return tuple(result)
    except (TypeError, ValueError) as exc:
        raise InvalidInput("Invalid X.509 certificate for XAdES certificate references") from exc


_XPATH = "http://www.w3.org/TR/1999/REC-xpath-19991116"
_FILTER2 = "http://www.w3.org/2002/06/xmldsig-filter2"
_SIGNATURE_EXCLUSIONS = {
    (_XPATH, "not(ancestor-or-self::ds:Signature)"): "ds",
    (_XPATH, "not(ancestor-or-self::dsig:Signature)"): "dsig",
    (_FILTER2, "/descendant::ds:Signature"): "ds",
    (_FILTER2, "//ds:Signature"): "ds",
}


def _with_parent_signature(
    wrapped: Callable[Concatenate[XMLSigner, _P], _Element],
) -> Callable[[Callable[..., _Element]], Callable[Concatenate[XMLSigner, _P], _Element]]:
    def decorator(wrapper: Callable[..., _Element]) -> Callable[Concatenate[XMLSigner, _P], _Element]:
        return cast(Any, wraps(wrapped)(wrapper))

    return decorator


@dataclass(frozen=True)
class XAdESSignatureConfiguration(SignatureConfiguration):
    """
    A subclass of :class:`signxml.SignatureConfiguration`, with default overrides as described below.

    XAdES verification also applies ``digest_algorithms`` to certificate digests, signature policy digests
    and verified timestamp message imprints.
    """

    expect_references: int | bool = 3
    """
    By default, XAdES signatures carry 3 references (the original data reference, the KeyInfo (X.509 certificate)
    reference, and the signed properties reference). Signatures can carry more references if more data or extensions
    are present. Specify the expected number of references here.
    """

    allow_xpath_signature_exclusion: bool = False
    """
    Allow fixed transforms that exclude all XML Signature elements from a whole-document reference.
    XPath 1.0 accepts only ``not(ancestor-or-self::ds:Signature)`` or ``not(ancestor-or-self::dsig:Signature)``.
    Filter 2.0 accepts only ``/descendant::ds:Signature`` or ``//ds:Signature`` with ``Filter="subtract"``.
    The prefix must resolve to the XML Signature namespace. No expression is evaluated.
    When enabled, only same-document references are allowed. Use the returned ``signed_xml`` or
    ``signed_data`` to access the covered content.
    """

    timestamp_verification_time: datetime.datetime | Literal["gen_time"] | None = None
    """
    When using ``timestamp_verifier``, validate the TSA certificate chain at a timezone-aware
    datetime or at each token's authenticated generation time (``"gen_time"``). The default is now.
    This is independent of ``verification_time``, which applies to the document signer.
    Use trust anchors appropriate for the chosen time. A compromised TSA key can backdate tokens.
    This check does not establish revocation status.
    """

    allow_legacy_signing_certificate: bool = False
    """
    With ``timestamp_verifier``, also accept **SigningCertificate** in place of **SigningCertificateV2**.
    This lets you verify timestamps on older XAdES signatures that do not conform to the current
    B-T profile. All other checks, including the configured digest policy, still apply.
    """


_DEFAULT_XADES_SIGNATURE_CONFIG = XAdESSignatureConfiguration()


@dataclass(frozen=True)
class XAdESSignaturePolicy:
    Identifier: str
    Description: str
    DigestMethod: DigestAlgorithm
    DigestValue: str


@dataclass(frozen=True)
class XAdESDataObjectFormat:
    """Description and MIME type recorded in the signed properties for a referenced payload."""

    Description: str = "Default XAdES payload description"
    MimeType: str = "text/xml"


_DEFAULT_DATA_OBJECT_FORMAT = XAdESDataObjectFormat()
_BINARY_DATA_OBJECT_FORMAT = XAdESDataObjectFormat(MimeType="application/octet-stream")


@dataclass(frozen=True)
class XAdESVerifyResult(VerifyResult):
    """
    A subclass of :class:`signxml.VerifyResult`. See VerifyResult for attribute semantics not covered here.
    """

    signed_properties: _Element
    "The SignedSignatureProperties element from the verified SignedProperties reference."

    signature_timestamps: tuple[tsp_client.VerifyResult, ...] = ()
    "Verified RFC 3161 timestamps in document order. Empty when timestamp verification was not requested."


class XAdESProcessor(XMLSignatureProcessor):
    _signed_properties_type = "http://uri.etsi.org/01903#SignedProperties"
    schema_files: ClassVar[list[str]] = ["XAdES01903v141-202407.xsd", "XAdESv141.xsd", "XAdES01903v141-201506.xsd"]
    _schema_dir = os.path.normpath(os.path.join(os.path.dirname(__file__), "schemas"))
    # ETSI TS 119 312 V2.1.1, Table 16 omits the "eddsa-" prefix used by RFC 9231 section 2.3.12.
    _signature_method_aliases: ClassVar[dict[str, SignatureMethod]] = {
        "http://www.w3.org/2021/04/xmldsig-more#ed25519": SignatureMethod.EDDSA_ED25519,
        "http://www.w3.org/2021/04/xmldsig-more#ed448": SignatureMethod.EDDSA_ED448,
    }


class XAdESSigner(XAdESProcessor, XMLSigner):
    """
    Create a new XAdES Signature Signer object, which can be used to hold configuration information and sign multiple
    pieces of data. This is a subclass of :class:`signxml.XMLSigner`; all of its configuration semantics are supported.

    :param signature_policy:
        If you need your XAdES signature to carry the **SignaturePolicyIdentifier** element, use this parameter to pass
        a :class:`XAdESSignaturePolicy` object carrying strings and the digest method identifier for the element.
    :param claimed_roles:
        If you need your XAdES signature to carry the **SignerRole/ClaimedRoles** element, use this parameter to pass a
        list of strings to use as text for the **ClaimedRole** tags.
        The signer pairs **SignerRoleV2** with **SigningCertificateV2** by default. Enabling
        ``use_deprecated_legacy_signing_certificate`` pairs **SignerRole** with **SigningCertificate**.
    :param data_object_format:
        One :class:`XAdESDataObjectFormat` for all payloads or a mapping keyed by reference URI.
        Unspecified formats default to ``application/octet-stream`` for bytes and streams and ``text/xml``
        for XML elements.
        The signed **KeyInfo** has its own **DataObjectFormat** with MIME type ``application/xml``.
    :param additional_certificate_references:
        Certificates to reference after the signing certificate in **SigningCertificateV2** or
        **SigningCertificate**. By default the signer references the rest of the chain in ``cert``.
        Supplying this option replaces all references after the signer, leaving **KeyInfo** unchanged.
        Pass an empty sequence to reference just the signer, or supply a PEM bundle or a sequence
        of PEM certificates or :class:`cryptography.x509.Certificate` objects in the desired order.
        For example, pass ``cert=[leaf]`` to ``sign()`` and
        ``additional_certificate_references=[issuer, root]`` here to embed only the leaf.
    :param timestamp_settings:
        Pass ``tsp_client.SigningSettings`` to obtain an RFC 3161 timestamp for **SignatureValue** and
        include it as a XAdES B-T **SignatureTimeStamp**. By default no timestamp authority is contacted.
    :param reference_order:
        Order of references in **SignedInfo**. The default is ``("payload", "signed_properties", "key_info")``.
        Include ``"payload"`` and ``"signed_properties"`` once each and ``"key_info"`` at most once.
        Payload references stay together in their original order.
        For example, ``("payload", "signed_properties")`` keeps **KeyInfo** and the signed certificate
        digest. Other **KeyInfo** contents are then unsigned. For a single payload, verify that layout
        with ``XAdESSignatureConfiguration(expect_references=2)``.
    :param xml_signer_args:
        Parameters to pass to the :class:`signxml.XMLSigner` constructor.

    See `Signing files with detached XAdES signatures <#signing-files-with-detached-xades-signatures>`_.
    """

    use_deprecated_legacy_signing_certificate: bool = False
    legacy_signing_certificate_digest_algorithm: DigestAlgorithm = DigestAlgorithm.SHA256
    """
    Digest algorithm for certificates in **SigningCertificate** when
    ``use_deprecated_legacy_signing_certificate`` is enabled. Defaults to SHA-256.
    This setting leaves reference and **SigningCertificateV2** digests unchanged.

    SHA-1 is insecure for digital signatures. The signer rejects SHA-1 even in legacy mode.
    See `SHA1 deprecation`_.
    """

    def __init__(
        self,
        signature_policy: XAdESSignaturePolicy | None = None,
        claimed_roles: list | None = None,
        data_object_format: XAdESDataObjectFormat | Mapping[str, XAdESDataObjectFormat] | None = None,
        *,
        additional_certificate_references: _CertificateInputs | None = None,
        timestamp_settings: tsp_client.SigningSettings | None = None,
        reference_order: Sequence[Literal["payload", "signed_properties", "key_info"]] = (
            "payload",
            "signed_properties",
            "key_info",
        ),
        **xml_signer_args,
    ) -> None:
        super().__init__(**xml_signer_args)
        if self.sign_alg.name.startswith("HMAC_"):
            raise InvalidInput("HMAC signatures are not supported by XAdES")
        self.signature_annotators.append(self._build_xades_ds_object)
        self._tokens_used: dict[str, bool] = {}
        self.signed_signature_properties_annotators = [
            self.add_signing_time,
            self.add_signing_certificate,
            self.add_signature_policy_identifier,
            self.add_signature_production_place,
            self.add_signer_role,
        ]
        self.signed_data_object_properties_annotators = [
            self.add_data_object_format,
        ]
        self.signature_policy = signature_policy
        self.additional_certificate_references = (
            None if additional_certificate_references is None else _load_certificates(additional_certificate_references)
        )
        self.claimed_roles = claimed_roles
        self.timestamp_settings = timestamp_settings
        self.data_object_format = _DEFAULT_DATA_OBJECT_FORMAT if data_object_format is None else data_object_format
        if not isinstance(reference_order, Sequence) or isinstance(reference_order, (str, bytes)):
            raise InvalidInput("Expected a sequence of reference groups in reference_order")
        order = tuple(reference_order)
        if (
            order.count("payload") != 1
            or order.count("signed_properties") != 1
            or len(order) != (3 if "key_info" in order else 2)
        ):
            raise InvalidInput("Expected payload, signed_properties and optional key_info once each in reference_order")
        self._reference_order = order
        self.namespaces.update(xades=namespaces.xades)

    @_with_parent_signature(XMLSigner.sign)
    def sign(self, data, always_add_key_value: bool = True, **kwargs: Any) -> _Element:
        return super().sign(data=data, always_add_key_value=always_add_key_value, **kwargs)

    def _finalize_signature(self, sig_root: _Element, signing_settings: SigningSettings) -> None:
        if self.timestamp_settings is not None:
            _add_timestamp(self, sig_root, signing_settings, self.timestamp_settings)

    def _get_token(self, length=4):
        for _ in range(9000):
            token = secrets.token_hex(length).upper()
            if token in self._tokens_used:
                continue
            self._tokens_used[token] = True
            return token

    def _build_xades_ds_object(self, sig_root, signing_settings: SigningSettings):
        ds_object = SubElement(sig_root, ds_tag("Object"), nsmap=self.namespaces)
        sig_root.append(ds_object)
        if "Id" not in sig_root.attrib:
            sig_root.set("Id", f"SignXMLSignature{self._get_token()}")
        key_info = self._find(sig_root, "KeyInfo")
        if "key_info" in self._reference_order and "Id" not in key_info.attrib:
            key_info.set("Id", f"SignXMLCertificate{self._get_token()}")

        qualifying_properties = SubElement(
            ds_object, xades_tag("QualifyingProperties"), nsmap=self.namespaces, Target=f"#{sig_root.get('Id')}"
        )
        signed_properties = SubElement(
            qualifying_properties,
            xades_tag("SignedProperties"),
            nsmap=self.namespaces,
            Id=f"{sig_root.get('Id')}-SignedProperties{self._get_token()}",
        )
        signed_signature_properties = SubElement(
            signed_properties, xades_tag("SignedSignatureProperties"), nsmap=self.namespaces
        )
        for ssp_annotator in self.signed_signature_properties_annotators:
            ssp_annotator(signed_signature_properties, sig_root=sig_root, signing_settings=signing_settings)
        signed_data_object_properties = SubElement(
            signed_properties, xades_tag("SignedDataObjectProperties"), nsmap=self.namespaces
        )
        for dop_annotator in self.signed_data_object_properties_annotators:
            dop_annotator(signed_data_object_properties, sig_root=sig_root, signing_settings=signing_settings)
        signed_info = self._find(sig_root, "SignedInfo")
        references = {"payload": self._findall(signed_info, "Reference")}
        if "key_info" in self._reference_order:
            # Include the format for signed KeyInfo before digesting SignedProperties (EN 319 132-1 clause 6.3(k)).
            key_info_ref_id = f"SignXMLReference{self._get_token()}"
            references["key_info"] = [self._build_reference(key_info, Id=key_info_ref_id)]
            key_info_format = Element(xades_tag("DataObjectFormat"), ObjectReference=f"#{key_info_ref_id}")
            SubElement(key_info_format, xades_tag("MimeType")).text = "application/xml"
            # Keep formats in reference order, before any commitments or timestamps.
            formats = self._findall(signed_data_object_properties, "xades:DataObjectFormat")
            key_first = self._reference_order.index("key_info") < self._reference_order.index("payload")
            signed_data_object_properties.insert(0 if key_first else len(formats), key_info_format)

        references["signed_properties"] = [self._build_reference(signed_properties, Type=self._signed_properties_type)]
        # lxml moves existing Reference elements when appended, so this also reorders the payload references.
        for name in self._reference_order:
            signed_info.extend(references[name])
        if self.timestamp_settings is not None:
            _check_timestamp_settings(sig_root, signed_properties, signing_settings, self.timestamp_settings)

    def _build_reference(self, node_to_reference, **attrs):
        reference = Element(ds_tag("Reference"), nsmap=self.namespaces)
        reference.set("URI", f"#{node_to_reference.get('Id')}")
        for attr_name, attr_value in attrs.items():
            reference.set(attr_name, attr_value)
        if self.c14n_alg in (
            CanonicalizationMethod.EXCLUSIVE_XML_CANONICALIZATION_1_0,
            CanonicalizationMethod.EXCLUSIVE_XML_CANONICALIZATION_1_0_WITH_COMMENTS,
        ):
            # Without Transforms, verifiers canonicalize this reference with inclusive Canonical XML
            transforms = SubElement(reference, ds_tag("Transforms"), nsmap=self.namespaces)
            SubElement(transforms, ds_tag("Transform"), nsmap=self.namespaces, Algorithm=self.c14n_alg.value)
        SubElement(reference, ds_tag("DigestMethod"), nsmap=self.namespaces, Algorithm=self.digest_alg.value)
        digest_value_node = SubElement(reference, ds_tag("DigestValue"), nsmap=self.namespaces)
        node_to_reference_c14n = self._c14n(node_to_reference, algorithm=self.c14n_alg)
        digest = self._get_digest(node_to_reference_c14n, algorithm=self.digest_alg)
        digest_value_node.text = b64encode(digest).decode()
        return reference

    def add_signing_time(self, signed_signature_properties, sig_root, signing_settings: SigningSettings):
        signing_time = SubElement(signed_signature_properties, xades_tag("SigningTime"), nsmap=self.namespaces)
        # TODO: make configurable
        signing_time.text = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")

    def add_signing_certificate(self, signed_signature_properties, sig_root, signing_settings: SigningSettings):
        if self.use_deprecated_legacy_signing_certificate:
            cert_tag = "SigningCertificate"
            cert_digest_algorithm = DigestAlgorithm(self.legacy_signing_certificate_digest_algorithm)
        else:
            cert_tag = "SigningCertificateV2"
            cert_digest_algorithm = self.digest_alg
        _check_signing_algorithms(cert_digest_algorithm)
        signing_cert = SubElement(signed_signature_properties, xades_tag(cert_tag), nsmap=self.namespaces)
        if not signing_settings.cert_chain:
            raise InvalidInput("XAdES requires a signing certificate")
        chain = signing_settings.cert_chain
        if self.additional_certificate_references is not None:
            chain = [chain[0], *self.additional_certificate_references]
        for loaded_cert in _load_certificates(chain):
            der_encoded_cert = loaded_cert.public_bytes(Encoding.DER)
            cert_digest_bytes = self._get_digest(der_encoded_cert, algorithm=cert_digest_algorithm)
            cert_node = SubElement(signing_cert, xades_tag("Cert"), nsmap=self.namespaces)
            cert_digest = SubElement(cert_node, xades_tag("CertDigest"), nsmap=self.namespaces)
            SubElement(
                cert_digest, ds_tag("DigestMethod"), nsmap=self.namespaces, Algorithm=cert_digest_algorithm.value
            )
            digest_value_node = SubElement(cert_digest, ds_tag("DigestValue"), nsmap=self.namespaces)
            digest_value_node.text = b64encode(cert_digest_bytes).decode()

            if self.use_deprecated_legacy_signing_certificate:
                issuer_serial = SubElement(cert_node, xades_tag("IssuerSerial"), nsmap=self.namespaces)
                issuer_name = SubElement(issuer_serial, ds_tag("X509IssuerName"), nsmap=self.namespaces)
                # Format each RDN separately to keep the root-to-leaf order required by CAOC (#281).
                issuer_name.text = ",".join(rdn.rfc4514_string() for rdn in loaded_cert.issuer.rdns)
                serial_number = SubElement(issuer_serial, ds_tag("X509SerialNumber"), nsmap=self.namespaces)
                serial_number.text = str(loaded_cert.serial_number)

    def add_signature_policy_identifier(self, signed_signature_properties, sig_root, signing_settings: SigningSettings):
        if self.signature_policy is not None:
            digest_alg = DigestAlgorithm(self.signature_policy.DigestMethod)
            _check_signing_algorithms(digest_alg)
            signature_policy_identifier = SubElement(
                signed_signature_properties, xades_tag("SignaturePolicyIdentifier"), nsmap=self.namespaces
            )
            signature_policy_id = SubElement(
                signature_policy_identifier, xades_tag("SignaturePolicyId"), nsmap=self.namespaces
            )
            sig_policy_id = SubElement(signature_policy_id, xades_tag("SigPolicyId"), nsmap=self.namespaces)
            identifier = SubElement(sig_policy_id, xades_tag("Identifier"), nsmap=self.namespaces)
            identifier.text = self.signature_policy.Identifier
            description = SubElement(sig_policy_id, xades_tag("Description"), nsmap=self.namespaces)
            description.text = self.signature_policy.Description
            sig_policy_hash = SubElement(signature_policy_id, xades_tag("SigPolicyHash"), nsmap=self.namespaces)
            SubElement(sig_policy_hash, ds_tag("DigestMethod"), nsmap=self.namespaces, Algorithm=digest_alg.value)
            digest_value_node = SubElement(sig_policy_hash, ds_tag("DigestValue"), nsmap=self.namespaces)
            digest_value_node.text = self.signature_policy.DigestValue

    def add_signature_production_place(self, signed_signature_properties, sig_root, signing_settings: SigningSettings):
        # SignatureProductionPlace or SignatureProductionPlaceV2
        pass

    def add_signer_role(self, signed_signature_properties, sig_root, signing_settings: SigningSettings):
        # SignerRole or SignerRoleV2
        if not self.claimed_roles:
            return
        role_tag = "SignerRole" if self.use_deprecated_legacy_signing_certificate else "SignerRoleV2"
        signer_role = SubElement(signed_signature_properties, xades_tag(role_tag), nsmap=self.namespaces)
        claimed_roles = SubElement(signer_role, xades_tag("ClaimedRoles"), nsmap=self.namespaces)
        for claimed_role in self.claimed_roles:
            claimed_role_node = SubElement(claimed_roles, xades_tag("ClaimedRole"), nsmap=self.namespaces)
            claimed_role_node.text = claimed_role

    def add_data_object_format(self, signed_data_object_properties, sig_root, signing_settings: SigningSettings):
        signed_info = self._find(sig_root, "ds:SignedInfo")
        for reference in self._findall(signed_info, "ds:Reference"):
            uri = reference.get("URI")
            fmt = self.data_object_format
            if isinstance(fmt, Mapping):
                fmt = fmt.get(uri, _DEFAULT_DATA_OBJECT_FORMAT)
            if fmt is _DEFAULT_DATA_OBJECT_FORMAT and uri in signing_settings.binary_reference_uris:
                fmt = _BINARY_DATA_OBJECT_FORMAT
            if not isinstance(fmt, XAdESDataObjectFormat):
                raise InvalidInput(f"Expected XAdESDataObjectFormat for reference {uri}")
            if "Id" not in reference.attrib:
                reference.set("Id", f"SignXMLReference{self._get_token()}")
            data_object_format = SubElement(
                signed_data_object_properties,
                xades_tag("DataObjectFormat"),
                nsmap=self.namespaces,
                ObjectReference=f"#{reference.get('Id')}",
            )
            description = SubElement(data_object_format, xades_tag("Description"), nsmap=self.namespaces)
            description.text = fmt.Description
            mime_type = SubElement(data_object_format, xades_tag("MimeType"), nsmap=self.namespaces)
            mime_type.text = fmt.MimeType


class XAdESVerifier(XAdESProcessor, XMLVerifier):
    """
    Create a new XAdES Signature Verifier object, which can be used to verify multiple pieces of data.

    The reference to **SignedProperties** must have Type ``http://uri.etsi.org/01903#SignedProperties``.
    """

    expect_signature_policy: XAdESSignaturePolicy | None

    @property
    def _allow_xpath_signature_exclusion(self) -> bool:
        return (
            isinstance(self.config, XAdESSignatureConfiguration) and self.config.allow_xpath_signature_exclusion is True
        )

    def _resolve_reference(self, doc_root, reference, uri_resolver=None):
        if uri_resolver is not None and (
            self._allow_xpath_signature_exclusion
            or any(
                t.get("Algorithm") in (_XPATH, _FILTER2) for t in self._findall(reference, "ds:Transforms/ds:Transform")
            )
        ):
            uri_resolver = None
        return super()._resolve_reference(doc_root, reference, uri_resolver)

    def _check_signature_exclusion(self, transform, reference):
        algorithm = transform.get("Algorithm")
        node = transform[0]
        tag = f"{{{_FILTER2}}}XPath" if algorithm == _FILTER2 else ds_tag("XPath")
        attrs = {"Filter": "subtract"} if algorithm == _FILTER2 else {}
        if node.tag != tag or node.attrib != attrs or len(node) or (node.tail or "").strip():
            raise InvalidInput("Unexpected XPath parameter")
        prefix = _SIGNATURE_EXCLUSIONS.get((algorithm, node.text))
        if prefix is None:
            raise InvalidInput("Unsupported XPath signature exclusion")

        # Exclusive canonicalization can omit a prefix used only in text. Check its original binding.
        original = reference.findall(f"{ds_tag('Transforms')}/{ds_tag('Transform')}/{tag}")
        if len(original) != 1 or original[0].text != node.text or original[0].nsmap.get(prefix) != namespaces.ds:
            raise InvalidInput("Unexpected XPath namespace or expression")

    def _apply_transforms(self, payload, *, transforms_node, signature):
        algorithms = tuple(t.get("Algorithm") for t in transforms_node) if transforms_node is not None else ()
        if not self._allow_xpath_signature_exclusion or not (_XPATH in algorithms or _FILTER2 in algorithms):
            return super()._apply_transforms(payload, transforms_node=transforms_node, signature=signature)

        reference = transforms_node.getparent()
        refs = [r for r in self._findall(signature, "ds:SignedInfo/ds:Reference") if r.get("URI") == ""]
        if reference.get("URI") != "" or len(refs) != 1 or payload.tag == ds_tag("Signature"):
            raise InvalidInput("Expected one whole-document reference for XPath signature exclusion")
        if len(self._findall(reference, "Transforms")) != 1:
            raise InvalidInput("Expected one Transforms element")

        enveloped = SignatureConstructionMethod.enveloped.value
        inclusive = CanonicalizationMethod.CANONICAL_XML_1_0
        exclusive = CanonicalizationMethod.EXCLUSIVE_XML_CANONICALIZATION_1_0
        chains = ((_XPATH,), (_FILTER2,), (enveloped, _XPATH))
        if algorithms in chains or algorithms == (enveloped, inclusive.value, _XPATH):
            # A final XPath transform produces a node-set, implicitly canonicalized with C14N 1.0.
            exclusion, method = transforms_node[-1], inclusive
        elif algorithms[:-1] in chains and algorithms[-1] in (inclusive.value, exclusive.value):
            exclusion, method = transforms_node[-2], CanonicalizationMethod(algorithms[-1])
        else:
            raise InvalidInput("Unsupported XPath transform sequence")

        for t in transforms_node:
            if t.tag != ds_tag("Transform") or set(t.attrib) != {"Algorithm"} or (t.text or "").strip():
                raise InvalidInput("Unexpected transform parameters")
            if len(t) != (1 if t is exclusion else 0):
                raise InvalidInput("Expected a single XPath parameter")

        self._check_signature_exclusion(exclusion, refs[0])
        # Remove whole signature subtrees, retaining text between them. Never evaluate XPath.
        strip_elements(payload, ds_tag("Signature"), with_tail=False)
        return self._c14n(payload, algorithm=method)

    def _get_cert_public_key(self, cert: x509.Certificate) -> bytes:
        return cert.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)

    def _add_cert_if_missing(self, certs: list[x509.Certificate], cert: x509.Certificate) -> None:
        cert_der = cert.public_bytes(Encoding.DER)
        if not any(candidate.public_bytes(Encoding.DER) == cert_der for candidate in certs):
            certs.append(cert)

    def _find_signing_cert(self, verify_result: VerifyResult, certs: list[x509.Certificate]) -> x509.Certificate | None:
        if self.x509_cert is not None:
            if isinstance(self.x509_cert, x509.Certificate):
                return self.x509_cert
            return x509.load_pem_x509_certificate(add_pem_header(self.x509_cert))

        for cert in certs:
            if self._get_cert_public_key(cert) == verify_result.signature_key:
                return cert
        return None

    def _verify_cert_digest(
        self,
        signing_cert_node,
        certs: list[x509.Certificate],
        signing_cert: x509.Certificate | None,
    ):
        if len(certs) == 0:
            raise InvalidInput("Expected to find an X509Certificate element in the signature")

        for cert_idx, cert in enumerate(self._findall(signing_cert_node, "xades:Cert")):
            cert_digest = self._find(cert, "xades:CertDigest")
            digest_alg = DigestAlgorithm(self._find(cert_digest, "DigestMethod").get("Algorithm"))
            self.check_digest_alg_expected(digest_alg)
            digest_value = self._find(cert_digest, "DigestValue")
            # check spec for specific method of retrieving cert
            digest_alg_impl = digest_algorithm_implementations[digest_alg]()
            digest_value_bytes = b64decode(digest_value.text)
            if not any(digest_value_bytes == candidate.fingerprint(digest_alg_impl) for candidate in certs):
                raise InvalidDigest("Digest mismatch for certificate digest")

            if (
                cert_idx == 0
                and signing_cert is not None
                and digest_value_bytes != signing_cert.fingerprint(digest_alg_impl)
            ):
                raise InvalidDigest("Digest mismatch for signing certificate digest")

    def _verify_cert_digests(
        self, verify_result: VerifyResult, additional_certificates: _CertificateInputs
    ) -> x509.Certificate | None:
        certs = []
        for x509_data in self._findall(verify_result.signature_xml, "ds:KeyInfo/ds:X509Data"):
            for cert in self._findall(x509_data, "X509Certificate"):
                certs.append(x509.load_pem_x509_certificate(add_pem_header(cert.text)))
        signing_cert = self._find_signing_cert(verify_result, certs)
        if signing_cert is not None:
            self._add_cert_if_missing(certs, signing_cert)
            # Supplement digest candidates only after identifying the certificate that verified the signature.
            certs.extend(_load_certificates(additional_certificates))

        signed_signature_props = self._find(verify_result.signed_xml, "xades:SignedSignatureProperties")
        signing_cert_node = self._find(signed_signature_props, "xades:SigningCertificate", require=False)
        signing_cert_v2_node = self._find(signed_signature_props, "xades:SigningCertificateV2", require=False)
        if signing_cert_node is None and signing_cert_v2_node is None:
            raise InvalidInput("Expected to find XML element xades:SigningCertificate or xades:SigningCertificateV2")
        if signing_cert_node is not None and signing_cert_v2_node is not None:
            raise InvalidInput("Expected to find exactly one of xades:SigningCertificate or xades:SigningCertificateV2")
        if signing_cert_node is not None:
            self._verify_cert_digest(signing_cert_node, certs=certs, signing_cert=signing_cert)
        elif signing_cert_v2_node is not None:
            self._verify_cert_digest(signing_cert_v2_node, certs=certs, signing_cert=signing_cert)
        return signing_cert

    def _verify_signature_policy(self, signed_signature_props, expect_signature_policy: XAdESSignaturePolicy | None):
        signature_policy_id = self._find(
            signed_signature_props,
            "xades:SignaturePolicyIdentifier/xades:SignaturePolicyId",
            require=expect_signature_policy is not None,
        )
        if signature_policy_id is None:
            return
        sig_policy_hash = self._find(signature_policy_id, "xades:SigPolicyHash")
        digest_alg = DigestAlgorithm(self._find(sig_policy_hash, "DigestMethod").get("Algorithm"))
        self.check_digest_alg_expected(digest_alg)
        if expect_signature_policy is None:
            return
        sig_policy_id = self._find(signature_policy_id, "xades:SigPolicyId")
        identifier = self._find(sig_policy_id, "xades:Identifier")
        if identifier.text != expect_signature_policy.Identifier:
            raise InvalidInput(
                f"Expected to find signature policy identifier {expect_signature_policy.Identifier}, "
                f"but found {identifier.text}"
            )
        if digest_alg != expect_signature_policy.DigestMethod:
            raise InvalidInput(
                f"Expected to find signature digest algorithm {expect_signature_policy.DigestMethod}, "
                f"but found {digest_alg}"
            )
        digest_value = self._find(sig_policy_hash, "DigestValue")
        if b64decode(digest_value.text) != b64decode(expect_signature_policy.DigestValue):
            raise InvalidInput("Digest mismatch for signature policy hash")

    def _verify_signed_properties_reference(self, result: VerifyResult, reference: _Element) -> None:
        # EN 319 132-1 clauses 4.3.1 and 4.4.2. The verified subtree no longer has its
        # parent, so match it to the container in the signature by its signed Id.
        signature = result.signature_xml
        properties = self._findall(signature, "ds:Object/xades:QualifyingProperties/xades:SignedProperties")
        assert result.signed_xml is not None
        properties_id = result.signed_xml.get("Id")
        if (
            not properties_id
            or reference.get("URI") != f"#{properties_id}"
            or len(properties) != 1
            or properties[0].get("Id") != properties_id
        ):
            raise InvalidInput("Expected a reference to the SignedProperties in this signature")
        signature_id = signature.get("Id")
        if not signature_id or properties[0].getparent().get("Target") != f"#{signature_id}":
            raise InvalidInput("QualifyingProperties Target must reference the signature Id")
        if reference.get("Type") != self._signed_properties_type:
            raise InvalidInput(f"SignedProperties reference Type must be {self._signed_properties_type}")

    def verify(
        self,
        data,
        *,
        expect_signature_policy: XAdESSignaturePolicy | None = None,
        additional_certificates: _CertificateInputs = (),
        timestamp_verifier: tsp_client.TSPVerifier | None = None,
        expect_config: SignatureConfiguration = _DEFAULT_XADES_SIGNATURE_CONFIG,
        **xml_verifier_args: Any,
    ) -> list[VerifyResult]:
        """
        Verify a XAdES signature and return one :class:`signxml.VerifyResult` per signed reference.
        The result for **SignedProperties** is a :class:`XAdESVerifyResult` containing the signed
        signature properties and any verified timestamps. See :meth:`signxml.XMLVerifier.verify`
        for the other verification arguments.

        :param expect_signature_policy:
            If you need to assert that the verified XAdES signature carries specific data in the
            **SignaturePolicyIdentifier** element, use this parameter to pass a :class:`XAdESSignaturePolicy` object
            carrying strings and the digest method identifier for the element.
        :param additional_certificates:
            Extra certificates for checking **SigningCertificateV2** or **SigningCertificate** digests
            when **KeyInfo** omits some referenced certificates. Supply a PEM bundle or a sequence of
            PEM certificates or :class:`cryptography.x509.Certificate` objects. These certificates
            cannot select the signer, establish trust or participate in certificate path validation.
            Configure signer trust separately with ``x509_cert`` or ``ca_pem_file``.
        :param timestamp_verifier:
            Pass a ``tsp_client.TSPVerifier`` to verify every **SignatureTimeStamp** and require at least one.
            This requires XAdES B-T by default. See :class:`XAdESSignatureConfiguration` for historical
            verification and compatibility with older signing certificate references.
            Configure trust in the timestamp authority separately from trust in the document signer.
            By default unsigned timestamps are ignored.
        :param expect_config:
            Expected signature configuration. Pass a :class:`XAdESSignatureConfiguration` object to describe expected
            properties of the verified signature. XAdES requires ``require_x509=True`` even when you supply a
            trusted certificate. This also applies to the deprecated ``require_x509`` keyword argument.
        :param xml_verifier_args:
            Parameters to pass to :meth:`signxml.XMLVerifier.verify`.
        """
        self.expect_signature_policy = expect_signature_policy
        for option in (
            "allow_xpath_signature_exclusion",
            "timestamp_verification_time",
            "allow_legacy_signing_certificate",
        ):
            if option in xml_verifier_args:
                raise InvalidInput(f"Set {option} on XAdESSignatureConfiguration")
        config = (
            expect_config if isinstance(expect_config, XAdESSignatureConfiguration) else _DEFAULT_XADES_SIGNATURE_CONFIG
        )
        if timestamp_verifier is None and (
            config.timestamp_verification_time is not None or config.allow_legacy_signing_certificate
        ):
            raise InvalidInput("XAdES timestamp verification settings require timestamp_verifier")
        if expect_config.require_x509 is not True or xml_verifier_args.get("require_x509", True) is not True:
            raise InvalidInput("XAdES signatures require X509")
        verify_results = super().verify(data, expect_config=expect_config, **xml_verifier_args)
        if not isinstance(verify_results, list):
            raise InvalidInput("Expected to find multiple references in signature")
        indices = [
            i
            for i, result in enumerate(verify_results)
            if result.signed_xml is not None and result.signed_xml.tag == xades_tag("SignedProperties")
        ]
        if len(indices) != 1:
            raise InvalidInput("Expected one reference to xades:SignedProperties")
        i = indices[0]
        result = verify_results[i]
        references = self._findall(result.signature_xml, "ds:SignedInfo/ds:Reference")
        self._verify_signed_properties_reference(result, references[i])
        signing_cert = self._verify_cert_digests(result, additional_certificates)
        signed_signature_props = self._find(result.signed_xml, "xades:SignedSignatureProperties")
        self._verify_signature_policy(signed_signature_props, self.expect_signature_policy)
        timestamps: tuple[tsp_client.VerifyResult, ...] = ()
        if timestamp_verifier is not None:
            if signing_cert is None:
                raise InvalidCertificate("Could not identify the signing certificate for XAdES B-T")
            assert result.signed_xml is not None
            timestamps = _verify_timestamps(
                self, result.signature_xml, result.signed_xml, signing_cert, timestamp_verifier, config
            )
        verify_results[i] = XAdESVerifyResult(
            signed_data=result.signed_data,
            signed_xml=result.signed_xml,
            signature_xml=result.signature_xml,
            signature_key=result.signature_key,
            signed_properties=signed_signature_props,
            signature_timestamps=timestamps,
        )
        return verify_results
