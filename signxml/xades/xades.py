"""
Signature and digest algorithms supported by XAdES are described in ETSI TS 119 312.
Digest algorithms:
- SHA-224 FIPS Publication 180-4
- SHA-256 FIPS Publication 180-4
- SHA-384 FIPS Publication 180-4
- SHA-512 FIPS Publication 180-4
- SHA-512/256 FIPS Publication 180-4
- SHA3-256 FIPS Publication 202
- SHA3-384 FIPS Publication 202
- SHA3-512 FIPS Publication 202
Signature algorithms:
- RSA-PKCS#1v1_5 IETF RFC 3447
- RSA-PSS IETF RFC 3447
- DSA (FF-DLOG DSA) FIPS Publication 186-4 [2], ISO/IEC 14888-3
- EC-DSA (EC-DLOG EC-DSA) FIPS Publication 186-4
- EC-SDSA-opt (EC-DLOG EC-Schnorr) ISO/IEC 14888-3
We do not yet support all of them here (issue 206 tracks the implementation of RFC 6931 identifiers required for that).
The main difference with plain XML Signature is that HMAC algorithms are not supported, and SHA1 is deprecated.
"""

from __future__ import annotations

import datetime
import os
import secrets
from base64 import b64decode, b64encode
from dataclasses import dataclass
from functools import wraps
from typing import TYPE_CHECKING, Any, ClassVar, cast

from cryptography import x509
from lxml.etree import SubElement, _Element

from .. import SignatureConfiguration, VerifyResult, XMLSignatureProcessor, XMLSigner, XMLVerifier
from ..algorithms import CanonicalizationMethod, DigestAlgorithm, digest_algorithm_implementations
from ..exceptions import InvalidDigest, InvalidInput
from ..util import SigningSettings, add_pem_header, ds_tag, namespaces, xades_tag

if TYPE_CHECKING:
    from typing import Callable, Concatenate, ParamSpec

    _P = ParamSpec("_P")


_SIGNED_PROPERTIES_TYPE = "http://uri.etsi.org/01903#SignedProperties"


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
    """

    expect_references: int | bool = 3
    """
    By default, XAdES signatures carry 3 references (the original data reference, the KeyInfo (X.509 certificate)
    reference, and the signed properties reference). Signatures can carry more references if more data or extensions
    are present. Specify the expected number of references here.

    Use ``expect_references=2`` for a producer that signs one payload and SignedProperties without separately
    referencing KeyInfo.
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
    Description: str = "Default XAdES payload description"
    MimeType: str = "text/xml"


@dataclass(frozen=True)
class XAdESVerifyResult(VerifyResult):
    """
    A subclass of :class:`signxml.VerifyResult`. See VerifyResult for attribute semantics not covered here.

    Use ``signed_xml`` for the full SignedProperties element and ``signed_properties`` for its
    SignedSignatureProperties child.
    """

    signed_properties: _Element
    "The XAdES SignedProperties element that was verified as signed by the signature"


class XAdESProcessor(XMLSignatureProcessor):
    schema_files: ClassVar[list[str]] = ["XAdESv141.xsd", "XAdES01903v141-201601.xsd", "XAdES01903v141-201506.xsd"]
    _schema_dir = os.path.normpath(os.path.join(os.path.dirname(__file__), "schemas"))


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
        The default profile uses **SignerRoleV2/ClaimedRoles**. Legacy mode uses **SignerRole/ClaimedRoles**.
    :param data_object_format:
        If you need your XAdES signature to carry the **DataObjectFormat** element, use this parameter to pass a
        :class:`XAdESDataObjectFormat` object carrying the Description and MimeType strings for the element.
        This format applies to each signed payload. KeyInfo has its own XML format.
    :param xml_signer_args:
        Parameters to pass to the :class:`signxml.XMLSigner` constructor.
    """

    use_deprecated_legacy_signing_certificate: bool = False
    """
    Set to True for older profiles requiring SigningCertificate with IssuerSerial and the original SignerRole.
    The configured digest algorithm applies to both certificate formats.
    """

    # XAdES annotators look up XMLDSig elements by qualified name before serialization, even with a default namespace.
    _ds_tag = staticmethod(ds_tag)

    def __init__(
        self,
        signature_policy: XAdESSignaturePolicy | None = None,
        claimed_roles: list | None = None,
        data_object_format: XAdESDataObjectFormat | None = None,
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
        self.claimed_roles = claimed_roles
        if data_object_format is None:
            data_object_format = XAdESDataObjectFormat()
        self.data_object_format = data_object_format
        self.namespaces.update(xades=namespaces.xades)

    @_with_parent_signature(XMLSigner.sign)
    def sign(self, data, always_add_key_value: bool = True, **kwargs: Any) -> _Element:
        if kwargs.get("cert") is None:
            raise InvalidInput("XAdES signing requires an X.509 certificate")
        return super().sign(data=data, always_add_key_value=always_add_key_value, **kwargs)

    def _get_token(self, length=4):
        for _ in range(9000):
            token = secrets.token_hex(length).upper()
            if token in self._tokens_used:
                continue
            self._tokens_used[token] = True
            return token

    def _build_xades_ds_object(self, sig_root, signing_settings: SigningSettings):
        ds_object = SubElement(sig_root, ds_tag("Object"), nsmap=self.namespaces)
        if "Id" not in sig_root.attrib:
            sig_root.set("Id", f"SignXMLSignature{self._get_token()}")
        key_info = self._find(sig_root, "KeyInfo")
        if "Id" not in key_info.attrib:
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
        # DataObjectFormat needs the IDs of all references, including KeyInfo, before we digest SignedProperties.
        signed_info = self._find(sig_root, "SignedInfo")
        properties_ref = SubElement(
            signed_info, ds_tag("Reference"), URI=f"#{signed_properties.get('Id')}", Type=_SIGNED_PROPERTIES_TYPE
        )
        key_info_ref = SubElement(signed_info, ds_tag("Reference"), URI=f"#{key_info.get('Id')}")
        for dop_annotator in self.signed_data_object_properties_annotators:
            dop_annotator(signed_data_object_properties, sig_root=sig_root, signing_settings=signing_settings)
        for reference, node in ((properties_ref, signed_properties), (key_info_ref, key_info)):
            if self.c14n_alg != CanonicalizationMethod.CANONICAL_XML_1_0:
                # Without Transforms, verifiers canonicalize this reference with inclusive Canonical XML
                # 1.0 (XMLDSig 4.4.3.2).
                transforms = SubElement(reference, ds_tag("Transforms"))
                SubElement(transforms, ds_tag("Transform"), Algorithm=self.c14n_alg.value)
            self._add_reference_digest(reference, node, self.c14n_alg)

    def add_signing_time(self, signed_signature_properties, sig_root, signing_settings: SigningSettings):
        signing_time = SubElement(signed_signature_properties, xades_tag("SigningTime"), nsmap=self.namespaces)
        # TODO: make configurable
        signing_time.text = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")

    def add_signing_certificate(self, signed_signature_properties, sig_root, signing_settings: SigningSettings):
        legacy = self.use_deprecated_legacy_signing_certificate
        tag = "SigningCertificate" if legacy else "SigningCertificateV2"
        signing_cert = SubElement(signed_signature_properties, xades_tag(tag), nsmap=self.namespaces)
        assert signing_settings.cert_chain is not None
        for cert in signing_settings.cert_chain:
            if not isinstance(cert, x509.Certificate):
                cert = x509.load_pem_x509_certificate(add_pem_header(cert))
            cert_node = SubElement(signing_cert, xades_tag("Cert"))
            cert_digest = SubElement(cert_node, xades_tag("CertDigest"))
            SubElement(cert_digest, ds_tag("DigestMethod"), Algorithm=self.digest_alg.value)
            digest = cert.fingerprint(digest_algorithm_implementations[self.digest_alg]())
            SubElement(cert_digest, ds_tag("DigestValue")).text = b64encode(digest).decode()
            if legacy:
                issuer_serial = SubElement(cert_node, xades_tag("IssuerSerial"))
                SubElement(issuer_serial, ds_tag("X509IssuerName")).text = cert.issuer.rfc4514_string()
                SubElement(issuer_serial, ds_tag("X509SerialNumber")).text = str(cert.serial_number)

    def add_signature_policy_identifier(self, signed_signature_properties, sig_root, signing_settings: SigningSettings):
        if self.signature_policy is not None:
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
            digest_alg = DigestAlgorithm(self.signature_policy.DigestMethod)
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
        tag = "SignerRole" if self.use_deprecated_legacy_signing_certificate else "SignerRoleV2"
        signer_role = SubElement(signed_signature_properties, xades_tag(tag), nsmap=self.namespaces)
        claimed_roles = SubElement(signer_role, xades_tag("ClaimedRoles"), nsmap=self.namespaces)
        for claimed_role in self.claimed_roles:
            claimed_role_node = SubElement(claimed_roles, xades_tag("ClaimedRole"), nsmap=self.namespaces)
            claimed_role_node.text = claimed_role

    def add_data_object_format(self, signed_data_object_properties, sig_root, signing_settings: SigningSettings):
        key_info_uri = f"#{self._find(sig_root, 'KeyInfo').get('Id')}"
        for reference in self._findall(sig_root, "ds:SignedInfo/ds:Reference"):
            if reference.get("Type") == _SIGNED_PROPERTIES_TYPE:
                continue
            if "Id" not in reference.attrib:
                reference.set("Id", f"SignXMLReference{self._get_token()}")
            data_object_format = SubElement(
                signed_data_object_properties, xades_tag("DataObjectFormat"), ObjectReference=f"#{reference.get('Id')}"
            )
            if reference.get("URI") == key_info_uri:
                SubElement(data_object_format, xades_tag("MimeType")).text = "text/xml"
            else:
                SubElement(data_object_format, xades_tag("Description")).text = self.data_object_format.Description
                SubElement(data_object_format, xades_tag("MimeType")).text = self.data_object_format.MimeType


class XAdESVerifier(XAdESProcessor, XMLVerifier):
    """
    Create a new XAdES Signature Verifier object, which can be used to verify multiple pieces of data.
    """

    expect_signature_policy: XAdESSignaturePolicy | None

    # TODO: document/support SignatureTimeStamp / timestamp attestation
    # SignatureTimeStamp is required by certain profiles but is an unsigned property
    def _verify_signing_time(self, verify_result: VerifyResult):
        pass

    def _get_reference_id_attributes(self, doc_root, reference):
        # A custom payload ID attribute does not rename the Id attributes defined by XMLDSig and XAdES.
        attributes = super()._get_reference_id_attributes(doc_root, reference)
        if "Id" not in attributes:
            signature = self._get_signature(doc_root)
            internal = self._findall(signature, "KeyInfo") + self._findall(signature, "Object")
            if reference.get("Type") == _SIGNED_PROPERTIES_TYPE or any(
                node.get("Id") and reference.get("URI") == f"#{node.get('Id')}" for node in internal
            ):
                return ("Id",)
        return attributes

    def _verify_cert_digests(self, verify_result: VerifyResult):
        if not isinstance(self.x509_cert, x509.Certificate):
            raise InvalidInput("XAdES signatures require an X.509 signing certificate")
        signed_signature_props = self._find(verify_result.signed_xml, "xades:SignedSignatureProperties")
        containers = self._findall(signed_signature_props, "xades:SigningCertificate")
        containers.extend(self._findall(signed_signature_props, "xades:SigningCertificateV2"))
        if len(containers) != 1:
            raise InvalidInput("Expected a single xades:SigningCertificate or xades:SigningCertificateV2")
        references = self._findall(containers[0], "xades:Cert")
        if not references:
            raise InvalidInput("Expected a signing certificate reference")

        certs = [self.x509_cert, *self._resolved_cert_chain]
        if len(references) > 1:
            for cert in self._findall(verify_result.signature_xml, "ds:KeyInfo/ds:X509Data/ds:X509Certificate"):
                certs.append(x509.load_pem_x509_certificate(add_pem_header(cert.text)))
        for index, reference in enumerate(references):
            cert_digest = self._find(reference, "xades:CertDigest")
            digest_alg = DigestAlgorithm(self._find(cert_digest, "DigestMethod").get("Algorithm"))
            algorithm = digest_algorithm_implementations[digest_alg]()
            digest = b64decode(self._find(cert_digest, "DigestValue").text)
            if index == 0:
                if digest != self.x509_cert.fingerprint(algorithm):
                    raise InvalidDigest("Digest mismatch for signing certificate digest")
            elif not any(digest == cert.fingerprint(algorithm) for cert in certs):
                raise InvalidDigest("Digest mismatch for certificate digest")

    def _verify_signature_policy(self, verify_result: VerifyResult, expect_signature_policy: XAdESSignaturePolicy):
        signed_signature_props = self._find(verify_result.signed_xml, "xades:SignedSignatureProperties")
        signature_policy_id = self._find(
            signed_signature_props, "xades:SignaturePolicyIdentifier/xades:SignaturePolicyId"
        )
        sig_policy_id = self._find(signature_policy_id, "xades:SigPolicyId")
        identifier = self._find(sig_policy_id, "xades:Identifier")
        if identifier.text != expect_signature_policy.Identifier:
            raise InvalidInput(
                f"Expected to find signature policy identifier {expect_signature_policy.Identifier}, "
                f"but found {identifier.text}"
            )
        sig_policy_hash = self._find(signature_policy_id, "xades:SigPolicyHash")
        digest_alg = DigestAlgorithm(self._find(sig_policy_hash, "DigestMethod").get("Algorithm"))
        if digest_alg != expect_signature_policy.DigestMethod:
            raise InvalidInput(
                f"Expected to find signature digest algorithm {expect_signature_policy.DigestMethod}, "
                f"but found {digest_alg}"
            )
        digest_value = self._find(sig_policy_hash, "DigestValue")
        if b64decode(digest_value.text) != b64decode(expect_signature_policy.DigestValue):
            raise InvalidInput("Digest mismatch for signature policy hash")

    def _verify_signed_properties(self, verify_result, reference):
        signature = verify_result.signature_xml
        properties = verify_result.signed_xml
        if properties is None or properties.tag != xades_tag("SignedProperties"):
            raise InvalidInput("The SignedProperties reference must resolve to xades:SignedProperties")
        if reference.get("URI").startswith("#"):
            # ETSI EN 319 132-1 sections 4.3.1 and 4.4.2. Check the enclosing element's binding, but
            # read the properties themselves only from the verified reference.
            qualifying = self._findall(signature, "ds:Object/xades:QualifyingProperties")
            if len(qualifying) != 1:
                raise InvalidInput("Expected a single xades:QualifyingProperties element in the signature")
            if not signature.get("Id") or qualifying[0].get("Target") != f"#{signature.get('Id')}":
                raise InvalidInput("QualifyingProperties Target does not match the signature Id")
            embedded = self._find(qualifying[0], "xades:SignedProperties")
            if not embedded.get("Id") or reference.get("URI") != f"#{embedded.get('Id')}":
                raise InvalidInput("SignedProperties reference does not match the signature's qualifying properties")
        self._verify_signing_time(verify_result)
        self._verify_cert_digests(verify_result)
        if self.expect_signature_policy is not None:
            self._verify_signature_policy(
                verify_result=verify_result, expect_signature_policy=self.expect_signature_policy
            )
        return self._find(verify_result.signed_xml, "xades:SignedSignatureProperties")

    def verify(
        self,
        data,
        *,
        expect_signature_policy: XAdESSignaturePolicy | None = None,
        expect_config: SignatureConfiguration = _DEFAULT_XADES_SIGNATURE_CONFIG,
        **xml_verifier_args: Any,
    ) -> list[VerifyResult]:
        """
        Verify the XAdES signature supplied in the data and return a list of :class:`XAdESVerifyResult` data structures
        representing the data signed by the signature, or raise an exception if the signature is not valid. This method
        is a wrapper around :meth:`signxml.XMLVerifier.verify`; see its documentation for more details and arguments it
        supports.

        Results follow the order of the references in SignedInfo. The reference with
        type ``http://uri.etsi.org/01903#SignedProperties`` yields an :class:`XAdESVerifyResult`. For embedded
        properties, QualifyingProperties must target the signature being verified. Other references yield
        :class:`signxml.VerifyResult` objects.

        :param expect_signature_policy:
            If you need to assert that the verified XAdES signature carries specific data in the
            **SignaturePolicyIdentifier** element, use this parameter to pass a :class:`XAdESSignaturePolicy` object
            carrying strings and the digest method identifier for the element.
        :param expect_config:
            Expected signature configuration. Pass a :class:`XAdESSignatureConfiguration` object to describe expected
            properties of the verified signature. Signatures with unexpected configurations will fail validation.
        :param xml_verifier_args:
            Parameters to pass to :meth:`signxml.XMLVerifier.verify`.
            A custom ``id_attribute`` applies to payloads.
            SignedProperties, KeyInfo and embedded ds:Object references still use ``Id``.
        """
        self.expect_signature_policy = expect_signature_policy
        if expect_config.require_x509 is not True:
            raise InvalidInput("XAdES signatures require X509")
        verify_results = super().verify(data, expect_config=expect_config, **xml_verifier_args)
        if not isinstance(verify_results, list) or len(verify_results) < 2:
            raise InvalidInput("Expected to find multiple references in signature")
        references = self._findall(verify_results[0].signature_xml, "ds:SignedInfo/ds:Reference")
        indices = [i for i, ref in enumerate(references) if ref.get("Type") == _SIGNED_PROPERTIES_TYPE]
        if len(indices) != 1:
            raise InvalidInput(f"Expected a single reference with Type={_SIGNED_PROPERTIES_TYPE}")
        i = indices[0]
        result = verify_results[i]
        verify_results[i] = XAdESVerifyResult(
            signed_data=result.signed_data,
            signed_xml=result.signed_xml,
            signature_xml=result.signature_xml,
            signature_key=result.signature_key,
            signed_properties=self._verify_signed_properties(result, references[i]),
        )
        # TODO: assert all mandatory signed properties are set
        return verify_results
