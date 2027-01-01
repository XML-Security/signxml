from __future__ import annotations

from base64 import b64decode
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from typing import Any, cast
from warnings import warn

import cryptography.exceptions
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa, utils
from cryptography.hazmat.primitives.asymmetric.padding import MGF1, PSS, AsymmetricPadding, PKCS1v15
from cryptography.hazmat.primitives.hmac import HMAC
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_der_public_key
from lxml import etree

from ._signature_keys import _check_hmac_key, _MessagePublicKey, _public_key_types, _validate_signature_context
from .algorithms import (
    CanonicalizationMethod,
    DigestAlgorithm,
    SignatureConstructionMethod,
    SignatureMethod,
    _sha1_algorithms,
    digest_algorithm_implementations,
)
from .exceptions import InvalidCertificate, InvalidDigest, InvalidInput, InvalidSignature, SignXMLException
from .processor import XMLSignatureProcessor, get_schema
from .util import (
    X509CertChainVerifier,
    _remove_sig,
    add_pem_header,
    bits_to_bytes_unit,
    bytes_to_long,
    ds_tag,
    ec_tag,
    namespaces,
)


@dataclass(frozen=True)
class SignatureConfiguration:
    """
    A container holding signature settings that will be used to assert properties of the signature.
    """

    require_x509: bool = True
    """
    If ``True``, a valid X.509 certificate-based signature with an established chain of trust is required to
    pass validation. If ``False``, other types of valid signatures (e.g. HMAC or RSA public key) are accepted.

    Ensure you establish trust: to specify an HMAC shared secret that will be required to be used by the signature, use
    the ``hmac_key`` parameter. If ``require_x509`` is ``False`` and no ``hmac_key`` is set, any valid XML signature
    satisfying the other SignatureConfiguration parameters will be accepted, regardless of the key used. You must then
    establish trust by examining the ``VerifyResult`` contents, in particular asserting on the value of ``signature_key``.
    """

    location: str = ".//"
    """
    XPath location where the signature tag will be expected. By default, the signature tag is expected to be a child of
    the top level element (i.e. enveloped at the top level). If your signature is enveloping (i.e. the ``ds:Signature``
    tag is itself the top level tag), it is recommended that you set this to ``./``. If your signature is nested
    elsewhere in the document, you can reference the full path as ``./{ns}Tag1/{ns}Tag2/{ns}Tag3/``. If you wish to
    search for the signature anywhere in the document, you can set this to ``.//``.
    """

    expect_references: int | bool = 1
    """
    Number of references to expect in the signature. If this is not 1, an array of VerifyResults is returned.
    If set to a non-integer, any number of references is accepted (otherwise a mismatch raises an error).
    """

    signature_methods: frozenset[SignatureMethod] = frozenset(SignatureMethod).difference(_sha1_algorithms)
    """
    Set of acceptable signature methods (signature algorithms). Any signature generated using an algorithm not listed
    here will fail verification. It is recommended that you restrict this set to only methods expected to be used in
    signatures handled by your application.
    """

    digest_algorithms: frozenset[DigestAlgorithm] = frozenset(DigestAlgorithm).difference(_sha1_algorithms)
    """
    Set of acceptable digest algorithms. Any signature or reference transform generated using an algorithm not listed
    here will cause verification to fail. It is recommended that you restrict this set to only methods expected to be
    used in signatures handled by your application.
    """

    ignore_ambiguous_key_info: bool = False
    """
    Ignore the presence of a KeyValue element when X509Data is present in the signature and used for verifying.
    The presence of both elements is an ambiguity and a security hazard. The public key used to sign the
    document is already encoded in the certificate (which is in X509Data), so the verifier must either ignore
    KeyValue or make sure it matches what's in the certificate. When set to ``False``, SignXML compares KeyValue
    (and DEREncodedKeyValue) against the X.509 certificate and raises InvalidInput on mismatch. Set this to
    ``True`` to bypass the check and validate the signature using X509Data only.
    """

    verification_time: datetime | None = None
    """
    The time to use when validating X.509 certificate validity periods. If unset, the current time is used.
    Use this to verify signatures with certificates that are expired or not yet valid at the current time.
    """

    default_reference_c14n_method: CanonicalizationMethod = CanonicalizationMethod.CANONICAL_XML_1_1
    """
    The default canonicalization method to use for referenced data structures, if there is no canonicalization
    algorithm specified in the Transforms element. In most cases, it should not be necessary to override this
    setting; SignedInfo should include every transformation that were applied to the reference before creating
    the digests and signature, but there are some uses of XML Signatures where the canonicalization method is
    fixed, and not added to the Transforms. This setting can be used to validate signatures in those use-cases.
    """

    signature_context: bytes | None = None
    """
    Expected ML-DSA context, up to 255 bytes. Supply the application-defined context to require it during
    verification. An empty byte string requires an empty context. The default uses the signed SignatureContext
    value, or the empty context if the element is absent.
    """


_DEFAULT_SIGNATURE_CONFIG = SignatureConfiguration()


@dataclass(frozen=True)
class VerifyResult:
    """
    This is a dataclass representing structured data returned by :func:`signxml.XMLVerifier.verify`. The results of a
    verification contain the signed bytes, the parsed signed XML, the parsed signature XML, and the key that was used
    to verify the signature. Example usage:

        verified_data = signxml.XMLVerifier().verify(input_data).signed_xml
    """

    signed_data: bytes
    "The binary data as it was signed"

    signed_xml: etree._Element | None
    "The signed data parsed as XML (or None if parsing failed)"

    signature_xml: etree._Element
    "The signature element parsed as XML"

    signature_key: bytes
    "The cryptographic key that was used to verify the signature, in PEM format (for asymmetric keys) or raw secret bytes (for HMAC keys)"

    signing_certificate: x509.Certificate | None = field(default=None, kw_only=True)
    """
    The signing certificate used to verify the signature, either supplied as ``x509_cert`` or selected by
    certificate chain validation. This is ``None`` when verification used a key without a certificate.
    """


class XMLVerifier(XMLSignatureProcessor):
    """
    Create a new XML Signature Verifier object, which can be used to verify multiple pieces of data.
    """

    _max_namespaces = 64
    _max_prefix_bytes = 128
    _max_namespace_uri_bytes = 1024
    _max_expanded_name_bytes = 16 * 1024 * 1024
    _max_signed_info_nodes = 1024

    def _get_signature(self, root):
        if root.tag == ds_tag("Signature"):
            return root
        else:
            return self._find(root, "Signature", xpath=self.config.location)

    def _verify_signature_with_pubkey(
        self,
        *,
        signed_info_c14n: bytes,
        raw_signature: bytes,
        signature_alg: SignatureMethod,
        signature_context: bytes = b"",
        key_value: etree._Element | None = None,
        der_encoded_key_value: etree._Element | None = None,
        signing_certificate: x509.Certificate | None = None,
    ) -> tuple[bytes, bytes | dsa.DSAPublicKey | rsa.RSAPublicKey | ec.EllipticCurvePublicKey | _MessagePublicKey]:
        if der_encoded_key_value is not None:
            assert der_encoded_key_value.text is not None
            key = load_der_public_key(b64decode(der_encoded_key_value.text))
        elif signing_certificate is not None:
            key = signing_certificate.public_key()
        elif key_value is None:
            raise InvalidInput("Expected one of key_value, der_encoded_key_value, or signing_certificate to be set")

        expected_key_type = _public_key_types.get(signature_alg)
        if expected_key_type is not None:
            if key_value is not None or not isinstance(key, expected_key_type):
                raise InvalidInput(f"Signature method {signature_alg.name} requires a matching public key")
            try:
                if isinstance(key, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
                    key.verify(raw_signature, signed_info_c14n)
                else:
                    key.verify(raw_signature, signed_info_c14n, signature_context)
            except cryptography.exceptions.InvalidSignature as exc:
                raise InvalidSignature(f"{signature_alg.name} signature mismatch") from exc
            return signed_info_c14n, key

        digest_alg_impl = digest_algorithm_implementations[signature_alg]()
        if signature_alg.name.startswith("ECDSA_"):
            if key_value is not None:
                ec_key_value = self._find(key_value, "dsig11:ECKeyValue")
                named_curve = self._find(ec_key_value, "dsig11:NamedCurve")
                public_key = self._find(ec_key_value, "dsig11:PublicKey")
                key_data = b64decode(public_key.text)[1:]
                x = bytes_to_long(key_data[: len(key_data) // 2])
                y = bytes_to_long(key_data[len(key_data) // 2 :])
                curve_uri = named_curve.get("URI")
                if curve_uri is None:
                    raise InvalidInput("NamedCurve element is missing a URI attribute")
                curve = self.known_ecdsa_curves[curve_uri]
                ecpn = ec.EllipticCurvePublicNumbers(x=x, y=y, curve=curve)
                key = ecpn.public_key()
            elif not isinstance(key, ec.EllipticCurvePublicKey):
                raise InvalidInput("DER encoded key value does not match specified signature algorithm")
            signature_for_ecdsa = self._encode_dss_signature(raw_signature, key.key_size)
            key.verify(signature_for_ecdsa, data=signed_info_c14n, signature_algorithm=ec.ECDSA(digest_alg_impl))
        elif signature_alg.name.startswith("DSA_"):
            if key_value is not None:
                dsa_key_value = self._find(key_value, "DSAKeyValue")
                p = self._get_long(dsa_key_value, "P")
                q = self._get_long(dsa_key_value, "Q")
                g = self._get_long(dsa_key_value, "G", require=False)
                y = self._get_long(dsa_key_value, "Y")
                dsapn = dsa.DSAPublicNumbers(y=y, parameter_numbers=dsa.DSAParameterNumbers(p=p, q=q, g=g))
                key = dsapn.public_key()
            elif not isinstance(key, dsa.DSAPublicKey):
                raise InvalidInput("DER encoded key value does not match specified signature algorithm")
            # TODO: supply meaningful key_size_bits for signature length assertion
            dss_signature = self._encode_dss_signature(raw_signature, len(raw_signature) * 8 // 2)
            key.verify(dss_signature, data=signed_info_c14n, algorithm=digest_alg_impl)
        elif signature_alg.name.startswith("RSA_") or signature_alg.name.startswith("SHA"):
            if key_value is not None:
                rsa_key_value = self._find(key_value, "RSAKeyValue")
                modulus = self._get_long(rsa_key_value, "Modulus")
                exponent = self._get_long(rsa_key_value, "Exponent")
                key = rsa.RSAPublicNumbers(e=exponent, n=modulus).public_key()
            elif not isinstance(key, rsa.RSAPublicKey):
                raise InvalidInput("DER encoded key value does not match specified signature algorithm")
            if signature_alg.name.startswith("RSA_"):
                padding: AsymmetricPadding = PKCS1v15()
            else:
                padding = PSS(mgf=MGF1(algorithm=digest_alg_impl), salt_length=digest_alg_impl.digest_size)
            key.verify(raw_signature, data=signed_info_c14n, padding=padding, algorithm=digest_alg_impl)
        else:
            raise InvalidInput(f"Unsupported signature algorithm {signature_alg}")
        return signed_info_c14n, key

    def _get_signature_context(self, signature_method: etree._Element, algorithm: SignatureMethod) -> bytes:
        elements = self._findall(signature_method, "dsig_more26:SignatureContext")
        context = b""
        if elements:
            if len(elements) != 1 or not algorithm.name.startswith("ML_DSA_"):
                raise InvalidInput("SignatureContext is allowed once, on an ML-DSA SignatureMethod")
            element = elements[0]
            # Validate the draft's base64Binary type even when the caller disables full schema validation.
            try:
                get_schema("xmldsig-more-2026.xsd").assertValid(element)
                encoded = "".join(element.itertext()).encode("ascii")
                context = b64decode(b"".join(encoded.split()), validate=True)
            except (etree.DocumentInvalid, ValueError) as exc:
                raise InvalidInput("Invalid SignatureContext") from exc
        expected = self.config.signature_context
        _validate_signature_context(algorithm, context)
        if expected is not None:
            _validate_signature_context(algorithm, expected)
            if expected != context:
                raise InvalidSignature("SignatureContext does not match the expected signature context")
        return context

    def _encode_dss_signature(self, raw_signature: bytes, key_size_bits: int) -> bytes:
        want_raw_signature_len = bits_to_bytes_unit(key_size_bits) * 2
        if len(raw_signature) != want_raw_signature_len:
            raise InvalidSignature(f"Expected {want_raw_signature_len} byte SignatureValue, got {len(raw_signature)}")
        int_len = len(raw_signature) // 2
        r = bytes_to_long(raw_signature[:int_len])
        s = bytes_to_long(raw_signature[int_len:])
        return utils.encode_dss_signature(r, s)

    def _get_inclusive_ns_prefixes(self, transform_node):
        inclusive_namespaces = transform_node.find("./ec:InclusiveNamespaces[@PrefixList]", namespaces=namespaces)
        if inclusive_namespaces is None:
            return None
        else:
            return inclusive_namespaces.get("PrefixList").split(" ")

    def _apply_transforms(
        self,
        payload,
        *,
        transforms_node: etree._Element,
        signature: etree._Element,
    ):
        transforms = []
        if transforms_node is not None:
            transforms = self._findall(transforms_node, "Transform")
        signature_index = None
        for transform in transforms:
            algorithm = transform.get("Algorithm")
            if algorithm == "http://www.w3.org/2000/09/xmldsig#base64":
                if isinstance(payload, etree._Element):
                    # XMLDSig 6.6.2: concatenate text nodes in document order before decoding.
                    payload = "".join(cast(Iterable[str], payload.itertext()))
                payload = b64decode(payload or b"")
                signature_index = None
                continue
            if algorithm != SignatureConstructionMethod.enveloped.value:
                try:
                    c14n_algorithm = CanonicalizationMethod(algorithm)
                except ValueError:
                    raise InvalidInput(f"Unsupported transform algorithm: {algorithm}")

            # XMLDSig 4.4.3.2: XML transforms parse octet streams before processing.
            if isinstance(payload, (str, bytes)):
                payload = self._fromstring(payload)
                self._reject_manifests(payload)
                if signature_index is not None:
                    signature = list(payload.iter(ds_tag("Signature")))[signature_index]

            if algorithm == SignatureConstructionMethod.enveloped.value:
                if payload is signature:
                    payload = None  # The enveloped transform can produce an empty node-set.
                elif signature in (() if payload is None else payload.iter(ds_tag("Signature"))):
                    _remove_sig(signature, idempotent=True)
                signature_index = None
            elif payload is None:
                payload = b""
            else:
                # Preserve the containing signature's identity across canonicalization and reparsing.
                signature_index = next(
                    (i for i, node in enumerate(payload.iter(ds_tag("Signature"))) if node is signature), None
                )
                # Retain the existing subtree-copy behavior for canonicalization.
                payload = self._fromstring(self._tostring(payload))
                payload = self._c14n(
                    payload,
                    algorithm=c14n_algorithm,
                    inclusive_ns_prefixes=self._get_inclusive_ns_prefixes(transform),
                )

        if payload is None:
            return b""
        if not isinstance(payload, (str, bytes)):
            payload = self._fromstring(self._tostring(payload))
            payload = self._c14n(payload, algorithm=self.config.default_reference_c14n_method)
        return payload

    def _reject_manifests(self, root):
        if next(root.iter(ds_tag("Manifest")), None) is not None:
            raise InvalidInput("XMLDSig Manifest elements are not supported")

    def _check_signature_limits(self, signature: etree._Element) -> None:
        active_namespaces = 0
        expanded_name_bytes = 0
        for event, item in etree.iterwalk(signature, events=("start-ns", "end-ns", "start")):
            if event == "start-ns":
                active_namespaces += 1
                prefix, uri = item
                if active_namespaces > self._max_namespaces:
                    raise InvalidInput("Too many namespace declarations in scope")
                if len(prefix.encode()) > self._max_prefix_bytes or len(uri.encode()) > self._max_namespace_uri_bytes:
                    raise InvalidInput("Namespace prefix or URI is too long")
            elif event == "end-ns":
                active_namespaces -= 1
            else:
                expanded_name_bytes += len(item.tag.encode())
                if expanded_name_bytes > self._max_expanded_name_bytes:
                    raise InvalidInput("Total size of expanded element names exceeds the signature limit")

        nodes = 0
        inclusive_namespaces = ec_tag("InclusiveNamespaces")
        for signed_info in signature.iterchildren(ds_tag("SignedInfo")):
            for node in signed_info.iter():
                nodes += 1
                if isinstance(node.tag, str):
                    nodes += len(node.attrib)
                if nodes > self._max_signed_info_nodes:
                    raise InvalidInput("Too many nodes and attributes in SignedInfo")
                if node.tag == inclusive_namespaces:
                    prefixes = node.get("PrefixList", "").split(" ", self._max_namespaces)
                    if len(prefixes) > self._max_namespaces or any(
                        len(prefix.encode()) > self._max_prefix_bytes for prefix in prefixes
                    ):
                        raise InvalidInput("InclusiveNamespaces PrefixList exceeds the signature limits")

    def get_cert_chain_verifier(self, ca_pem_file, ee_policy, ca_policy):
        return X509CertChainVerifier(
            ca_pem_file=ca_pem_file,
            verification_time=self._get_cert_verification_time(),
            ee_policy=ee_policy,
            ca_policy=ca_policy,
        )

    def _get_cert_verification_time(self):
        verification_time = self.config.verification_time or datetime.now(tz=timezone.utc)
        if verification_time.tzinfo is None:
            return verification_time.replace(tzinfo=timezone.utc)
        return verification_time.astimezone(timezone.utc)

    def _get_cert_description(self, cert, cert_source):
        try:
            subject = cert.subject.rfc4514_string()
        except ValueError:
            subject = "<invalid subject>"
        return f"{cert_source} (subject={subject}, serial={cert.serial_number})"

    def _get_cert_validity_error(self, cert, cert_source):
        cert_description = self._get_cert_description(cert, cert_source)
        verification_time = self._get_cert_verification_time()
        if verification_time < cert.not_valid_before_utc:
            return (
                f"{cert_description}: certificate is not yet valid at validation time "
                f"{verification_time.isoformat()}; certificate is not valid before "
                f"{cert.not_valid_before_utc.isoformat()}. Use SignatureConfiguration(verification_time=...) "
                "to verify at a different point in time."
            )
        if verification_time > cert.not_valid_after_utc:
            return (
                f"{cert_description}: certificate has expired at validation time "
                f"{verification_time.isoformat()}; certificate is not valid after "
                f"{cert.not_valid_after_utc.isoformat()}. Use SignatureConfiguration(verification_time=...) "
                "if you must verify with an expired cert."
            )
        return None

    def _check_cert_validity(self, cert, cert_source):
        msg = self._get_cert_validity_error(cert, cert_source)
        if msg is not None:
            raise InvalidCertificate(msg)

    def _match_key_values(self, key_value, der_encoded_key_value, signing_cert, signature_alg):
        if self.config.ignore_ambiguous_key_info is True:
            return
        cert_pub_key = signing_cert.public_key()
        # If both X509Data and KeyValue are present, match one against the other and raise an error on mismatch
        if key_value is not None:
            match_result = self._check_key_value_matches_cert_public_key(key_value, cert_pub_key, signature_alg)
            if match_result is False:
                raise InvalidInput(
                    "Both X509Data and KeyValue found and they represent different public keys. "
                    "Use verify(ignore_ambiguous_key_info=True) to ignore KeyValue and validate "
                    "using X509Data only."
                )

        # If both X509Data and DEREncodedKeyValue are present, match one against the other and raise an error on
        # mismatch
        if der_encoded_key_value is not None:
            match_result = self._check_der_key_value_matches_cert_public_key(
                der_encoded_key_value, signing_cert.public_key(), signature_alg
            )
            if match_result is False:
                raise InvalidInput(
                    "Both X509Data and DEREncodedKeyValue found and they represent different "
                    "public keys. Use verify(ignore_ambiguous_key_info=True) to ignore "
                    "DEREncodedKeyValue and validate using X509Data only."
                )

    def check_digest_alg_expected(self, digest_alg):
        if digest_alg not in self.config.digest_algorithms:
            raise InvalidInput(f"Digest algorithm {digest_alg.name} forbidden by configuration")

    def check_signature_alg_expected(self, signature_alg):
        if signature_alg not in self.config.signature_methods:
            raise InvalidInput(f"Signature method {signature_alg.name} forbidden by configuration")

    def verify(
        self,
        data,
        *,
        x509_cert: str | x509.Certificate | None = None,
        cert_subject_name: str | None = None,
        cert_resolver: Callable | None = None,
        ca_pem_file: str | bytes | None = None,
        hmac_key: bytes | None = None,
        validate_schema: bool = True,
        parser=None,
        uri_resolver: Callable | None = None,
        id_attribute: str | None = None,
        expect_config: SignatureConfiguration = _DEFAULT_SIGNATURE_CONFIG,
        ee_policy: x509.verification.ExtensionPolicy | None = None,
        ca_policy: x509.verification.ExtensionPolicy | None = None,
        **deprecated_kwargs,
    ) -> VerifyResult | list[VerifyResult]:
        """
        Verify the XML signature supplied in the data and return a list of :class:`VerifyResult` data structures
        representing the data signed by the signature, or raise an exception if the signature is not valid. By default,
        this requires the signature to be generated using a valid X.509 certificate. To enable other means of signature
        validation, set ``expect_config`` to a configuration with the **require_x509** parameter set to `False`.

        XMLDSig ``Manifest`` elements are not supported and are rejected, including in resolved reference data.

        .. admonition:: See what is signed

         It is important to understand and follow the best practice rule of "See what is signed" when verifying XML
         signatures. The gist of this rule is: if your application neglects to verify that the information it trusts is
         what was actually signed, the attacker can supply a valid signature but point you to malicious data that wasn't
         signed by that signature.

         In SignXML, you can ensure that the information signed is what you expect to be signed by only trusting the
         data returned by ``XMLVerifier.verify()``. The ``signed_xml`` attribute of the return value is the XML node or string
         that was signed. We also recommend that you assert the expected location for the signature within the document:

         .. code-block:: python

             from signxml import XMLVerifier, SignatureConfiguration
             config = SignatureConfiguration(location="./")
             XMLVerifier(...).verify(..., expect_config=config)

         The ``location`` value describes the expected parent path for the ``ds:Signature`` element. SignXML
         appends ``ds:Signature`` to this path internally. For example, if a SAML ``Response`` root contains a
         signed ``Assertion`` child, configure verification like this:

         .. code-block:: python

             config = SignatureConfiguration(
                 location="./{urn:oasis:names:tc:SAML:2.0:assertion}Assertion/"
             )
             XMLVerifier().verify(response_xml, x509_cert=cert, expect_config=config)

         Depending on the canonicalization method used by the signature, comments in the XML data may not be subject to
         signing, so may need to be untrusted. If so, they are excised from the return value of ``verify()``.

         **Recommended reading:** http://www.w3.org/TR/xmldsig-bestpractices/#practices-applications

        .. admonition:: Establish trust

         If you do not supply any keyword arguments to ``verify()``, the default behavior is to trust **any** valid XML
         signature generated using a valid X.509 certificate trusted by your system's CA store. This means anyone can
         get an SSL certificate and generate a signature that you will trust. To establish trust in the signer, use the
         ``x509_cert`` argument to specify a certificate that was pre-shared out-of-band (e.g. via SAML metadata, as
         shown in :ref:`Verifying SAML assertions <verifying-saml-assertions>`), or ``cert_subject_name`` to specify a
         subject name that must be in the signing X.509 certificate given by the signature (verified as if it were a
         domain name), or ``ca_pem_file`` to give a custom CA. If you need to verify a signature at the time it was
         created rather than the current time, pass ``expect_config=SignatureConfiguration(verification_time=...)``.

        :param data: Signature data to verify
        :type data: String, file-like object, or XML ElementTree Element API compatible object
        :param x509_cert:
            A trusted external X.509 certificate, given as a PEM-formatted string or cryptography.x509.Certificate
            object, to use for verification. Overrides any X.509 certificate information supplied by the signature. If
            left set to ``None``, requires that the signature supply a valid X.509 certificate chain that validates
            against the known certificate authorities. Implies **require_x509=True**.
        :param cert_subject_name:
            Subject Common Name to check the signing X.509 certificate against. Implies **require_x509=True**.
        :param cert_resolver:
            Function to use to resolve trusted X.509 certificates when X509IssuerSerial and X509Digest references are
            found in the signature. The function is called with the keyword arguments ``x509_issuer_name``,
            ``x509_serial_number`` and ``x509_digest``, and is expected to return an iterable of one or more
            strings containing a PEM-formatted certificate and a chain of intermediate certificates, if needed.
            Implies **require_x509=True**.
        :param ca_pem_file:
            Filename of a PEM file containing certificate authority information to use when verifying certificate-based
            signatures.
        :param hmac_key:
            If using HMAC, a string containing the shared secret. Only full-length HMAC signatures are supported;
            an explicit ``HMACOutputLength`` must equal the hash output size in bits.
        :param validate_schema: Whether to validate **data** against the XML Signature schema.
        :param parser:
            Custom XML parser instance to use when parsing **data**. The default parser arguments used by SignXML are:
            ``resolve_entities=False``. See https://lxml.de/FAQ.html#how-do-i-use-lxml-safely-as-a-web-service-endpoint.
        :type parser: :class:`lxml.etree.XMLParser` compatible parser
        :param uri_resolver:
            Function to use to resolve reference URIs that are not empty and don't start with "#" (such references are
            only expected in detached signatures; if you don't expect such signatures, leave this unset to prevent them
            from validating). The function is called with a single string argument containing the URI to be resolved,
            and is expected to return a :class:`lxml.etree._Element` node or bytes.
        :param id_attribute:
            Name of the attribute whose value ``URI`` refers to. By default, SignXML will search for "Id", then "ID".
        :param expect_config:
            Expected signature configuration. Pass a :class:`SignatureConfiguration` object to describe expected
            properties of the verified signature. Signatures with unexpected configurations will fail validation.
        :param ee_policy:
            Custom x509.verification.ExtensionPolicy to use for validating the end-entity certificate.
        :param ca_policy:
            Custom x509.verification.ExtensionPolicy to use for validating the CA certificate.
        :param deprecated_kwargs:
            Direct application of the parameters **require_x509**, **expect_references**, and
            **ignore_ambiguous_key_info** is deprecated. Use **expect_config** instead.

        :raises: :class:`signxml.exceptions.InvalidSignature`
        """
        self.hmac_key = hmac_key
        if hmac_key is not None:
            if expect_config.signature_methods == SignatureConfiguration().signature_methods:  # default value
                expect_config = replace(
                    expect_config,
                    signature_methods=frozenset(sm for sm in SignatureMethod if sm.name.startswith("HMAC")),
                )
            elif any(not sm.name.startswith("HMAC") for sm in expect_config.signature_methods):
                raise InvalidInput("When hmac_key is set, all expected signature methods must use HMAC")

        self.config = expect_config
        if deprecated_kwargs:
            self.config = replace(expect_config, **deprecated_kwargs)
        self._parser = parser

        if x509_cert or cert_resolver:
            self.config = replace(self.config, require_x509=True)

        if x509_cert and str(type(x509_cert)) == "<class 'OpenSSL.crypto.X509'>":
            warn(
                "SignXML received a PyOpenSSL object as x509_cert input. Please pass a Cryptography.X509 object instead.",
                DeprecationWarning,
            )
            x509_cert = cast(Any, x509_cert).to_cryptography()

        if id_attribute is not None:
            self.id_attributes = (id_attribute,)

        root = self.get_root(data)
        self._reject_manifests(root)
        signature_ref = self._get_signature(root)

        # We could do a deep copy here, but it wouldn't preserve root level namespaces
        # A signature's tail belongs to the signed document, outside the signature.
        signature = self._fromstring(self._tostring(signature_ref, with_tail=False))
        self._check_signature_limits(signature)

        if validate_schema:
            self.validate_schema(signature)

        signed_info = self._find(signature, "SignedInfo")
        c14n_method = self._find(signed_info, "CanonicalizationMethod")
        c14n_algorithm = CanonicalizationMethod(c14n_method.get("Algorithm"))
        inclusive_ns_prefixes = self._get_inclusive_ns_prefixes(c14n_method)
        signature_method = self._find(signed_info, "SignatureMethod")
        signature_value = self._find(signature, "SignatureValue")
        method_uri = signature_method.get("Algorithm")
        signature_alg = self._signature_method_aliases.get(method_uri) or SignatureMethod(method_uri)
        self.check_signature_alg_expected(signature_alg)
        signature_context = self._get_signature_context(signature_method, signature_alg)
        hmac_output_lengths = self._findall(signature_method, "HMACOutputLength")
        if hmac_output_lengths:
            # Validate the XML Schema integer syntax and cardinality even if general schema validation is disabled.
            try:
                self.validate_schema(signature_method)
            except etree.DocumentInvalid as exc:
                raise InvalidInput("Invalid HMACOutputLength") from exc
            if not signature_alg.name.startswith("HMAC_"):
                raise InvalidInput("HMACOutputLength is only supported for HMAC signatures")
            output_length = int(hmac_output_lengths[0].text)
            hash_bits = digest_algorithm_implementations[signature_alg]().digest_size * 8
            if output_length != hash_bits:
                raise InvalidInput(f"HMACOutputLength must be {hash_bits} bits; truncated HMAC is not supported")
        raw_signature = b64decode(signature_value.text)
        x509_data = signature.find("ds:KeyInfo/ds:X509Data", namespaces=namespaces)
        key_value = signature.find("ds:KeyInfo/ds:KeyValue", namespaces=namespaces)
        der_encoded_key_value = signature.find("ds:KeyInfo/dsig11:DEREncodedKeyValue", namespaces=namespaces)
        signed_info_c14n = self._c14n(
            signed_info, algorithm=c14n_algorithm, inclusive_ns_prefixes=inclusive_ns_prefixes
        )

        signing_cert: x509.Certificate | None = None
        if x509_data is not None or self.config.require_x509:
            if x509_cert is None:
                if x509_data is None:
                    raise InvalidInput("Expected a X.509 certificate based signature")
                certs = [cert.text for cert in self._findall(x509_data, "X509Certificate")]
                cert_chain_source = "X509Data/X509Certificate"
                if len(certs) == 0:
                    x509_iss = x509_data.find("ds:X509IssuerSerial/ds:X509IssuerName", namespaces=namespaces)
                    x509_sn = x509_data.find("ds:X509IssuerSerial/ds:X509SerialNumber", namespaces=namespaces)
                    x509_digest = x509_data.find("dsig11:X509Digest", namespaces=namespaces)
                    if cert_resolver and any(i is not None for i in (x509_iss, x509_sn, x509_digest)):
                        cert_chain = cert_resolver(
                            x509_issuer_name=x509_iss.text if x509_iss is not None else None,
                            x509_serial_number=x509_sn.text if x509_sn is not None else None,
                            x509_digest=x509_digest.text if x509_digest is not None else None,
                        )
                        if len(cert_chain) == 0:
                            raise InvalidCertificate("No certificate found for given X509 data")
                        cert_chain_source = "cert_resolver result"
                        if not all(isinstance(c, x509.Certificate) for c in cert_chain):
                            cert_chain = [x509.load_pem_x509_certificate(add_pem_header(cert)) for cert in cert_chain]
                    else:
                        msg = "Expected to find an X509Certificate element in the signature"
                        msg += " (X509SubjectName, X509SKI are not supported)"
                        raise InvalidInput(msg)
                else:
                    cert_chain = [x509.load_pem_x509_certificate(add_pem_header(cert)) for cert in certs]

                cert_verifier = self.get_cert_chain_verifier(
                    ca_pem_file=ca_pem_file, ee_policy=ee_policy, ca_policy=ca_policy
                )

                try:
                    signing_cert = cert_verifier.verify(cert_chain)
                except InvalidCertificate as exc:
                    if "valid at validation time" in str(exc):
                        for index, cert in enumerate(cert_chain):
                            self._check_cert_validity(cert, f"{cert_chain_source} certificate at index {index}")
                    raise
                signing_cert_source = f"verified {cert_chain_source} signing certificate"
            elif isinstance(x509_cert, x509.Certificate):
                signing_cert = x509_cert
                signing_cert_source = "provided x509_cert"
            else:
                signing_cert = x509.load_pem_x509_certificate(add_pem_header(x509_cert))
                signing_cert_source = "provided x509_cert"

            self._check_cert_validity(signing_cert, signing_cert_source)

            if cert_subject_name is not None:
                cn_oid = x509.oid.NameOID.COMMON_NAME
                subject_cn_from_signing_cert = signing_cert.subject.get_attributes_for_oid(cn_oid)[0].value
                if subject_cn_from_signing_cert != cert_subject_name:
                    raise InvalidSignature("Certificate subject common name mismatch")

            try:
                verified_signed_info_c14n, key_used = self._verify_signature_with_pubkey(
                    signed_info_c14n=signed_info_c14n,
                    raw_signature=raw_signature,
                    signing_certificate=signing_cert,
                    signature_alg=signature_alg,
                    signature_context=signature_context,
                )
            except cryptography.exceptions.InvalidSignature as e:
                raise InvalidSignature(f"Signature verification failed: {e}")

            self._match_key_values(
                key_value=key_value,
                der_encoded_key_value=der_encoded_key_value,
                signing_cert=signing_cert,
                signature_alg=signature_alg,
            )
        elif signature_alg.name.startswith("HMAC_"):
            if self.hmac_key is None:
                raise InvalidInput('Parameter "hmac_key" is required when verifying a HMAC signature')

            _check_hmac_key(self.hmac_key)
            signer = HMAC(key=self.hmac_key, algorithm=digest_algorithm_implementations[signature_alg]())
            signer.update(signed_info_c14n)
            try:
                signer.verify(raw_signature)
                verified_signed_info_c14n = signed_info_c14n
            except cryptography.exceptions.InvalidSignature:
                raise InvalidSignature("Signature mismatch (HMAC)")
            key_used = self.hmac_key
        else:
            if key_value is None and der_encoded_key_value is None:
                raise InvalidInput("Expected to find either KeyValue or X509Data XML element in KeyInfo")

            verified_signed_info_c14n, key_used = self._verify_signature_with_pubkey(
                signed_info_c14n=signed_info_c14n,
                raw_signature=raw_signature,
                key_value=key_value,
                der_encoded_key_value=der_encoded_key_value,
                signature_alg=signature_alg,
                signature_context=signature_context,
            )

        verified_signed_info = self._fromstring(verified_signed_info_c14n)
        verify_results: list[VerifyResult] = []
        references = self._findall(verified_signed_info, "Reference")
        for idx, reference in enumerate(references):
            # get_root() already isolated the input; multiple references need independent trees for their transforms.
            root_to_verify = self._fromstring(self._tostring(root)) if len(references) > 1 else root
            verify_results.append(
                self._verify_reference(
                    reference, idx, root_to_verify, uri_resolver, c14n_algorithm, signature, key_used, signing_cert
                )
            )

        if type(self.config.expect_references) is int and len(verify_results) != self.config.expect_references:
            msg = "Expected to find {} references, but found {}"
            raise InvalidSignature(msg.format(self.config.expect_references, len(verify_results)))

        return (
            verify_results[0]
            if type(self.config.expect_references) is int and self.config.expect_references == 1
            else verify_results
        )

    def _verify_reference(
        self,
        reference,
        index,
        root,
        uri_resolver,
        c14n_algorithm,
        signature,
        signature_key_used,
        signing_certificate: x509.Certificate | None,
    ):
        signature_ref = self._get_signature(root)
        transforms = self._find(reference, "Transforms", require=False)
        digest_method_alg_name = self._find(reference, "DigestMethod").get("Algorithm")
        digest_value = self._find(reference, "DigestValue")
        payload = self._resolve_reference(root, reference, uri_resolver=uri_resolver)
        if isinstance(payload, etree._Element):
            self._reject_manifests(payload)
        if reference.get("URI") == "" or reference.get("URI").startswith("#"):
            # XMLDSig 4.4.3.3: same-document references omit comments before applying transforms.
            etree.strip_tags(payload, etree.Comment)
        payload_c14n = self._apply_transforms(
            payload,
            transforms_node=transforms,
            signature=signature_ref,
        )
        digest_alg = DigestAlgorithm(digest_method_alg_name)
        self.check_digest_alg_expected(digest_alg)

        if b64decode(digest_value.text) != self._get_digest(payload_c14n, digest_alg):
            raise InvalidDigest(f"Digest mismatch for reference {index} ({reference.get('URI')})")

        # We return the signed XML (and only that) to ensure no access to unsigned data happens.
        # Note it is essential to roundtrip the payload and render it from canonicalized XML, to avoid returning
        # untrusted comments, avoid text nodes being broken up even after comments are excised, etc.
        try:
            payload_c14n_xml = self._fromstring(payload_c14n)
        except etree.XMLSyntaxError:
            payload_c14n_xml = None
        if payload_c14n_xml is not None:
            self._reject_manifests(payload_c14n_xml)

        if isinstance(signature_key_used, bytes):
            signature_key = signature_key_used
        else:
            signature_key = signature_key_used.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
        return VerifyResult(
            payload_c14n,
            payload_c14n_xml,
            signature,
            signature_key=signature_key,
            signing_certificate=signing_certificate,
        )

    def validate_schema(self, signature):
        last_exception = None
        for schema in self.schemas():
            try:
                schema.assertValid(signature)
                return
            except etree.DocumentInvalid as e:
                last_exception = e
        if last_exception is not None:
            raise last_exception
        raise SignXMLException("Invalid state")

    def _check_key_value_matches_cert_public_key(self, key_value, public_key, signature_alg: SignatureMethod):
        if signature_alg in _public_key_types:
            # EdDSA and ML-DSA public keys use dsig11:DEREncodedKeyValue.
            return False
        if signature_alg.name.startswith("ECDSA_") and isinstance(public_key, ec.EllipticCurvePublicKey):
            ec_key_value = self._find(key_value, "dsig11:ECKeyValue")
            named_curve = self._find(ec_key_value, "dsig11:NamedCurve")
            pub_key = self._find(ec_key_value, "dsig11:PublicKey")
            key_data = b64decode(pub_key.text)[1:]
            x = bytes_to_long(key_data[: len(key_data) // 2])
            y = bytes_to_long(key_data[len(key_data) // 2 :])
            curve_uri = named_curve.get("URI")
            if curve_uri is None:
                return False
            curve = self.known_ecdsa_curves[curve_uri]

            pubk_curve = public_key.public_numbers().curve
            pubk_x = public_key.public_numbers().x
            pubk_y = public_key.public_numbers().y

            return pubk_curve.name == curve.name and x == pubk_x and y == pubk_y

        elif signature_alg.name.startswith("DSA_") and isinstance(public_key, dsa.DSAPublicKey):
            dsa_key_value = self._find(key_value, "DSAKeyValue")
            p = self._get_long(dsa_key_value, "P")
            q = self._get_long(dsa_key_value, "Q")
            g = self._get_long(dsa_key_value, "G", require=False)

            pubk_p = public_key.public_numbers().parameter_numbers.p
            pubk_q = public_key.public_numbers().parameter_numbers.q
            pubk_g = public_key.public_numbers().parameter_numbers.g

            return p == pubk_p and q == pubk_q and g == pubk_g

        elif (signature_alg.name.startswith("RSA_") or signature_alg.name.endswith("_RSA_MGF1")) and isinstance(
            public_key, rsa.RSAPublicKey
        ):
            rsa_key_value = self._find(key_value, "RSAKeyValue")
            n = self._get_long(rsa_key_value, "Modulus")
            e = self._get_long(rsa_key_value, "Exponent")

            pubk_n = public_key.public_numbers().n
            pubk_e = public_key.public_numbers().e

            return n == pubk_n and e == pubk_e

        raise NotImplementedError()

    def _check_der_key_value_matches_cert_public_key(self, der_encoded_key_value, public_key, signature_alg):
        # TODO: Add a test case for this functionality
        der_public_key = load_der_public_key(b64decode(der_encoded_key_value.text))

        if signature_alg in _public_key_types:
            return der_public_key == public_key

        if (
            signature_alg.name.startswith("ECDSA_")
            and isinstance(der_public_key, ec.EllipticCurvePublicKey)
            and isinstance(public_key, ec.EllipticCurvePublicKey)
        ):
            curve_class = der_public_key.public_numbers().curve
            x = der_public_key.public_numbers().x
            y = der_public_key.public_numbers().y

            pubk_curve = public_key.public_numbers().curve
            pubk_x = public_key.public_numbers().x
            pubk_y = public_key.public_numbers().y

            return curve_class == pubk_curve and x == pubk_x and y == pubk_y

        elif (
            signature_alg.name.startswith("DSA_")
            and isinstance(der_public_key, dsa.DSAPublicKey)
            and isinstance(public_key, dsa.DSAPublicKey)
        ):
            p = der_public_key.public_numbers().parameter_numbers.p
            q = der_public_key.public_numbers().parameter_numbers.q
            g = der_public_key.public_numbers().parameter_numbers.g

            pubk_p = public_key.public_numbers().parameter_numbers.p
            pubk_q = public_key.public_numbers().parameter_numbers.q
            pubk_g = public_key.public_numbers().parameter_numbers.g

            return p == pubk_p and q == pubk_q and g == pubk_g

        elif (
            (signature_alg.name.startswith("RSA_") or signature_alg.name.endswith("_RSA_MGF1"))
            and isinstance(der_public_key, rsa.RSAPublicKey)
            and isinstance(public_key, rsa.RSAPublicKey)
        ):
            n = der_public_key.public_numbers().n
            e = der_public_key.public_numbers().e

            pubk_n = public_key.public_numbers().n
            pubk_e = public_key.public_numbers().e

            return n == pubk_n and e == pubk_e

        raise NotImplementedError()

    def _get_long(self, element, query, require=True):
        result = self._find(element, query, require=require)
        if result is not None:
            result = bytes_to_long(b64decode(result.text))
        return result
