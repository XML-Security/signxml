from __future__ import annotations

from base64 import b64encode
from collections.abc import Mapping
from copy import deepcopy
from dataclasses import dataclass, replace
from io import TextIOBase
from typing import cast

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, rsa, utils
from cryptography.hazmat.primitives.asymmetric.padding import MGF1, PSS, PKCS1v15
from cryptography.hazmat.primitives.hmac import HMAC
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_pem_private_key
from lxml.etree import Comment, Element, QName, SubElement, _Element, strip_tags

from ._signature_keys import _check_signing_key, _MessagePrivateKey, _private_key_types, _validate_signature_context
from .algorithms import (
    CanonicalizationMethod,
    DigestAlgorithm,
    SignatureConstructionMethod,
    SignatureMethod,
    _check_signing_algorithms,
    digest_algorithm_implementations,
)
from .exceptions import InvalidInput
from .external import ExternalSigningKey, SigningRequest
from .processor import XMLSignatureProcessor
from .util import (
    SigningSettings,
    _remove_sig,
    add_pem_header,
    bits_to_bytes_unit,
    ds_tag,
    dsig11_tag,
    ec_tag,
    ensure_bytes,
    iterate_pem,
    long_to_bytes,
    namespaces,
    strip_pem_header,
)


def _is_binary_stream(value) -> bool:
    # File wrappers can delegate read() without inheriting from an io base class.
    try:
        return callable(value.read) and not isinstance(value, TextIOBase)
    except AttributeError:
        return False


@dataclass(frozen=True)
class SignatureReference:
    """
    A container representing a signature reference (pointer to data covered by the signature). A signature can include
    one or more references. The integrity of each reference is attested by including the digest (hash) of its value.
    """

    URI: str
    """
    The reference URI, for example ``#elementId`` to refer to an element whose Id attribute is set to ``elementId``.
    """

    c14n_method: CanonicalizationMethod | None = None
    """
    Use this parameter to set a canonicalization method for the reference value that is distinct from that for the
    signature itself.
    """

    inclusive_ns_prefixes: list | None = None
    """
    When using exclusive XML canonicalization, use this parameter to provide a list of XML namespace prefixes whose
    declarations should be preserved when canonicalizing the reference value (**InclusiveNamespaces PrefixList**).
    """


class XMLSigner(XMLSignatureProcessor):
    """
    Create a new XML Signature Signer object, which can be used to hold configuration information and sign multiple
    pieces of data.

    :param method:
        ``signxml.methods.enveloped``, ``signxml.methods.enveloping``, or ``signxml.methods.detached``. See
        :class:`SignatureConstructionMethod` for details.
    :param signature_algorithm:
        Algorithm that will be used to generate the signature. See :class:`SignatureMethod` for the list of algorithm
        IDs supported.
    :param digest_algorithm:
        Algorithm that will be used to hash the data during signature generation. See :class:`DigestAlgorithm` for the
        list of algorithm IDs supported.
    :param c14n_algorithm:
        Algorithm that will be used to canonicalize (serialize in a reproducible way) the XML that is signed. See
        :class:`CanonicalizationMethod` for the list of algorithm IDs supported.
    :param signature_context:
        Optional ML-DSA context of up to 255 bytes. A non-empty context is included in SignatureMethod.
    """

    signature_annotators: list
    """
    A list of callables that will be called at signature creation time to annotate the content to be signed before
    signing. You can use this to register a custom signature decorator as follows:

    .. code-block:: python

        def my_annotator(sig_root, signing_settings):
            ...
            sig_root.append(my_custom_node)

        signer = XMLSigner()
        signer.signature_annotators.append(my_annotator)
        signed = signer.sign(data, ...)
    """

    def __init__(
        self,
        method: SignatureConstructionMethod = SignatureConstructionMethod.enveloped,
        signature_algorithm: SignatureMethod | str = SignatureMethod.RSA_SHA256,
        digest_algorithm: DigestAlgorithm | str = DigestAlgorithm.SHA256,
        c14n_algorithm: CanonicalizationMethod | str = CanonicalizationMethod.CANONICAL_XML_1_1,
        *,
        signature_context: bytes = b"",
    ):
        if method is None or method not in SignatureConstructionMethod:
            raise InvalidInput(f"Unknown signature construction method {method}")
        self.construction_method = method
        self._signature_method_alias = None
        if isinstance(signature_algorithm, str) and signature_algorithm in self._signature_method_aliases:
            self.sign_alg = self._signature_method_aliases[signature_algorithm]
            self._signature_method_alias = signature_algorithm
        elif isinstance(signature_algorithm, str) and "#" not in signature_algorithm:
            self.sign_alg = SignatureMethod.from_fragment(signature_algorithm)
        else:
            self.sign_alg = SignatureMethod(signature_algorithm)
        _validate_signature_context(self.sign_alg, signature_context)
        self.signature_context = signature_context
        if isinstance(digest_algorithm, str) and "#" not in digest_algorithm:
            self.digest_alg = DigestAlgorithm.from_fragment(digest_algorithm)
        else:
            self.digest_alg = DigestAlgorithm(digest_algorithm)
        self.check_deprecated_methods()
        self.c14n_alg = CanonicalizationMethod(c14n_algorithm)
        self.namespaces: dict[str, str] = {"ds": namespaces.ds}
        self._parser = None
        self.signature_annotators = [self._add_key_info]

    def _ds_tag(self, tag):
        """
        Create a QName for the ds namespace, respecting the configured namespace mapping.

        When the default namespace is set to the ds namespace ({None: namespaces.ds}),
        elements should be created without an explicit namespace so they inherit from
        the nsmap context. This avoids spurious xmlns="" undeclarations in C14N output.

        See https://github.com/XML-Security/signxml/issues/275
        """
        namespaces_map = cast(dict[str | None, str], self.namespaces)
        if namespaces_map.get(None) == namespaces.ds:
            return QName(None, tag)
        return ds_tag(tag)

    def check_deprecated_methods(self):
        """Reject deprecated algorithms when initializing the signer."""
        _check_signing_algorithms(self.sign_alg, self.digest_alg)

    def sign(
        self,
        data,
        *,
        key: str
        | bytes
        | rsa.RSAPrivateKey
        | dsa.DSAPrivateKey
        | ec.EllipticCurvePrivateKey
        | _MessagePrivateKey
        | ExternalSigningKey
        | None = None,
        passphrase: bytes | None = None,
        cert: str | list[str] | list[x509.Certificate] | None = None,
        reference_uri: str | list[str] | list[SignatureReference] | None = None,
        key_name: str | None = None,
        key_info: _Element | None = None,
        id_attribute: str | None = None,
        always_add_key_value: bool = False,
        inclusive_ns_prefixes: list[str] | None = None,
        signature_properties: _Element | list[_Element] | None = None,
        exclude_c14n_transform_element: bool = False,
    ) -> _Element:
        """
        Sign the data and return the root element of the resulting XML tree.

        :param data:
            XML to sign. For ``methods.detached``, you can also pass a nonempty mapping from external
            URI to bytes, a blocking binary stream, or an lxml element. Each entry produces one reference
            in iteration order. The keys supply the reference URIs, so omit ``reference_uri``.
            SignXML hashes bytes as supplied and reads streams in chunks from their current position
            to EOF, leaving them open. Pass an element to canonicalize XML before hashing it.
            See `Signing files using the detached method <#signing-files-using-the-detached-method>`_.
        :param key:
            Key to be used for signing. For RSA, DSA, ECDSA, EdDSA, or ML-DSA, supply a PEM-formatted private key
            or the corresponding cryptography private-key object. When signing with a
            HMAC, this should be a string containing the shared secret. For a private key held by an external provider,
            pass an :class:`signxml.ExternalSigningKey`. Its public key must match the first certificate in ``cert``,
            if supplied. External signing does not use ``passphrase`` and does not support HMAC.
            RSA signing keys must be at least 2048 bits for both PKCS#1 v1.5 and PSS.
        :param passphrase: Passphrase to use to decrypt the key, if any.
        :param cert:
            X.509 certificate to use for signing. This should be a string containing a PEM-formatted certificate, or an
            array of strings or :class:`cryptography.x509.Certificate` objects containing the certificate and a chain
            of intermediate certificates.
        :param reference_uri:
            Custom reference URI or list of reference URIs to incorporate into the signature. When ``method`` is set to
            ``detached`` or ``enveloped``, reference URIs are set to this value and only the referenced elements are
            signed. To specify extra options specific to each reference URI, pass a list of one or more
            :class:`SignatureReference` objects.
        :param key_name: Add a KeyName element in the KeyInfo element that may be used by the signer to communicate a
            key identifier to the recipient. Typically, KeyName contains an identifier related to the key pair used to
            sign the message.
        :param key_info:
            A custom KeyInfo element to insert in the signature. Use this to supply ``<wsse:SecurityTokenReference>``
            or other custom key references. An example value can be found here:
            https://github.com/XML-Security/signxml/blob/master/test/wsse_keyinfo.xml
        :param id_attribute:
            Name of the attribute whose value ``URI`` refers to. By default, SignXML will search for "Id", then "ID".
        :param always_add_key_value:
            Write the key value to the KeyInfo element even if a X509 certificate is present. Use of this parameter
            is discouraged, as it introduces an ambiguity and a security hazard. The public key used to sign the
            document is already encoded in the certificate (which is in X509Data), so the verifier must either ignore
            KeyValue or make sure it matches what's in the certificate. This parameter is provided for compatibility
            purposes only.
        :param inclusive_ns_prefixes:
            Provide a list of XML namespace prefixes whose declarations should be preserved when canonicalizing the
            signature (**InclusiveNamespaces PrefixList**).

            To specify this value separately for reference canonicalizaition, pass a list of one or more
            :class:`SignatureReference` objects as the ``reference_uri`` keyword argument, and set the
            ``inclusive_ns_prefixes`` attribute on those objects.
        :param signature_properties:
            One or more Elements that are to be included in the SignatureProperies section when using the detached
            method.
        :param exclude_c14n_transform_element:
            When set to True, the c14n algorithm is not added to the signature's Transforms element. By default,
            all transforms including canonicalization are added to the Transforms element, and in most cases this
            is the correct approach. Only set this to True if you need to comply with a specification where the
            c14n algorithm is fixed, and the specification forbids mentioning the algorithm.

        :returns:
            A :class:`lxml.etree._Element` representing the signed document for an enveloped signature
            or the signature element for a detached or enveloping signature.

        To specify the location of an enveloped signature within **data**, insert a
        ``<ds:Signature Id="placeholder"></ds:Signature>`` element in **data** (where
        "ds" is the ``http://www.w3.org/2000/09/xmldsig#`` namespace). This element will
        be replaced by the generated signature, and excised when generating the digest.
        """
        # Signer settings can change after construction.
        _check_signing_algorithms(self.sign_alg, self.digest_alg)
        _validate_signature_context(self.sign_alg, self.signature_context)
        if id_attribute is not None:
            self.id_attributes = (id_attribute,)

        cert_chain = self._get_cert_chain(cert)
        if isinstance(key, ExternalSigningKey):
            key._check_signature_algorithm(self.sign_alg)
            if passphrase is not None:
                raise InvalidInput("passphrase cannot be used with ExternalSigningKey")
            if cert_chain is not None:
                certificate = cert_chain[0]
                if not isinstance(certificate, x509.Certificate):
                    certificate = x509.load_pem_x509_certificate(add_pem_header(certificate))
                certificate_key = certificate.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
                external_key = key.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
                if certificate_key != external_key:
                    raise InvalidInput("The signing certificate does not match the external public key")

        input_references = self._preprocess_reference_uri(reference_uri)

        signing_settings = SigningSettings(
            key=None,
            key_name=key_name,
            key_info=key_info,
            always_add_key_value=always_add_key_value,
            cert_chain=cert_chain,
        )

        if key is None:
            raise InvalidInput('Parameter "key" is required')
        elif not self.sign_alg.name.startswith("HMAC_"):
            if isinstance(key, (str, bytes)):
                signing_settings.key = load_pem_private_key(ensure_bytes(key), password=passphrase)
            else:
                signing_settings.key = key
            if not isinstance(key, ExternalSigningKey):
                _check_signing_key(signing_settings.key, self.sign_alg)
                expected_key_type = _private_key_types.get(self.sign_alg)
                if expected_key_type is not None and not isinstance(signing_settings.key, expected_key_type):
                    raise InvalidInput(f"Signature method {self.sign_alg.name} requires a matching private key")
                if expected_key_type is None and isinstance(signing_settings.key, tuple(_private_key_types.values())):
                    raise InvalidInput(f"Signature method {self.sign_alg.name} is incompatible with the private key")

        sig_root, doc_root, c14n_inputs, references = self._unpack(data, input_references, signing_settings)

        if self.construction_method == SignatureConstructionMethod.detached and signature_properties is not None:
            references.append(SignatureReference(URI="#prop"))
            if signature_properties is not None and not isinstance(signature_properties, list):
                signature_properties = [signature_properties]
            signature_properties_el = self._build_signature_properties(signature_properties)
            c14n_inputs.append(signature_properties_el)

        signed_info_node, signature_value_node = self._build_sig(
            sig_root,
            references=references,
            c14n_inputs=c14n_inputs,
            inclusive_ns_prefixes=inclusive_ns_prefixes,
            exclude_c14n_transform_element=exclude_c14n_transform_element,
        )

        for signature_annotator in self.signature_annotators:
            signature_annotator(sig_root, signing_settings=signing_settings)

        signed_info_c14n = self._c14n(
            signed_info_node, algorithm=self.c14n_alg, inclusive_ns_prefixes=inclusive_ns_prefixes
        )
        if self.sign_alg.name.startswith("HMAC_"):
            if isinstance(key, str):
                key = key.encode()
            elif not isinstance(key, bytes):
                raise InvalidInput('Parameter "key" must be bytes when signing with HMAC')
            signer = HMAC(key=key, algorithm=digest_algorithm_implementations[self.sign_alg]())
            signer.update(signed_info_c14n)
            signature_value_node.text = b64encode(signer.finalize()).decode()
            sig_root.append(signature_value_node)
        else:
            if isinstance(signing_settings.key, ExternalSigningKey):
                signature = signing_settings.key.sign(
                    SigningRequest(signed_info_c14n, self.sign_alg, self.signature_context)
                )
            elif self.sign_alg.name.startswith("EDDSA_"):
                signature = signing_settings.key.sign(signed_info_c14n)
            elif self.sign_alg in _private_key_types:
                signature = signing_settings.key.sign(signed_info_c14n, self.signature_context)
            else:
                hash_alg = digest_algorithm_implementations[self.sign_alg]()
                if self.sign_alg.name.startswith("DSA_"):
                    signature = signing_settings.key.sign(signed_info_c14n, algorithm=hash_alg)
                elif self.sign_alg.name.startswith("ECDSA_"):
                    signature = signing_settings.key.sign(
                        signed_info_c14n, signature_algorithm=ec.ECDSA(algorithm=hash_alg)
                    )
                elif self.sign_alg.name.startswith("RSA_"):
                    signature = signing_settings.key.sign(signed_info_c14n, padding=PKCS1v15(), algorithm=hash_alg)
                elif self.sign_alg.name.endswith("_RSA_MGF1"):
                    # See https://www.rfc-editor.org/rfc/rfc9231.html#section-2.3.10
                    padding = PSS(mgf=MGF1(algorithm=hash_alg), salt_length=hash_alg.digest_size)
                    signature = signing_settings.key.sign(signed_info_c14n, padding=padding, algorithm=hash_alg)
                else:
                    raise NotImplementedError()
            if self.sign_alg.name.startswith("DSA_") or self.sign_alg.name.startswith("ECDSA_"):
                # Note: The output of the DSA and ECDSA signers is a DER-encoded ASN.1 sequence of two DER integers.
                (r, s) = utils.decode_dss_signature(signature)
                int_len = bits_to_bytes_unit(signing_settings.key.key_size)
                if self.sign_alg.name.startswith("DSA_"):
                    # DSA components are sized to q, not the public-key modulus p.
                    q = signing_settings.key.public_key().public_numbers().parameter_numbers.q
                    int_len = bits_to_bytes_unit(q.bit_length())
                signature = long_to_bytes(r, blocksize=int_len) + long_to_bytes(s, blocksize=int_len)

            signature_value_node.text = b64encode(signature).decode()

        if self.construction_method == SignatureConstructionMethod.enveloping:
            for c14n_input in c14n_inputs:
                doc_root.append(c14n_input)

        if self.construction_method == SignatureConstructionMethod.detached and signature_properties is not None:
            sig_root.append(signature_properties_el)

        self._finalize_signature(sig_root, signing_settings)
        return doc_root if self.construction_method == SignatureConstructionMethod.enveloped else sig_root

    def _finalize_signature(self, sig_root: _Element, signing_settings: SigningSettings) -> None:
        """Let subclasses add unsigned properties to the completed signature in its document context."""

    def _get_cert_chain(self, cert):
        if isinstance(cert, (str, bytes)):
            cert_chain = list(iterate_pem(cert))
            if len(cert_chain) == 0:
                raise InvalidInput("No PEM-encoded certificates found in string cert input data")
        elif cert is None:
            return None
        else:
            cert_chain = list(cert)
            if len(cert_chain) == 0:
                raise InvalidInput("No certificates found in cert input data")

        for certificate in cert_chain:
            if isinstance(certificate, x509.Certificate):
                continue
            if not isinstance(certificate, (str, bytes)):
                raise InvalidInput("Expected cert input data to be a X.509 certificate or PEM-encoded certificate")
            try:
                x509.load_pem_x509_certificate(add_pem_header(certificate))
            except ValueError as exc:
                raise InvalidInput("Invalid X.509 certificate supplied in cert input data") from exc

        return cert_chain

    def _preprocess_reference_uri(self, reference_uris):
        if reference_uris is None:
            return None
        if isinstance(reference_uris, (str, bytes)):
            reference_uris = [reference_uris]
        references = [
            ref if isinstance(ref, SignatureReference) else SignatureReference(URI=ref) for ref in reference_uris
        ]
        return references

    def _add_key_info(self, sig_root, signing_settings: SigningSettings):
        if self.sign_alg.name.startswith("HMAC_"):
            return
        if signing_settings.key_info is None:
            key_info = SubElement(sig_root, self._ds_tag("KeyInfo"))
            if signing_settings.key_name is not None:
                keyname = SubElement(key_info, self._ds_tag("KeyName"))
                keyname.text = signing_settings.key_name

            if signing_settings.cert_chain is None or signing_settings.always_add_key_value:
                self._serialize_key_value(signing_settings.key, key_info)

            if signing_settings.cert_chain is not None:
                assert len(signing_settings.cert_chain) > 0
                x509_data = SubElement(key_info, self._ds_tag("X509Data"))
                for cert in signing_settings.cert_chain:
                    x509_certificate = SubElement(x509_data, self._ds_tag("X509Certificate"))
                    if isinstance(cert, (str, bytes)):
                        x509_certificate.text = strip_pem_header(cert)
                    else:
                        x509_certificate.text = strip_pem_header(cert.public_bytes(Encoding.PEM))
        else:
            sig_root.append(signing_settings.key_info)

    def _get_c14n_inputs_from_references(self, doc_root, references: list[SignatureReference]):
        c14n_inputs, new_references = [], []
        for reference in references:
            uri = reference.URI if reference.URI.startswith("#") else "#" + reference.URI
            c14n_inputs.append(self.get_root(self._resolve_reference(doc_root, {"URI": uri})))
            new_references.append(replace(reference, URI=uri))
        return c14n_inputs, new_references

    def _unpack(self, data, references: list[SignatureReference] | None, signing_settings: SigningSettings):
        sig_root = Element(self._ds_tag("Signature"), nsmap=self.namespaces)
        if isinstance(data, Mapping):
            if self.construction_method != SignatureConstructionMethod.detached:
                raise InvalidInput("A mapping of files requires a detached signature")
            if references is not None:
                raise InvalidInput("Omit reference_uri when the data mapping supplies the URIs")
            if not data:
                raise InvalidInput("Provide at least one file to sign")
            references = []
            payloads = []
            for uri, payload in data.items():
                if not isinstance(uri, str) or not uri or uri != uri.strip() or uri.startswith("#"):
                    raise InvalidInput("Each file requires a nonempty external URI")
                if isinstance(payload, _Element):
                    payload = self.get_root(payload)
                elif isinstance(payload, bytes) or _is_binary_stream(payload):
                    signing_settings.binary_reference_uris.add(uri)
                else:
                    raise InvalidInput("Expected bytes, a binary stream, or an XML element")
                references.append(SignatureReference(URI=uri))
                payloads.append(payload)
            return sig_root, None, payloads, references

        if self.construction_method == SignatureConstructionMethod.enveloped:
            if isinstance(data, (str, bytes)):
                raise InvalidInput("When using enveloped signature, **data** must be an XML element")
            doc_root = self.get_root(data)
            if references is not None:
                # Only sign the referenced element(s)
                c14n_inputs, references = self._get_c14n_inputs_from_references(doc_root, references)
            else:
                c14n_inputs = [self.get_root(data)]

            signature_placeholders = self._findall(doc_root, "Signature[@Id='placeholder']", xpath=".//")
            if len(signature_placeholders) == 0:
                doc_root.append(sig_root)
            elif len(signature_placeholders) == 1:
                sig_root = signature_placeholders[0]
                del sig_root.attrib["Id"]
                for c14n_input in c14n_inputs:
                    placeholders = self._findall(c14n_input, "Signature[@Id='placeholder']", xpath=".//")
                    if placeholders:
                        assert len(placeholders) == 1
                        _remove_sig(placeholders[0])
            else:
                raise InvalidInput("Enveloped signature input contains more than one placeholder")

            if references is None:
                # Set default reference URIs based on signed data ID attribute values
                references = []
                for c14n_input in c14n_inputs:
                    payload_id = c14n_input.get("Id", c14n_input.get("ID"))
                    uri = f"#{payload_id}" if payload_id is not None else ""
                    references.append(SignatureReference(URI=uri))
        elif self.construction_method == SignatureConstructionMethod.detached:
            doc_root = self.get_root(data)
            if references is None:
                uri = "#{}".format(data.get("Id", data.get("ID", "object")))
                references = [SignatureReference(URI=uri)]
            try:
                c14n_inputs, references = self._get_c14n_inputs_from_references(doc_root, references)
            except InvalidInput:  # Dummy reference URI
                c14n_inputs = [self.get_root(data)]
        elif self.construction_method == SignatureConstructionMethod.enveloping:
            doc_root = sig_root
            c14n_inputs = [Element(self._ds_tag("Object"), nsmap=self.namespaces, Id="object")]
            if isinstance(data, (str, bytes)):
                c14n_inputs[0].text = data
            else:
                c14n_inputs[0].append(self.get_root(data))
            references = [SignatureReference(URI="#object")]
        return sig_root, doc_root, c14n_inputs, references

    def _build_transforms_for_reference(
        self, *, transforms_node: _Element, reference: SignatureReference, exclude_c14n_transform_element: bool = True
    ):
        assert reference.c14n_method is not None
        if self.construction_method == SignatureConstructionMethod.enveloped:
            SubElement(
                transforms_node, self._ds_tag("Transform"), Algorithm=SignatureConstructionMethod.enveloped.value
            )
        if not exclude_c14n_transform_element:
            c14n_xform = SubElement(transforms_node, self._ds_tag("Transform"), Algorithm=reference.c14n_method.value)
            if reference.inclusive_ns_prefixes:
                SubElement(
                    c14n_xform, ec_tag("InclusiveNamespaces"), PrefixList=" ".join(reference.inclusive_ns_prefixes)
                )

    def _build_sig(
        self, sig_root, references, c14n_inputs, inclusive_ns_prefixes, exclude_c14n_transform_element=False
    ):
        signed_info = SubElement(sig_root, self._ds_tag("SignedInfo"), nsmap=self.namespaces)
        sig_c14n_method = SubElement(signed_info, self._ds_tag("CanonicalizationMethod"), Algorithm=self.c14n_alg.value)
        if inclusive_ns_prefixes:
            SubElement(sig_c14n_method, ec_tag("InclusiveNamespaces"), PrefixList=" ".join(inclusive_ns_prefixes))

        alias = self._signature_method_alias
        method_uri = alias if alias and self._signature_method_aliases[alias] == self.sign_alg else self.sign_alg.value
        signature_method = SubElement(signed_info, self._ds_tag("SignatureMethod"), Algorithm=method_uri)
        if self.signature_context:
            context = SubElement(
                signature_method,
                QName(namespaces.dsig_more26, "SignatureContext"),
                nsmap={"dsig-more26": namespaces.dsig_more26},
            )
            context.text = b64encode(self.signature_context).decode()
        for i, reference in enumerate(references):
            reference_node = SubElement(signed_info, self._ds_tag("Reference"), URI=reference.URI)
            payload = c14n_inputs[i]
            if isinstance(payload, _Element):
                if reference.c14n_method is None:
                    reference = replace(reference, c14n_method=self.c14n_alg)
                if reference.inclusive_ns_prefixes is None:
                    reference = replace(reference, inclusive_ns_prefixes=inclusive_ns_prefixes)
                if (
                    not exclude_c14n_transform_element
                    or self.construction_method == SignatureConstructionMethod.enveloped
                ):
                    self._build_transforms_for_reference(
                        transforms_node=SubElement(reference_node, self._ds_tag("Transforms")),
                        reference=reference,
                        exclude_c14n_transform_element=exclude_c14n_transform_element,
                    )
                if (reference.URI == "" or reference.URI.startswith("#")) and list(payload.iter(Comment)):
                    payload = deepcopy(payload)
                    strip_tags(payload, Comment)
                payload = self._c14n(
                    payload, algorithm=reference.c14n_method, inclusive_ns_prefixes=reference.inclusive_ns_prefixes
                )
            SubElement(reference_node, self._ds_tag("DigestMethod"), Algorithm=self.digest_alg.value)
            digest_value = SubElement(reference_node, self._ds_tag("DigestValue"))
            digest = self._get_digest(payload, algorithm=self.digest_alg)
            digest_value.text = b64encode(digest).decode()
        signature_value = SubElement(sig_root, self._ds_tag("SignatureValue"))
        return signed_info, signature_value

    def _build_signature_properties(self, signature_properties):
        # FIXME: make this use the annotator API
        obj = Element(self._ds_tag("Object"), attrib={"Id": "prop"}, nsmap=self.namespaces)
        signature_properties_el = Element(self._ds_tag("SignatureProperties"))
        for i, el in enumerate(signature_properties):
            signature_property = Element(
                self._ds_tag("SignatureProperty"),
                attrib={
                    "Id": el.attrib.pop("Id", f"sigprop{i}"),
                    "Target": el.attrib.pop("Target", f"#sigproptarget{i}"),
                },
            )
            signature_property.append(el)
            signature_properties_el.append(signature_property)
        obj.append(signature_properties_el)
        return obj

    def _serialize_key_value(self, key, key_info_node):
        """
        Add the public components of the key to the signature (see https://www.w3.org/TR/xmldsig-core2/#sec-KeyValue).
        """
        public_key = key.public_key()
        if self.sign_alg in _private_key_types:
            der_key = SubElement(key_info_node, dsig11_tag("DEREncodedKeyValue"), nsmap={"dsig11": namespaces.dsig11})
            der_key.text = b64encode(public_key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)).decode()
            return
        key_value = SubElement(key_info_node, self._ds_tag("KeyValue"))
        if self.sign_alg.name.startswith("RSA_") or self.sign_alg.name.startswith("SHA"):
            rsa_key_value = SubElement(key_value, self._ds_tag("RSAKeyValue"))
            modulus = SubElement(rsa_key_value, self._ds_tag("Modulus"))
            modulus.text = b64encode(long_to_bytes(public_key.public_numbers().n)).decode()
            exponent = SubElement(rsa_key_value, self._ds_tag("Exponent"))
            exponent.text = b64encode(long_to_bytes(public_key.public_numbers().e)).decode()
        elif self.sign_alg.name.startswith("DSA_"):
            dsa_key_value = SubElement(key_value, self._ds_tag("DSAKeyValue"))
            public_numbers = public_key.public_numbers()
            parameters = public_numbers.parameter_numbers
            for field, value in (
                ("p", parameters.p),
                ("q", parameters.q),
                ("g", parameters.g),
                ("y", public_numbers.y),
            ):
                e = SubElement(dsa_key_value, self._ds_tag(field.upper()))
                e.text = b64encode(long_to_bytes(value)).decode()
        elif self.sign_alg.name.startswith("ECDSA_"):
            ec_key_value = SubElement(key_value, dsig11_tag("ECKeyValue"), nsmap={"dsig11": namespaces.dsig11})
            named_curve = SubElement(  # noqa:F841
                ec_key_value, dsig11_tag("NamedCurve"), URI=self.known_ecdsa_curve_oids[public_key.curve.name]
            )
            public_key_node = SubElement(ec_key_value, dsig11_tag("PublicKey"))
            public_key_node.text = b64encode(
                public_key.public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
            ).decode()
