#!/usr/bin/env python

import hashlib
import itertools
import os
import re
import sys
import tempfile
import time
import unittest
import warnings
from base64 import b64decode, b64encode
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta, timezone
from functools import cache, partial
from glob import glob
from io import BytesIO, StringIO
from pathlib import Path
from typing import ClassVar
from unittest.mock import Mock
from xml.etree import ElementTree as stdlibElementTree

import cryptography.exceptions
import tsp_client
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, mldsa, padding, rsa, utils
from cryptography.utils import CryptographyDeprecationWarning
from lxml import etree
from tsp_client.testing import MockTSA

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
from signxml import (
    CanonicalizationMethod,
    DigestAlgorithm,
    ExternalSigningKey,
    InvalidCertificate,
    InvalidDigest,
    InvalidInput,
    InvalidSignature,
    ShortHMACKeyWarning,
    SignatureConfiguration,
    SignatureConstructionMethod,
    SignatureMethod,
    SignatureReference,
    SigningRequest,
    VerifyResult,
    XMLSignatureProcessor,
    XMLSigner,
    XMLVerifier,
    methods,
    namespaces,
    processor,
)
from signxml.util import SigningSettings, add_pem_header, bytes_to_long, ds_tag, long_to_bytes, xades_tag
from signxml.xades import (
    XAdESDataObjectFormat,
    XAdESSignatureConfiguration,
    XAdESSignaturePolicy,
    XAdESSigner,
    XAdESVerifier,
    XAdESVerifyResult,
)


def _generate_test_keys(*key_types):
    keys = {}
    for algorithm, key_type in key_types:
        try:
            keys[algorithm] = key_type.generate()
        except cryptography.exceptions.UnsupportedAlgorithm:
            continue
    return keys


def _eddsa_test_keys():
    return _generate_test_keys(
        (SignatureMethod.EDDSA_ED25519, ed25519.Ed25519PrivateKey),
        (SignatureMethod.EDDSA_ED448, ed448.Ed448PrivateKey),
    )


def _mldsa_test_keys():
    return _generate_test_keys(
        (SignatureMethod.ML_DSA_44, mldsa.MLDSA44PrivateKey),
        (SignatureMethod.ML_DSA_65, mldsa.MLDSA65PrivateKey),
        (SignatureMethod.ML_DSA_87, mldsa.MLDSA87PrivateKey),
    )


def _test_certificate(key, common_name="SignXML test", *, issuer=None, ca=False, now=None, serial=None, extensions=()):
    name = x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, common_name)])
    issuer_name, issuer_key = (name, key) if issuer is None else issuer
    algorithm = hashes.SHA256() if isinstance(issuer_key, ec.EllipticCurvePrivateKey) else None
    now = now or datetime.now(timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(issuer_name)
        .public_key(key.public_key())
        .serial_number(serial or x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        .add_extension(_key_usage(digital_signature=not ca, key_cert_sign=ca, crl_sign=ca), critical=True)
    )
    for extension in extensions:
        builder = builder.add_extension(extension, critical=False)
    return builder.sign(issuer_key, algorithm)


def _key_usage(digital_signature=False, key_cert_sign=False, crl_sign=False):
    return x509.KeyUsage(
        digital_signature=digital_signature,
        content_commitment=False,
        key_encipherment=False,
        data_encipherment=False,
        key_agreement=False,
        key_cert_sign=key_cert_sign,
        crl_sign=crl_sign,
        encipher_only=False,
        decipher_only=False,
    )


sha1_ok = SignatureConfiguration(signature_methods=list(SignatureMethod), digest_algorithms=list(DigestAlgorithm))
hmac_only = SignatureConfiguration(
    signature_methods=[sm for sm in SignatureMethod if "HMAC" in sm.name], digest_algorithms=list(DigestAlgorithm)
)
xades_sha1_ok = XAdESSignatureConfiguration(
    signature_methods=list(SignatureMethod), digest_algorithms=list(DigestAlgorithm)
)
example_cert_verification_time = datetime(2015, 1, 1, tzinfo=timezone.utc)
example_cert_config = SignatureConfiguration(verification_time=example_cert_verification_time)
xades_example_cert = XAdESSignatureConfiguration(verification_time=example_cert_verification_time)


def get_cert_midpoint_verification_time(cert_text):
    try:
        cert = x509.load_der_x509_certificate(b64decode("".join(cert_text.split())))
    except ValueError:
        return None
    return cert.not_valid_before_utc + (cert.not_valid_after_utc - cert.not_valid_before_utc) / 2


def reset_tree(t, method):
    if not isinstance(t, str):
        for s in t.findall(".//ds:Signature", namespaces=namespaces):
            if method == methods.enveloped and s.get("Id") == "placeholder":
                continue
            s.getparent().remove(s)


def get_no_dsig_key_usage_ee_policy_verifier_at_time(verification_time):
    class _Verifier(XMLVerifier):
        def verify(self, data, **kwargs):
            expect_config = kwargs.pop("expect_config", SignatureConfiguration())
            expect_config = replace(expect_config, verification_time=verification_time)
            return super().verify(data, expect_config=expect_config, **kwargs)

        def get_cert_chain_verifier(self, ca_pem_file, ee_policy, ca_policy):
            if ee_policy is None:
                ee_policy = x509.verification.ExtensionPolicy.webpki_defaults_ee()
            return super().get_cert_chain_verifier(ca_pem_file, ee_policy, ca_policy)

    return _Verifier()


def get_no_dsig_key_usage_ee_policy_verifier_for_year(year: int):
    verification_time = datetime(year, 1, 1, tzinfo=timezone.utc)
    return get_no_dsig_key_usage_ee_policy_verifier_at_time(verification_time)


def get_verifier_for_year(year: int):
    verification_time = datetime(year, 1, 1, tzinfo=timezone.utc)

    class _Verifier(XMLVerifier):
        def verify(self, data, **kwargs):
            expect_config = kwargs.pop("expect_config", SignatureConfiguration())
            expect_config = replace(expect_config, verification_time=verification_time)
            return super().verify(data, expect_config=expect_config, **kwargs)

    return _Verifier()


class URIResolver(etree.Resolver):
    def resolve(self, url, id, context):
        print(f"Resolving URL '{url}'")


parser = etree.XMLParser(load_dtd=True)
parser.resolvers.add(URIResolver())

interop_dir = os.path.join(os.path.dirname(__file__), "interop")


@cache
def _rsa_signing_chain():
    # Reserve the 1024-bit example.pem and example.key for legacy verification and rejection tests.
    ca_key = ec.generate_private_key(ec.SECP256R1())
    # Legacy XAdES serial numbers must fit libxml2's xsd:integer range.
    ca_cert = _test_certificate(ca_key, "Test CA", ca=True, now=example_cert_verification_time, serial=1)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    cert = _test_certificate(
        key,
        "*.example.com",
        issuer=(ca_cert.subject, ca_key),
        now=example_cert_verification_time,
        serial=2,
        extensions=[
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]),
        ],
    )
    pem = serialization.Encoding.PEM
    private_key = key.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    return cert.public_bytes(pem), private_key, ca_cert.public_bytes(pem)


class LoadExampleKeys:
    def load_example_keys(self):
        return _rsa_signing_chain()[:2]

    def load_example_ecdsa_keys(self):
        with open(os.path.join(os.path.dirname(__file__), "example_ecdsa.pem"), "rb") as fh:
            crt = fh.read()
        with open(os.path.join(os.path.dirname(__file__), "example_ecdsa.key"), "rb") as fh:
            key = fh.read()
        return crt, key


class TestVerifyXML(unittest.TestCase, LoadExampleKeys):
    def test_reject_manifests(self):
        config = SignatureConfiguration(require_x509=False)
        manifest = etree.fromstring(
            b'<ds:Manifest xmlns:ds="http://www.w3.org/2000/09/xmldsig#" Id="manifest">'
            b'<ds:Reference URI="unchecked.xml"><ds:DigestMethod '
            b'Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>'
            b"<ds:DigestValue>AA==</ds:DigestValue></ds:Reference></ds:Manifest>"
        )
        for method in methods:
            signed = XMLSigner(method=method, signature_algorithm=SignatureMethod.HMAC_SHA256).sign(
                manifest, key=b"secret", reference_uri="manifest.xml" if method == methods.detached else None
            )
            for resolved in (manifest, etree.tostring(manifest)):
                with self.subTest(method=method, resolved_type=type(resolved)):
                    with self.assertRaisesRegex(InvalidInput, "Manifest elements are not supported"):
                        XMLVerifier().verify(
                            signed,
                            hmac_key=b"secret",
                            expect_config=config,
                            uri_resolver=Mock(return_value=resolved),
                            validate_schema=False,
                        )
        # Unrelated application elements named Manifest remain ordinary signed data.
        for xml in (b"<Manifest/>", b'<Manifest xmlns="urn:application"/>'):
            signed = XMLSigner(signature_algorithm=SignatureMethod.HMAC_SHA256).sign(
                etree.fromstring(xml), key=b"secret"
            )
            XMLVerifier().verify(signed, hmac_key=b"secret", expect_config=config)

    def test_empty_hmac_key(self):
        signer = XMLSigner(signature_algorithm=SignatureMethod.HMAC_SHA256)
        config = SignatureConfiguration(require_x509=False)
        signed = signer.sign(etree.Element("data"), key=b"x" * 16)
        with warnings.catch_warnings():
            warnings.simplefilter("error", ShortHMACKeyWarning)
            for key in (b"", ""):
                with self.subTest(key=key), self.assertRaisesRegex(InvalidInput, "HMAC key"):
                    signer.sign(etree.Element("data"), key=key)
            with self.assertRaisesRegex(InvalidInput, "HMAC key"):
                XMLVerifier().verify(signed, hmac_key=b"", expect_config=config)

    def test_short_hmac_key_warning(self):
        self.assertTrue(issubclass(ShortHMACKeyWarning, UserWarning))
        signer = XMLSigner(signature_algorithm=SignatureMethod.HMAC_SHA256)
        config = SignatureConfiguration(require_x509=False)
        for key, length_bits in ((b"x", 8), (b"x" * 15, 120)):
            with self.subTest(length_bits=length_bits):
                message = rf"^Loaded a {length_bits}-bit HMAC secret\. Use a secret of at least 128 bits\.$"
                with self.assertWarnsRegex(ShortHMACKeyWarning, message):
                    signed = signer.sign(etree.Element("data"), key=key)
                with self.assertWarnsRegex(ShortHMACKeyWarning, message):
                    XMLVerifier().verify(signed, hmac_key=key, expect_config=config)

    def test_hmac_key_length_in_bytes(self):
        signer = XMLSigner(signature_algorithm=SignatureMethod.HMAC_SHA256)
        config = SignatureConfiguration(require_x509=False)
        with warnings.catch_warnings():
            warnings.simplefilter("error", ShortHMACKeyWarning)
            for key in ("é" * 8, "x" * 17):
                with self.subTest(key=key):
                    signed = signer.sign(etree.Element("data"), key=key)
                    XMLVerifier().verify(signed, hmac_key=key.encode(), expect_config=config)

    def test_hmac_output_length(self):
        config = SignatureConfiguration(require_x509=False)
        for length in ("256", " +0256 ", "40", "160", "257", "0", "-1", "2_56", "256.0", "", "invalid"):
            with self.subTest(length=length):
                signer = XMLSigner(signature_algorithm=SignatureMethod.HMAC_SHA256)
                root = signer.sign(etree.fromstring(b"<data/>"), key=b"secret")
                info = root.find("ds:Signature/ds:SignedInfo", namespaces)
                etree.SubElement(info.find("ds:SignatureMethod", namespaces), ds_tag("HMACOutputLength")).text = length
                # Authenticate the declared length so rejection cannot be attributed to a stale SignatureValue.
                mac = cryptography.hazmat.primitives.hmac.HMAC(b"secret", hashes.SHA256())
                mac.update(signer._c14n(info, algorithm=signer.c14n_alg))
                root.find("ds:Signature/ds:SignatureValue", namespaces).text = b64encode(mac.finalize()).decode()
                if length in ("256", " +0256 "):
                    XMLVerifier().verify(root, hmac_key=b"secret", expect_config=config)
                else:
                    with self.assertRaisesRegex(InvalidInput, "HMACOutputLength"):
                        XMLVerifier().verify(root, hmac_key=b"secret", expect_config=config, validate_schema=False)

        method = info.find("ds:SignatureMethod", namespaces)
        etree.SubElement(method, ds_tag("HMACOutputLength")).text = "256"
        with self.assertRaisesRegex(InvalidInput, "HMACOutputLength"):
            XMLVerifier().verify(root, hmac_key=b"secret", expect_config=config, validate_schema=False)
        method.remove(method[-1])
        method[0].text = "256"
        method.set("Algorithm", SignatureMethod.RSA_SHA256.value)
        with self.assertRaisesRegex(InvalidInput, "only supported for HMAC"):
            XMLVerifier().verify(root, expect_config=config, validate_schema=False)

    def test_octet_stream_canonicalization(self):
        # Independently signed by xmlsec 1.3.13, with HMAC key b"secret".
        payload = b'<data b="2" a="1">hello</data>'
        for filename, encoded in (("bytes-to-c14n.xml", payload), ("base64-to-c14n.xml", b64encode(payload))):
            with self.subTest(filename=filename):
                root = etree.parse(os.path.join(os.path.dirname(__file__), filename))
                result = XMLVerifier().verify(
                    root,
                    hmac_key=b"secret",
                    uri_resolver=Mock(return_value=encoded),
                    expect_config=SignatureConfiguration(require_x509=False),
                )
                self.assertEqual(result.signed_data, b'<data a="1" b="2">hello</data>')
                self.assertIsNone(result.signing_certificate)

    def test_transform_order_and_xml_parsing(self):
        verifier = XMLVerifier()
        verifier.config = SignatureConfiguration()
        c14n = CanonicalizationMethod.EXCLUSIVE_XML_CANONICALIZATION_1_0_WITH_COMMENTS.value
        transforms = etree.Element(ds_tag("Transforms"))
        etree.SubElement(transforms, ds_tag("Transform"), Algorithm=c14n)
        etree.SubElement(transforms, ds_tag("Transform"), Algorithm=methods.enveloped.value)
        payload = etree.fromstring(
            b'<data xmlns:ds="http://www.w3.org/2000/09/xmldsig#">'
            b'<!--external comment--><ds:Signature Id="other"/><ds:Signature Id="active"/></data>'
        )
        result = verifier._apply_transforms(payload, transforms_node=transforms, signature=payload[-1])
        self.assertIn(b'Id="other"', result)
        self.assertNotIn(b'Id="active"', result)
        # An explicit C14N before the enveloped transform still needs final implicit C14N.
        self.assertNotIn(b"<!--", result)
        transforms.remove(transforms[-1])
        result = verifier._apply_transforms(payload, transforms_node=transforms, signature=payload[-1])
        self.assertIn(b"<!--external comment-->", result)
        with self.assertRaisesRegex(InvalidInput, "DTD"):
            verifier._apply_transforms(
                b'<!DOCTYPE data [<!ENTITY e "payload">]><data>&e;</data>',
                transforms_node=transforms,
                signature=payload[-1],
            )
        transforms[0].set("Algorithm", "urn:unsupported-transform")
        with self.assertRaisesRegex(InvalidInput, "Unsupported transform"):
            verifier._apply_transforms(payload, transforms_node=transforms, signature=payload[-1])

    def test_same_document_comments(self):
        # Independently signed by xmlsec 1.3.13, with HMAC key b"secret".
        config = SignatureConfiguration(require_x509=False)
        for filename in ("short-id-comments.xml", "empty-uri-comments.xml"):
            with self.subTest(filename=filename):
                root = etree.parse(os.path.join(os.path.dirname(__file__), filename)).getroot()
                result = XMLVerifier().verify(root, hmac_key=b"secret", expect_config=config)
                self.assertNotIn(b"<!--", result.signed_data)
                self.assertEqual(len(root.xpath("//comment()")), 1)
                root.xpath("//comment()")[0].text = "unsigned comment"
                XMLVerifier().verify(root, hmac_key=b"secret", expect_config=config)
                root.find("data").text = "tampered"
                with self.assertRaises(InvalidDigest):
                    XMLVerifier().verify(root, hmac_key=b"secret", expect_config=config)

    def test_enveloped_signature_tail(self):
        root = etree.fromstring(
            b'<data>before<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#" Id="placeholder"/>after</data>'
        )
        signed = XMLSigner(signature_algorithm=SignatureMethod.HMAC_SHA256).sign(root, key=b"secret")
        config = SignatureConfiguration(require_x509=False)
        result = XMLVerifier().verify(signed, hmac_key=b"secret", expect_config=config)
        self.assertEqual(result.signed_data, b"<data>beforeafter</data>")
        self.assertIsNone(result.signature_xml.tail)

        signed.find(ds_tag("Signature")).tail = "tampered"
        with self.assertRaises(InvalidDigest):
            XMLVerifier().verify(signed, hmac_key=b"secret", expect_config=config)

    def test_signature_tail_outside_reference(self):
        root = etree.fromstring(b'<root><data Id="part">hello</data></root>')
        signed = XMLSigner(signature_algorithm=SignatureMethod.HMAC_SHA256).sign(
            root, key=b"secret", reference_uri="#part"
        )
        signed.find(ds_tag("Signature")).tail = "outside the signed fragment"
        result = XMLVerifier().verify(
            signed, hmac_key=b"secret", expect_config=SignatureConfiguration(require_x509=False)
        )
        self.assertEqual(result.signed_data, b'<data Id="part">hello</data>')
        self.assertIsNone(result.signature_xml.tail)

    def test_reference_transform_isolation(self):
        source = (
            b'<data xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="data">'
            b'<ds:Signature Id="placeholder"/><item ID="item">'
            b'<!--unsigned comment--><ds:Signature Id="other"/></item></data>'
        )
        for references in (["data"], ["data", "item"]):
            with self.subTest(references=references):
                root = etree.fromstring(source)
                signed = XMLSigner(signature_algorithm=SignatureMethod.HMAC_SHA256).sign(
                    root, key=b"secret", reference_uri=references
                )
                self.assertEqual(etree.tostring(root), source)
                serialized = etree.tostring(signed)
                result = XMLVerifier().verify(
                    signed,
                    hmac_key=b"secret",
                    expect_config=SignatureConfiguration(require_x509=False, expect_references=len(references)),
                )
                self.assertEqual(etree.tostring(signed), serialized)
                for verified in result if isinstance(result, list) else [result]:
                    self.assertIsNotNone(verified.signature_xml.find("ds:SignedInfo", namespaces))
                    self.assertEqual(verified.signed_xml.find(".//ds:Signature", namespaces).get("Id"), "other")
                    self.assertEqual(verified.signed_xml.xpath(".//comment()"), [])

    def test_signing_same_document_comments(self):
        for method in methods:
            with self.subTest(method=method):
                root = etree.fromstring(b'<data Id="p">before<!--comment-->after</data>')
                signed = XMLSigner(
                    method=method,
                    signature_algorithm=SignatureMethod.HMAC_SHA256,
                    c14n_algorithm=CanonicalizationMethod.EXCLUSIVE_XML_CANONICALIZATION_1_0_WITH_COMMENTS,
                ).sign(root, key=b"secret")
                if method == methods.detached:
                    container = etree.Element("root")
                    container.extend([root, signed])
                    signed = container
                result = XMLVerifier().verify(
                    signed,
                    hmac_key=b"secret",
                    expect_config=SignatureConfiguration(require_x509=False),
                )
                self.assertNotIn(b"<!--", result.signed_data)
                self.assertIn(b"beforeafter", result.signed_data)
                self.assertEqual(len(root.xpath("//comment()")), 1)

    # Base64 fixtures were signed with xmlsec 1.3.12, HMAC key b"demo-key", and decoded payload b"Hello".
    def test_base64_transform_octet_stream(self):
        with open(os.path.join(os.path.dirname(__file__), "base64-detached.xml"), "rb") as fh:
            signature = fh.read()
        config = SignatureConfiguration(require_x509=False, signature_methods=frozenset({SignatureMethod.HMAC_SHA256}))
        for encoded in (b"SGVsbG8=", b"SGVs\nbG8="):
            with self.subTest(encoded=encoded):
                resolver = Mock(return_value=encoded)
                result = XMLVerifier().verify(
                    signature, hmac_key=b"demo-key", uri_resolver=resolver, expect_config=config
                )
                resolver.assert_called_once_with("payload.b64")
                self.assertEqual(result.signed_data, b"Hello")
                self.assertIsNone(result.signed_xml)

        with self.assertRaises(InvalidDigest):
            XMLVerifier().verify(
                signature, hmac_key=b"demo-key", uri_resolver=lambda uri: b"SGVsbG8h", expect_config=config
            )

    def test_base64_transform_xml_text_nodes(self):
        with open(os.path.join(os.path.dirname(__file__), "base64-subtree.xml"), "rb") as fh:
            signature = fh.read()
        config = SignatureConfiguration(require_x509=False, signature_methods=frozenset({SignatureMethod.HMAC_SHA256}))
        for payload_xml in (
            b'<data Id="payload">SGVsbG8=</data>',
            b'<data Id="payload">SGVs<part>bG8=</part></data>',
            b'<data Id="payload">S<part>G<inner>Vs</inner>b</part>G8=</data>',
            b'<data Id="payload"><part>SGVs</part><part>bG8=</part></data>',
            b'<data Id="payload" ignored="attribute">SGVs<!--comment--><?pi ignored?>bG8=</data>',
            b'<data Id="payload">SGVs\n<part>bG8=</part>\n</data>',
        ):
            with self.subTest(payload=payload_xml):
                root = etree.fromstring(signature)
                payload = etree.fromstring(payload_xml)
                payload.tail = "outside the referenced subtree"
                root.replace(root.find("data"), payload)
                result = XMLVerifier().verify(root, hmac_key=b"demo-key", expect_config=config)
                self.assertEqual(result.signed_data, b"Hello")
                self.assertIsNone(result.signed_xml)

        root = etree.fromstring(signature)
        root.replace(root.find("data"), etree.fromstring(b'<data Id="payload">SGVs<part>bG8h</part></data>'))
        with self.assertRaises(InvalidDigest):
            XMLVerifier().verify(root, hmac_key=b"demo-key", expect_config=config)

    def test_example_multi(self):
        with open(os.path.join(os.path.dirname(__file__), "example.pem")) as fh:
            cert = fh.read()
        example_file = os.path.join(os.path.dirname(__file__), "example-125.xml")
        XMLVerifier().verify(
            data=etree.parse(example_file),
            x509_cert=cert,
            expect_references=2,
            expect_config=example_cert_config,
        )

    def test_example_multi_unspecified_reference_count(self):
        with open(os.path.join(os.path.dirname(__file__), "example.pem")) as fh:
            cert = fh.read()
        example_file = os.path.join(os.path.dirname(__file__), "example-125.xml")
        res = XMLVerifier().verify(
            data=etree.parse(example_file),
            x509_cert=cert,
            expect_references=True,
            expect_config=example_cert_config,
        )

        self.assertIsInstance(res, list)
        self.assertEqual(2, len(res))

    def test_inherited_namespace_limit_before_validation(self):
        root = etree.Element("root", nsmap={"ds": namespaces.ds, "p": "urn:outer"})
        signature = etree.SubElement(root, ds_tag("Signature"))
        etree.SubElement(signature, ds_tag("Object"), nsmap={"p": "urn:inner"})
        verifier = XMLVerifier()
        verifier._max_namespaces = 2
        for validate_schema in (True, False):
            with self.subTest(validate_schema=validate_schema):
                with self.assertRaisesRegex(InvalidInput, "Too many namespace declarations"):
                    verifier.verify(root, validate_schema=validate_schema)

    def test_signature_namespace_limits(self):
        verifier = XMLVerifier()
        signature = etree.Element(ds_tag("Signature"))
        obj = etree.SubElement(signature, ds_tag("Object"))
        prefix, uri = "p" * 128, "urn:" + "a" * 1020
        verifier._max_namespaces = 2
        etree.SubElement(obj, "a", nsmap={prefix: uri})
        etree.SubElement(obj, "b", nsmap={"p": "urn:b"})
        verifier._check_signature_limits(signature)
        for declaration in ({prefix + "x": uri}, {prefix: uri + "x"}):
            with self.subTest(declaration=declaration):
                child = etree.SubElement(obj, "c", nsmap=declaration)
                with self.assertRaisesRegex(InvalidInput, "Namespace prefix or URI"):
                    verifier._check_signature_limits(signature)
                obj.remove(child)

    def test_expanded_element_name_limit(self):
        verifier = XMLVerifier()
        signature = etree.Element(ds_tag("Signature"), nsmap={"p": "urn:example"})
        obj = etree.SubElement(signature, ds_tag("Object"))
        child = etree.SubElement(obj, "{urn:example}item")
        verifier._max_expanded_name_bytes = sum(len(node.tag.encode()) for node in signature.iter())
        verifier._check_signature_limits(signature)
        etree.SubElement(obj, child.tag)
        with self.assertRaisesRegex(InvalidInput, "expanded element names"):
            verifier._check_signature_limits(signature)

    def test_signed_info_node_limit(self):
        verifier = XMLVerifier()
        signature = etree.Element(ds_tag("Signature"))
        signed_info = etree.SubElement(signature, ds_tag("SignedInfo"))
        signed_info.append(etree.ProcessingInstruction("note", 'value="text"'))
        for i in range((1024 - 2) // 2):
            etree.SubElement(signed_info, ds_tag("Reference"), URI=f"#item{i}")
        obj = etree.SubElement(signature, ds_tag("Object"))
        etree.SubElement(obj, "payload")
        verifier._check_signature_limits(signature)
        signed_info.set("Id", "info")
        for validate_schema in (True, False):
            with self.assertRaisesRegex(InvalidInput, "nodes and attributes in SignedInfo"):
                verifier.verify(signature, validate_schema=validate_schema)

    def test_inclusive_namespace_prefix_limits(self):
        verifier = XMLVerifier()
        signature = etree.Element(ds_tag("Signature"))
        signed_info = etree.SubElement(signature, ds_tag("SignedInfo"))
        method = etree.SubElement(signed_info, ds_tag("CanonicalizationMethod"))
        params = etree.SubElement(method, f"{{{namespaces.ec}}}InclusiveNamespaces")
        params.set("PrefixList", " ".join(f"p{i}" for i in range(64)))
        verifier._check_signature_limits(signature)
        for prefixes in (params.get("PrefixList") + " extra", "p" * 129):
            params.set("PrefixList", prefixes)
            with self.assertRaisesRegex(InvalidInput, "InclusiveNamespaces PrefixList"):
                verifier._check_signature_limits(signature)

    def test_exclusive_c14n_schema(self):
        schema = processor.get_schema("exc-c14n.xsd")
        schema.assertValid(etree.Element(f"{{{namespaces.ec}}}InclusiveNamespaces", PrefixList="ds #default"))

    def test_schema_cache_is_scoped_to_processor_subclasses(self):
        for first, second in ((XMLVerifier, XAdESVerifier), (XAdESVerifier, XMLVerifier)):
            for cls in (XMLVerifier, XAdESVerifier):
                if "_schemas" in cls.__dict__:
                    delattr(cls, "_schemas")

            first_schemas = first.schemas()
            second_schemas = second.schemas()

            self.assertIsNot(first_schemas, second_schemas)
            self.assertEqual(len(first_schemas), len(first.schema_files))
            self.assertEqual(len(second_schemas), len(second.schema_files))

    def test_schema_cache_is_thread_safe_on_first_access(self):
        class ThreadedProcessor(processor.XMLProcessor):
            schema_files: ClassVar[list[str]] = ["schema-a.xsd", "schema-b.xsd"]

        original_get_schema = processor.get_schema
        original_schemas = processor.XMLProcessor._schemas
        calls = []

        def fake_get_schema(schema_file):
            time.sleep(0.01)
            calls.append(schema_file)
            return schema_file

        processor.XMLProcessor._schemas = []
        processor.get_schema = fake_get_schema
        try:
            with ThreadPoolExecutor(max_workers=8) as executor:
                results = list(executor.map(lambda _: ThreadedProcessor.schemas(), range(8)))
        finally:
            processor.get_schema = original_get_schema
            processor.XMLProcessor._schemas = original_schemas
            if "_schemas" in ThreadedProcessor.__dict__:
                delattr(ThreadedProcessor, "_schemas")

        self.assertEqual(ThreadedProcessor.schema_files, calls)
        self.assertTrue(all(result is results[0] for result in results))


class TestDSA(unittest.TestCase):
    def test_dsa_signing_rejected(self):
        for algorithm in (SignatureMethod.DSA_SHA256, "dsa-sha256", SignatureMethod.DSA_SHA256.value):
            for signer in (XMLSigner, XAdESSigner):
                with self.subTest(algorithm=algorithm, signer=signer), self.assertRaisesRegex(InvalidInput, "DSA"):
                    signer(signature_algorithm=algorithm)

    def test_dsa_keys_rejected(self):
        path = Path(interop_dir) / "phaos-xmldsig-three" / "certs" / "enc-dsa-key.der"
        key = serialization.load_der_private_key(path.read_bytes(), password=b"test")
        pem = key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
        for signing_key in (key, pem):
            with self.subTest(key_type=type(signing_key)), self.assertRaisesRegex(InvalidInput, "private key"):
                XMLSigner().sign(etree.Element("Test"), key=signing_key)
        callback = Mock()
        with self.assertRaisesRegex(InvalidInput, "public key"):
            ExternalSigningKey(public_key=key.public_key(), signer=callback)
        callback.assert_not_called()

    def test_dsa_sha1_verification_requires_opt_in(self):
        fixture_dir = Path(interop_dir) / "phaos-xmldsig-three"
        signed = (fixture_dir / "signature-dsa-enveloped.xml").read_bytes()
        cert = (fixture_dir / "certs" / "dsa-cert.pem").read_bytes()
        config = SignatureConfiguration(verification_time=datetime(2005, 1, 1, tzinfo=timezone.utc))
        with self.assertRaisesRegex(InvalidInput, "DSA_SHA1 forbidden"):
            XMLVerifier().verify(signed, x509_cert=cert, expect_config=config)
        config = replace(
            config,
            signature_methods=frozenset({SignatureMethod.DSA_SHA1}),
            digest_algorithms=frozenset({DigestAlgorithm.SHA1}),
        )
        result = XMLVerifier().verify(signed, x509_cert=cert, expect_config=config)
        self.assertEqual(result.signed_xml.findtext("name"), "Alfonso Soriano")


class TestSignXML(unittest.TestCase, LoadExampleKeys):
    @classmethod
    def setUpClass(cls):
        cls.example_xml_files = (
            os.path.join(os.path.dirname(__file__), "example.xml"),
            os.path.join(os.path.dirname(__file__), "example2.xml"),
        )
        cls.keys = {
            "hmac": b"secret",
            "rsa": rsa.generate_private_key(public_exponent=65537, key_size=2048),
            "ecdsa": ec.generate_private_key(curve=ec.SECP384R1()),
        }

    def test_basic_signxml_statements(self):
        self.assertEqual(SignatureMethod.RSA_SHA256.value, "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256")
        self.assertEqual(SignatureConstructionMethod.enveloped, methods.enveloped)
        with self.assertRaisesRegex(InvalidInput, "Unknown signature construction method"):
            XMLSigner(method=None)

        with self.assertRaisesRegex(InvalidInput, "must be an XML element"):
            XMLSigner(signature_algorithm="hmac-sha256").sign("x", key=b"abc")

        config = SignatureConfiguration()
        digest_algs = config.digest_algorithms
        message_keys = {**_eddsa_test_keys(), **_mldsa_test_keys()}
        sig_algs = [
            sm
            for sm in config.signature_methods
            if sm != SignatureMethod.DSA_SHA256
            and (not sm.name.startswith(("EDDSA_", "ML_DSA_")) or sm in message_keys)
        ]
        c14n_algs = {
            "http://www.w3.org/2001/10/xml-exc-c14n#",
            "http://www.w3.org/2001/10/xml-exc-c14n#WithComments",
        }

        def test_case(case):
            digest_alg, sig_alg, method, c14n_alg = case
            data = [etree.parse(f).getroot() for f in self.example_xml_files]
            # FIXME: data.extend(stdlibElementTree.parse(f).getroot() for f in (self.example_xml_files)
            data.append(stdlibElementTree.parse(self.example_xml_files[0]).getroot())
            data.append("x y \n z t\n я\n")
            for d in data:
                if isinstance(d, str) and method != methods.enveloping:
                    continue
                print(digest_alg.name, sig_alg.name, c14n_alg, method, type(d))
                reset_tree(d, method)
                signer = XMLSigner(
                    method=method,
                    signature_algorithm=sig_alg,
                    digest_algorithm=digest_alg,
                    c14n_algorithm=c14n_alg,
                )
                sig_alg_type = "rsa" if "RSA_MGF1" in sig_alg.name else sig_alg.name.split("_")[0].lower()
                key = message_keys[sig_alg] if sig_alg in message_keys else self.keys[sig_alg_type]
                signed = signer.sign(d, key=key, reference_uri="URI" if method == methods.detached else None)
                # print(etree.tostring(signed))
                hmac_key = self.keys["hmac"] if sig_alg_type == "hmac" else None
                expect_config = hmac_only if sig_alg_type == "hmac" else config
                verify_kwargs = {
                    "require_x509": False,
                    "hmac_key": hmac_key,
                    "validate_schema": True,
                    "expect_config": expect_config,
                }

                if method == methods.detached:

                    def resolver(uri, data=d):
                        if isinstance(data, stdlibElementTree.Element):
                            return etree.fromstring(stdlibElementTree.tostring(data))
                        else:
                            return data

                    verify_kwargs["uri_resolver"] = resolver

                signed_data = etree.tostring(signed)
                XMLVerifier().verify(signed_data, **verify_kwargs)
                XMLVerifier().verify(signed_data, parser=parser, **verify_kwargs)
                res = XMLVerifier().verify(signed_data, id_attribute="Id", **verify_kwargs)
                self.assertIsInstance(res, VerifyResult)
                for attr in "signed_data", "signed_xml", "signature_xml":
                    self.assertTrue(hasattr(res, attr))

                if res.signed_xml is not None:
                    # Ensure the signature is not part of the signed data
                    self.assertIsNone(res.signed_xml.find(".//{http://www.w3.org/2000/09/xmldsig#}Signature"))
                    self.assertNotEqual(res.signed_xml.tag, "{http://www.w3.org/2000/09/xmldsig#}Signature")

                # Ensure the signature was returned
                self.assertEqual(res.signature_xml.tag, "{http://www.w3.org/2000/09/xmldsig#}Signature")

                if method == methods.enveloping:
                    with self.assertRaisesRegex(InvalidInput, "Unable to resolve reference URI"):
                        XMLVerifier().verify(signed_data, id_attribute="X", **verify_kwargs)

                with self.assertRaisesRegex(InvalidInput, "Expected a X.509 certificate based signature"):
                    XMLVerifier().verify(
                        signed_data,
                        hmac_key=hmac_key,
                        uri_resolver=verify_kwargs.get("uri_resolver"),
                        expect_config=expect_config,
                    )

                if method != methods.detached:
                    with self.assertRaisesRegex(InvalidSignature, "Digest mismatch"):
                        mangled_sig = signed_data.replace(b"Austria", b"Mongolia").replace(b"x y", b"a b")
                        XMLVerifier().verify(mangled_sig, **verify_kwargs)

                with self.assertRaises(cryptography.exceptions.InvalidSignature):
                    mangled_sig = signed_data.replace(b"<ds:DigestValue>", b"<ds:DigestValue>!")
                    XMLVerifier().verify(mangled_sig, **verify_kwargs)

                with self.assertRaises(cryptography.exceptions.InvalidSignature):
                    sig_value = re.search(b"<ds:SignatureValue>(.+?)</ds:SignatureValue>", signed_data).group(1)
                    mangled_sig = re.sub(
                        b"<ds:SignatureValue>(.+?)</ds:SignatureValue>",
                        b"<ds:SignatureValue>" + b64encode(b64decode(sig_value)[::-1]) + b"</ds:SignatureValue>",
                        signed_data,
                    )
                    XMLVerifier().verify(mangled_sig, **verify_kwargs)

                with self.assertRaises(etree.XMLSyntaxError):
                    XMLVerifier().verify("", hmac_key=hmac_key, require_x509=False)

                if sig_alg_type == "hmac":
                    with self.assertRaisesRegex(InvalidSignature, "Signature mismatch"):
                        verify_kwargs["hmac_key"] = b"SECRET"
                        XMLVerifier().verify(signed_data, **verify_kwargs)

        executor = ThreadPoolExecutor()
        for _ in executor.map(test_case, itertools.product(digest_algs, sig_algs, methods, c14n_algs)):
            pass

    def test_reject_short_rsa_signing_keys(self):
        pem = Path(__file__).with_name("example.key").read_bytes()
        key = serialization.load_pem_private_key(pem, password=None)
        self.assertEqual(key.key_size, 1024)
        callback = Mock()
        external = ExternalSigningKey(public_key=key.public_key(), signer=callback)
        for algorithm in (SignatureMethod.RSA_SHA256, SignatureMethod.SHA256_RSA_MGF1):
            signer = XMLSigner(signature_algorithm=algorithm)
            for signing_key in (pem, key, external):
                with self.subTest(algorithm=algorithm, key_type=type(signing_key)):
                    with self.assertRaisesRegex(InvalidInput, "at least 2048 bits"):
                        signer.sign(etree.Element("Test"), key=signing_key)
            with self.assertRaisesRegex(InvalidInput, "at least 2048 bits"):
                external.sign(SigningRequest(b"SignedInfo", algorithm))
        callback.assert_not_called()

    def test_rsa_and_ec_keys_match_the_signature_method(self):
        rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        ec_key = ec.generate_private_key(ec.SECP256R1())
        for algorithm, key in (
            (SignatureMethod.RSA_SHA256, ec_key),
            (SignatureMethod.SHA256_RSA_MGF1, ec_key),
            (SignatureMethod.ECDSA_SHA256, rsa_key),
        ):
            pem = key.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
            )
            for signing_key in (key, pem):
                with self.subTest(algorithm=algorithm, pem=signing_key is pem):
                    with self.assertRaisesRegex(InvalidInput, "requires a matching private key"):
                        XMLSigner(signature_algorithm=algorithm).sign(etree.Element("Test"), key=signing_key)

    def test_add_pem_header(self):
        pem, _ = self.load_example_keys()
        lines = pem.decode().splitlines()[1:-1]
        body = "".join(lines)
        expected = pem.rstrip(b"\n")
        self.assertEqual(add_pem_header(body), expected)
        self.assertEqual(add_pem_header("\n".join(lines)), expected)
        self.assertEqual(add_pem_header(f" \t{body[:17]}\r\n {body[17:]}\n"), expected)
        self.assertEqual(add_pem_header(pem), pem)

    def test_x509_certs(self):
        verifier = get_no_dsig_key_usage_ee_policy_verifier_for_year(2015)
        tree = etree.parse(self.example_xml_files[0])
        crt, key, ca_cert = _rsa_signing_chain()
        for method in methods.enveloped, methods.enveloping:
            data = tree.getroot()
            reset_tree(data, method)
            signer = XMLSigner(method=method, signature_algorithm=SignatureMethod.RSA_SHA256)
            signed = signer.sign(data, key=key, cert=crt)
            signed_data = etree.tostring(signed)
            verifier.verify(signed_data, x509_cert=crt, expect_config=example_cert_config)
            verifier.verify(signed_data, x509_cert=x509.load_pem_x509_certificate(crt))
            verifier.verify(signed_data, x509_cert=crt, cert_subject_name="*.example.com")

            with self.assertRaises(ValueError):
                verifier.verify(signed_data, x509_cert=crt[::-1])

            with self.assertRaises(InvalidSignature):
                verifier.verify(signed_data, x509_cert=crt, cert_subject_name="test")

            # FIXME: create new test case with reconfigured CA/EKU
            with tempfile.TemporaryDirectory() as temp_dir:
                ca_pem_file = Path(temp_dir) / "ca.pem"
                ca_pem_file.write_bytes(ca_cert)
                with self.assertRaisesRegex(InvalidCertificate, "required EKU not found"):
                    verifier.verify(signed_data, ca_pem_file=ca_pem_file)

            with self.assertRaisesRegex(InvalidCertificate, "required EKU not found"):
                verifier.verify(signed_data)

            # TODO: negative: verify with wrong cert, wrong CA

    def test_x509_cert_chain_verification_time(self):
        tree = etree.parse(self.example_xml_files[0])
        ca_key = ec.generate_private_key(ec.SECP384R1())
        ca_name = x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, "SignXML Test CA")])
        ca_cert = (
            x509.CertificateBuilder()
            .subject_name(ca_name)
            .issuer_name(ca_name)
            .public_key(ca_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime(2020, 1, 1, tzinfo=timezone.utc))
            .not_valid_after(datetime(2030, 1, 1, tzinfo=timezone.utc))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(_key_usage(key_cert_sign=True, crl_sign=True), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
            .sign(ca_key, hashes.SHA384())
        )

        leaf_key = ec.generate_private_key(ec.SECP384R1())
        leaf_cert = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, "XML Signature Test")]))
            .issuer_name(ca_cert.subject)
            .public_key(leaf_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime(2020, 1, 1, tzinfo=timezone.utc))
            .not_valid_after(datetime(2021, 1, 1, tzinfo=timezone.utc))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(_key_usage(digital_signature=True), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(leaf_key.public_key()), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
            .sign(ca_key, hashes.SHA384())
        )

        signer = XMLSigner(method=methods.enveloped, signature_algorithm=SignatureMethod.ECDSA_SHA384)
        signed = signer.sign(tree.getroot(), key=leaf_key, cert=[leaf_cert])
        signed_data = etree.tostring(signed)

        XMLVerifier().verify(
            signed_data,
            x509_cert=leaf_cert,
            expect_config=SignatureConfiguration(verification_time=datetime(2020, 6, 1, tzinfo=timezone.utc)),
        )
        with self.assertRaisesRegex(
            InvalidCertificate, "provided x509_cert.*certificate is not yet valid.*SignatureConfiguration"
        ):
            XMLVerifier().verify(
                signed_data,
                x509_cert=leaf_cert,
                expect_config=SignatureConfiguration(verification_time=datetime(2019, 1, 1, tzinfo=timezone.utc)),
            )
        with self.assertRaisesRegex(
            InvalidCertificate, "provided x509_cert.*certificate has expired.*SignatureConfiguration"
        ):
            XMLVerifier().verify(
                signed_data,
                x509_cert=leaf_cert,
                expect_config=SignatureConfiguration(verification_time=datetime(2025, 1, 1, tzinfo=timezone.utc)),
            )

        with tempfile.TemporaryDirectory() as temp_dir:
            ca_pem_file = os.path.join(temp_dir, "ca.pem")
            with open(ca_pem_file, "wb") as fh:
                fh.write(ca_cert.public_bytes(serialization.Encoding.PEM))

            XMLVerifier().verify(
                signed_data,
                ca_pem_file=ca_pem_file,
                expect_config=SignatureConfiguration(verification_time=datetime(2020, 6, 1, tzinfo=timezone.utc)),
            )
            with self.assertRaisesRegex(
                InvalidCertificate,
                "X509Data/X509Certificate certificate at index 0.*certificate has expired.*SignatureConfiguration",
            ):
                XMLVerifier().verify(
                    signed_data,
                    ca_pem_file=ca_pem_file,
                    expect_config=SignatureConfiguration(verification_time=datetime(2025, 1, 1, tzinfo=timezone.utc)),
                )

    def test_issue_284_expired_certificate_can_verify_at_signing_time(self):
        issue_file = os.path.join(os.path.dirname(__file__), "issues", "issue_284_expired_cert.xml")
        with open(issue_file, "rb") as fh:
            signed_xml = fh.read()
        doc = etree.fromstring(signed_xml)
        cert_text = doc.find(".//ds:X509Certificate", namespaces=namespaces).text
        signing_cert = x509.load_der_x509_certificate(b64decode(cert_text))
        config = SignatureConfiguration(
            signature_methods=frozenset({SignatureMethod.RSA_SHA1}),
            digest_algorithms=frozenset({DigestAlgorithm.SHA1}),
            default_reference_c14n_method=CanonicalizationMethod.CANONICAL_XML_1_0,
        )

        verifier = XMLVerifier()
        with self.assertRaisesRegex(
            InvalidCertificate, "provided x509_cert.*certificate has expired.*SignatureConfiguration"
        ):
            verifier.verify(signed_xml, x509_cert=signing_cert, expect_config=config)

        verifier = XMLVerifier()
        result = verifier.verify(
            signed_xml,
            x509_cert=signing_cert,
            expect_config=replace(config, verification_time=datetime(2018, 5, 28, 17, 0, tzinfo=timezone.utc)),
        )
        self.assertIsInstance(result, VerifyResult)

    def test_sign_rejects_invalid_x509_cert_input(self):
        _, key = self.load_example_keys()
        data = etree.parse(self.example_xml_files[0]).getroot()
        invalid_pem = "-----BEGIN CERTIFICATE-----\nnot a certificate\n-----END CERTIFICATE-----"

        invalid_cert_inputs = [
            ("", "No PEM-encoded certificates found"),
            ([], "No certificates found"),
            ([""], "Invalid X.509 certificate"),
            (invalid_pem, "Invalid X.509 certificate"),
            ([invalid_pem], "Invalid X.509 certificate"),
        ]
        for cert, message in invalid_cert_inputs:
            with self.subTest(cert=repr(cert)), self.assertRaisesRegex(InvalidInput, message):
                XMLSigner().sign(data, key=key, cert=cert)

    def test_x509_cert_chain_requires_digital_signature_key_usage(self):
        verifier = get_verifier_for_year(2027)
        tree = etree.parse(self.example_xml_files[0])
        ca_key = ec.generate_private_key(ec.SECP384R1())
        ca_name = x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, "SignXML Test CA")])
        ca_cert = (
            x509.CertificateBuilder()
            .subject_name(ca_name)
            .issuer_name(ca_name)
            .public_key(ca_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime(2026, 1, 1))
            .not_valid_after(datetime(2030, 1, 1))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(_key_usage(key_cert_sign=True, crl_sign=True), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
            .sign(ca_key, hashes.SHA384())
        )

        def make_leaf_cert(digital_signature):
            leaf_key = ec.generate_private_key(ec.SECP384R1())
            leaf_cert = (
                x509.CertificateBuilder()
                .subject_name(x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, "XML Signature Test")]))
                .issuer_name(ca_cert.subject)
                .public_key(leaf_key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(datetime(2026, 1, 1))
                .not_valid_after(datetime(2030, 1, 1))
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .add_extension(_key_usage(digital_signature=digital_signature), critical=True)
                .add_extension(x509.SubjectKeyIdentifier.from_public_key(leaf_key.public_key()), critical=False)
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
                .sign(ca_key, hashes.SHA384())
            )
            return leaf_key, leaf_cert

        signer = XMLSigner(method=methods.enveloped, signature_algorithm=SignatureMethod.ECDSA_SHA384)
        with tempfile.TemporaryDirectory() as temp_dir:
            ca_pem_file = os.path.join(temp_dir, "ca.pem")
            with open(ca_pem_file, "wb") as fh:
                fh.write(ca_cert.public_bytes(serialization.Encoding.PEM))

            leaf_key, leaf_cert = make_leaf_cert(digital_signature=True)
            key_usage = leaf_cert.extensions.get_extension_for_class(x509.KeyUsage).value
            self.assertTrue(key_usage.digital_signature)
            signed = signer.sign(tree.getroot(), key=leaf_key, cert=[leaf_cert])
            verifier.verify(etree.tostring(signed), ca_pem_file=ca_pem_file)

            leaf_key, leaf_cert = make_leaf_cert(digital_signature=False)
            key_usage = leaf_cert.extensions.get_extension_for_class(x509.KeyUsage).value
            self.assertFalse(key_usage.digital_signature)
            signed = signer.sign(etree.parse(self.example_xml_files[0]).getroot(), key=leaf_key, cert=[leaf_cert])
            with self.assertRaisesRegex(InvalidCertificate, "certificate KeyUsage does not allow digitalSignature"):
                verifier.verify(etree.tostring(signed), ca_pem_file=ca_pem_file)

    def test_xmldsig_interop_examples(self):
        verifier = get_verifier_for_year(2010)
        for signature_file in glob(os.path.join(os.path.dirname(__file__), "interop", "*.xml")):
            print("Verifying", signature_file)
            with open(signature_file, "rb") as fh:
                sig = fh.read()
            cert = etree.fromstring(sig).findall(".//ds:X509Certificate", namespaces=namespaces)[-1].text
            verifier.verify(sig, x509_cert=cert, expect_config=sha1_ok)

    def test_xmldsig_interop_TR2012(self):
        def get_x509_cert(**kwargs):
            with open(os.path.join(interop_dir, "TR2012", "rsa-cert.der"), "rb") as fh:
                cert = fh.read()
            self.assertEqual(kwargs["x509_digest"], b64encode(hashlib.sha256(cert).digest()).decode("ascii"))
            return [x509.load_der_x509_certificate(cert)]

        signature_files = glob(os.path.join(interop_dir, "TR2012", "signature*.xml"))
        for signature_file in signature_files:
            print("Verifying", signature_file)
            x509_digest_case = os.path.basename(signature_file) == "signature-enveloping-x509digest-rsa.xml"
            expect_config = hmac_only if "hmac" in signature_file else sha1_ok
            if x509_digest_case:
                expect_config = replace(expect_config, verification_time=datetime(2005, 1, 1, tzinfo=timezone.utc))
            with open(signature_file, "rb") as fh:
                try:
                    sig = fh.read()
                    XMLVerifier().verify(
                        sig,
                        require_x509=False,
                        hmac_key=b"testkey" if "hmac" in signature_file else None,
                        validate_schema=True,
                        cert_resolver=get_x509_cert if x509_digest_case else None,
                        # The DER fixture is the same legacy certificate as Phaos's RSA PEM fixture.
                        ca_pem_file=(
                            os.path.join(interop_dir, "phaos-xmldsig-three", "certs", "rsa-cert.pem")
                            if x509_digest_case
                            else None
                        ),
                        ee_policy=x509.verification.ExtensionPolicy.permit_all() if x509_digest_case else None,
                        expect_config=expect_config,
                    )
                    sig.decode("utf-8")
                except Exception as e:
                    if "keyinforeference" in signature_file:
                        print("Unsupported test case:", type(e), e)
                    else:
                        raise

    def test_xmldsig_interop(self):
        # These fixtures test XML signatures using known keys, independently of legacy certificate-chain policies.
        # Values are the signing certificate's index in X509Data and a verification year.
        pinned_cert_cases = {
            "enveloping-dsa-x509chain.xml": (-1, 2015),
            "enveloping-rsa-x509chain.xml": (-1, 2015),
            **{f"enveloping-sha{bits}-rsa-sha{bits}.xml": (-1, 2015) for bits in (1, 224, 256, 384, 512)},
            **{f"enveloped-sha256-rsa-sha256-test-{i}.xml": (0, 2017) for i in range(1, 9)},
            "enveloping-expired-cert.xml": (-1, 2015),
            "signature-x509-crt.xml": (0, 2005),
            "signature_with_inclusivenamespaces.xml": (0, 2015),
            "wsfederation_metadata.xml": (0, 2015),
        }
        # Trust the Phaos signing certificates directly, retaining X509Data and issuer/serial resolution coverage.
        phaos_cert_cases = {
            **{
                f"signature-{algorithm}-{method}.xml": f"{algorithm}-cert.pem"
                for algorithm in ("rsa", "dsa")
                for method in ("detached", "enveloped", "enveloping")
            },
            **{
                f"signature-rsa-manifest-x509-data{suffix}.xml": "rsa-cert.pem"
                for suffix in ("", "-cert", "-cert-chain", "-issuer-serial")
            },
        }

        def resolver(uri, signature_file):
            if uri == "document.xml":
                with open(os.path.join(interop_dir, "phaos-xmldsig-three", uri), "rb") as fh:
                    return fh.read()
            elif uri == "http://www.ietf.org/rfc/rfc3161.txt":
                with open(os.path.join(os.path.dirname(__file__), "rfc3161.txt"), "rb") as fh:
                    return fh.read()
            elif uri == "http://www.w3.org/TR/xml-stylesheet" and signature_file.endswith("signature-x509-crt.xml"):
                # Historical response:
                # https://github.com/lsh123/xmlsec/blob/master/tests/external-data/xml-stylesheet-2005
                with open(
                    os.path.join(interop_dir, "merlin-xmldsig-twenty-three", "xml-stylesheet-2005.html"),
                    encoding="utf-8",
                ) as fh:
                    return fh.read().encode("utf-8")
            return None

        def get_x509_cert(signature_file, sig):
            filename = os.path.basename(signature_file)
            if filename in pinned_cert_cases:
                cert_index, _ = pinned_cert_cases[filename]
                return etree.fromstring(sig).findall(".//ds:X509Certificate", namespaces=namespaces)[cert_index].text
            elif "windows_store_signature" in signature_file:
                return open(os.path.join(interop_dir, "xml-crypto", "windows_store_certificate.pem")).read()
            elif "pyXMLSecurity" in signature_file:
                return open(os.path.join(interop_dir, "pyXMLSecurity", "test.pem")).read()
            else:
                return None

        def get_ca_pem_file(signature_file):
            filename = os.path.basename(signature_file)
            if filename in phaos_cert_cases:
                ca_pem_file = os.path.join(interop_dir, "phaos-xmldsig-three", "certs", phaos_cert_cases[filename])
            elif "signature-dsa" in signature_file:
                ca_pem_file = os.path.join(interop_dir, "phaos-xmldsig-three", "certs", "dsa-ca-cert.pem")
            elif "signature-rsa" in signature_file:
                ca_pem_file = os.path.join(interop_dir, "phaos-xmldsig-three", "certs", "rsa-ca-cert.pem")
            elif "aleksey-xmldsig-01-enveloped" in signature_file:
                ca_pem_file = os.path.join(interop_dir, "aleksey-xmldsig-01-enveloped", "cacert.pem")
            elif "aleksey" in signature_file:
                ca_pem_file = os.path.join(interop_dir, "aleksey-xmldsig-01", "cacert.pem")
            elif "wsfederation_metadata" in signature_file:
                ca_pem_file = os.path.join(interop_dir, "xml-crypto", "wsfederation_metadata.pem")
            elif "signature_with_inclusivenamespaces" in signature_file:
                ca_pem_file = os.path.join(interop_dir, "xml-crypto", "signature_with_inclusivenamespaces.pem")
            else:
                return None
            return ca_pem_file.encode("utf-8")

        def cert_resolver(x509_issuer_name, x509_serial_number, x509_digest):
            with open(os.path.join(interop_dir, "phaos-xmldsig-three", "certs", "rsa-cert.pem"), "rb") as fh:
                cert = x509.load_pem_x509_certificate(fh.read())
            self.assertEqual(x509_issuer_name, cert.issuer.rfc4514_string())
            self.assertEqual(x509_serial_number, str(cert.serial_number))
            return [cert]

        signature_files = glob(os.path.join(interop_dir, "*", "signature*.xml"))
        signature_files += glob(os.path.join(interop_dir, "aleksey*", "*.xml"))
        signature_files += glob(os.path.join(interop_dir, "xml-crypto", "*.xml"))
        signature_files += glob(os.path.join(interop_dir, "pyXMLSecurity", "*.xml"))
        for signature_file in signature_files:
            print("Verifying", signature_file)
            filename = os.path.basename(signature_file)
            hmac_key = None
            expect_config = sha1_ok
            if "hmac" in signature_file:
                hmac_key = b"test" if "phaos" in signature_file else b"secret"
                expect_config = hmac_only
            with open(signature_file, "rb") as fh:
                try:
                    sig = fh.read()
                    if etree.fromstring(sig).find(".//ds:Manifest", namespaces) is not None:
                        with self.assertRaisesRegex(
                            InvalidInput, "(Manifest elements|DTD declarations) are not supported"
                        ):
                            XMLVerifier().verify(sig)
                        continue
                    verification_time = datetime(2010 if "phaos" in signature_file else 2014, 1, 1, tzinfo=timezone.utc)
                    if filename in pinned_cert_cases:
                        _, year = pinned_cert_cases[filename]
                        verification_time = datetime(year, 1, 1, tzinfo=timezone.utc)
                    elif "pyXMLSecurity" in signature_file:
                        verification_time = datetime(2009, 10, 15, tzinfo=timezone.utc)
                    verifier = get_no_dsig_key_usage_ee_policy_verifier_at_time(verification_time)
                    verifier.verify(
                        sig,
                        require_x509=False,
                        hmac_key=hmac_key,
                        validate_schema=True,
                        uri_resolver=partial(resolver, signature_file=signature_file),
                        x509_cert=get_x509_cert(signature_file, sig),
                        cert_resolver=cert_resolver if "issuer-serial" in signature_file else None,
                        ca_pem_file=get_ca_pem_file(signature_file),
                        ee_policy=(
                            x509.verification.ExtensionPolicy.permit_all() if filename in phaos_cert_cases else None
                        ),
                        expect_config=expect_config,
                    )
                except Exception as e:
                    if filename != "enveloping-expired-cert.xml" and (
                        filename in pinned_cert_cases or filename in phaos_cert_cases
                    ):
                        raise
                    unsupported_cases = (
                        "xpath-transform",
                        "xslt-transform",
                        "xpointer",
                        "x509-data-ski",
                        "x509-data-subject-name",
                        "x509data",
                        "signature-x509-ski",
                        "signature-x509-is",
                    )
                    bad_interop_cases = (
                        "signature-big",
                        "enveloping-sha512-hmac-sha512",
                    )
                    if signature_file.endswith("expired-cert.xml"):
                        with self.assertRaisesRegex(
                            InvalidCertificate,
                            "certificate has expired.*SignatureConfiguration",
                        ):
                            raise
                    elif signature_file.endswith("invalid_enveloped_transform.xml"):
                        self.assertIsInstance(e, InvalidSignature)
                        # with self.assertRaisesRegex(ValueError, "Can't remove the root signature node"):
                        #    raise
                    elif "md5" in signature_file or "ripemd160" in signature_file:
                        self.assertIsInstance(e, InvalidInput)
                        # with self.assertRaisesRegex(InvalidInput, "Algorithm .+ is not recognized"):
                        #    raise
                    elif "HMACOutputLength" in sig.decode("utf-8"):
                        self.assertIsInstance(e, (InvalidInput, InvalidSignature))
                    elif signature_file.endswith("signature-rsa-enveloped-bad-digest-val.xml"):
                        # self.assertIsInstance(e, InvalidDigest)
                        self.assertIsInstance(e, InvalidCertificate)
                    elif signature_file.endswith("signature-rsa-detached-xslt-transform-bad-retrieval-method.xml"):
                        self.assertIsInstance(e, InvalidInput)
                    elif signature_file.endswith("signature-rsa-enveloped-bad-sig.xml"):
                        self.assertIsInstance(e, etree.DocumentInvalid)
                    elif signature_file.endswith(("signature-keyname.xml", "signature-x509-sn.xml")):
                        self.assertIsInstance(e, InvalidInput)
                    elif signature_file.endswith("signature-x509-crt-crl.xml"):
                        self.assertIsInstance(e, InvalidCertificate)
                    elif signature_file.endswith(
                        (
                            "signature-retrievalmethod-rawx509crt.xml",
                            os.path.join("merlin-xmldsig-twenty-three", "signature.xml"),
                        )
                    ):
                        self.assertIsInstance(e, InvalidInput)
                    elif any(x in signature_file for x in unsupported_cases):
                        print("Unsupported test case:", type(e), e)
                    elif any(x in signature_file for x in bad_interop_cases) or "Unable to resolve reference" in str(e):
                        print("Bad interop test case:", type(e), e)
                    elif (
                        "Certificate is missing required extension" in str(e)
                        or "certificate must be an X509v3 certificate" in str(e)
                        or "basicConstraints.cA must not be asserted in an EE certificate" in str(e)
                    ):
                        print("IGNORED:", type(e), e)
                    elif "TR2012" not in signature_file:
                        raise
                else:
                    decoded_sig = sig.decode("utf-8")
                    if "HMACOutputLength" in decoded_sig or "bad" in signature_file or "expired" in signature_file:
                        self.fail("Expected an exception to occur")

    def test_changing_signature_namespace_prefix(self):
        data = etree.parse(self.example_xml_files[0]).getroot()
        signer = XMLSigner()
        signer.namespaces = {"digi_sign": namespaces["ds"]}
        signed = signer.sign(data, key=self.keys["rsa"])
        signed_data = etree.tostring(signed)
        expected_match = f'<digi_sign:Signature xmlns:digi_sign="{namespaces["ds"]}">'
        self.assertTrue(re.search(expected_match.encode("ascii"), signed_data))

    def test_changing_signature_namespace_prefix_to_default(self):
        data = etree.parse(self.example_xml_files[0]).getroot()
        signer = XMLSigner()
        ns = {}
        ns[None] = namespaces["ds"]
        signer.namespaces = ns
        signed = signer.sign(data, key=self.keys["rsa"])
        signed_data = etree.tostring(signed)
        expected_match = f'<Signature xmlns="{namespaces["ds"]}">'
        self.assertTrue(re.search(expected_match.encode("ascii"), signed_data))

    def test_sign_verify_default_ns_roundtrip(self):
        """
        Test sign/verify round-trip when using default namespace.

        See https://github.com/XML-Security/signxml/issues/275
        """
        crt, key = self.load_example_keys()
        data = etree.parse(self.example_xml_files[0]).getroot()
        signer = XMLSigner()
        signer.namespaces = {None: namespaces["ds"]}
        signed = signer.sign(data, key=key, cert=crt)

        signed_info = signed.find(".//SignedInfo")
        self.assertIsNotNone(signed_info)
        c14n_output = etree.tostring(signed_info, method="c14n").decode()
        self.assertNotIn('xmlns=""', c14n_output)
        self.assertIn('xmlns="http://www.w3.org/2000/09/xmldsig#"', c14n_output)

        signed_data = etree.tostring(signed)
        verifier = XMLVerifier()
        verifier.verify(signed_data, x509_cert=crt, expect_config=example_cert_config)

    def test_elementtree_compat(self):
        data = stdlibElementTree.parse(self.example_xml_files[0]).getroot()
        signer = XMLSigner()
        signer.sign(data, key=self.keys["rsa"])

    saml_test_vectors: ClassVar[list[str]] = [
        """<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
                            xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="responseId">
            <saml:Assertion xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
                            xmlns:xs="http://www.w3.org/2001/XMLSchema" ID="assertionId">
            <ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#" Id="placeholder" />
            </saml:Assertion>
            </samlp:Response>""",
        """<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
                            xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" Id="responseId">
            <saml:Assertion xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
                            xmlns:xs="http://www.w3.org/2001/XMLSchema" Id="assertionId">
            <ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#" Id="placeholder" />
            </saml:Assertion>
            <saml:Assertion xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
                            xmlns:xs="http://www.w3.org/2001/XMLSchema" Id="assertion2">
            </saml:Assertion>
            </samlp:Response>""",
    ]

    def test_verify_results_with_nonspecific_reference_count(self):
        crt, key = self.load_example_keys()
        data = etree.fromstring(self.saml_test_vectors[0])
        reference_uri = "assertionId"
        signed_root = XMLSigner().sign(data, reference_uri=reference_uri, key=key, cert=crt)
        res = XMLVerifier().verify(
            etree.tostring(signed_root), x509_cert=crt, expect_references=True, expect_config=example_cert_config
        )

        self.assertIsInstance(res, list)
        self.assertEqual(1, len(res))

    def test_reference_uris_and_custom_key_info(self):
        crt, key = self.load_example_keys()

        # Both ID and Id formats. XPath 1 doesn't have case insensitive attribute search
        for d in self.saml_test_vectors:
            data = etree.fromstring(d)
            reference_uri = ["assertionId", "assertion2"] if "assertion2" in d else "assertionId"
            signed_root = XMLSigner().sign(data, reference_uri=reference_uri, key=key, cert=crt)
            res = XMLVerifier().verify(
                etree.tostring(signed_root), x509_cert=crt, expect_references=True, expect_config=example_cert_config
            )
            signed_data_root = res[0].signed_xml
            ref = signed_root.xpath(
                "/samlp:Response/saml:Assertion/ds:Signature/ds:SignedInfo/ds:Reference",
                namespaces={
                    "ds": "http://www.w3.org/2000/09/xmldsig#",
                    "saml": "urn:oasis:names:tc:SAML:2.0:assertion",
                    "samlp": "urn:oasis:names:tc:SAML:2.0:protocol",
                },
            )
            self.assertEqual("assertionId", ref[0].attrib["URI"][1:])

            self.assertEqual("{urn:oasis:names:tc:SAML:2.0:assertion}Assertion", signed_data_root.tag)

            # Also test with detached signing
            ref_xpath = "/ds:Signature/ds:SignedInfo/ds:Reference"
            signer = XMLSigner(method=methods.detached)
            s = signer.sign(data, reference_uri=reference_uri, key=key, cert=crt)
            self.assertTrue(s.xpath(ref_xpath + "/ds:Transforms", namespaces=namespaces))
            self.assertTrue(s.xpath(ref_xpath + "/ds:DigestMethod", namespaces=namespaces))
            self.assertTrue(s.xpath(ref_xpath + "/ds:DigestValue", namespaces=namespaces))

            self.assertTrue(s.xpath("/ds:Signature/ds:KeyInfo/ds:X509Data", namespaces=namespaces))
            self.assertFalse(s.xpath("/ds:Signature/ds:KeyInfo/ds:KeyValue", namespaces=namespaces))
            s2 = signer.sign(data, reference_uri=reference_uri, key=key, cert=crt, always_add_key_value=True)
            self.assertTrue(s2.xpath("/ds:Signature/ds:KeyInfo/ds:X509Data", namespaces=namespaces))
            self.assertTrue(s2.xpath("/ds:Signature/ds:KeyInfo/ds:KeyValue", namespaces=namespaces))

            # Test setting custom key info
            wsse_ns = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"
            with open(os.path.join(os.path.dirname(__file__), "wsse_keyinfo.xml")) as fh:
                custom_key_info = etree.fromstring(fh.read())
            s3 = signer.sign(data, reference_uri=reference_uri, key=key, cert=crt, key_info=custom_key_info)
            self.assertTrue(
                s3.xpath(
                    "/ds:Signature/ds:KeyInfo/wsse:SecurityTokenReference", namespaces=dict(namespaces, wsse=wsse_ns)
                )
            )

            # Test setting both X509Data and KeyInfo
            s4 = XMLSigner().sign(data, reference_uri=reference_uri, key=key, cert=crt, always_add_key_value=True)
            try:
                XMLVerifier().verify(s4, x509_cert=crt, expect_config=example_cert_config)
            except InvalidSignature as e:
                self.assertIn("Expected to find 1 references, but found 2", str(e))
            expect_refs = etree.tostring(s4).decode().count("<ds:Reference")
            XMLVerifier().verify(
                s4,
                x509_cert=crt,
                ignore_ambiguous_key_info=True,
                expect_references=expect_refs,
                expect_config=example_cert_config,
            )

    def test_inclusive_namespaces_signing(self):
        # Test exclusive canonicalization with InclusiveNamespace PrefixList
        data = etree.fromstring(self.saml_test_vectors[0])
        reference_uri = "assertionId"
        signer = XMLSigner(
            c14n_algorithm=CanonicalizationMethod.EXCLUSIVE_XML_CANONICALIZATION_1_0,
            signature_algorithm=SignatureMethod.HMAC_SHA256,
        )
        sign_args = {"data": data, "reference_uri": reference_uri, "key": b"secret"}
        signed_with_insp = signer.sign(inclusive_ns_prefixes=["saml", "samlp", "ds"], **sign_args)
        self.assertEqual(
            signed_with_insp.find(".//ds:SignatureValue", namespaces=namespaces).text,
            "A4RAi5ztYQmfentCcw4EeAOCjLOYGXw6V5DjAkRkoUc=",
        )
        signed_without_insp = signer.sign(**sign_args)
        self.assertEqual(
            signed_without_insp.find(".//ds:SignatureValue", namespaces=namespaces).text,
            "2Sk3E2SZwQCqX2STDkplw5JJp1ATAB5wsdRdQBAe/7o=",
        )
        # Test different c14n methods for signature and payload
        ref = SignatureReference(
            URI=reference_uri, c14n_method=CanonicalizationMethod.EXCLUSIVE_XML_CANONICALIZATION_1_0
        )
        sign_args = {"data": data, "reference_uri": [ref], "key": b"secret"}
        signed = signer.sign(**sign_args)
        self.assertEqual(
            signed.find(".//ds:SignatureValue", namespaces=namespaces).text,
            "2Sk3E2SZwQCqX2STDkplw5JJp1ATAB5wsdRdQBAe/7o=",
        )
        sign_args["reference_uri"][0] = replace(
            sign_args["reference_uri"][0], c14n_method=CanonicalizationMethod.CANONICAL_XML_1_0
        )
        signed2 = signer.sign(**sign_args)
        self.assertEqual(
            signed2.find(".//ds:SignatureValue", namespaces=namespaces).text,
            "8GPAVJstDxHyuoJqec8C0ssji4zfdXanu1YHGlWbfx0=",
        )

        # Test correct default c14n method for payload when c14n transform metadata is omitted
        def _build_transforms_for_reference(transforms_node, reference, exclude_c14n_transform_element=False):
            etree.SubElement(
                transforms_node, ds_tag("Transform"), Algorithm=SignatureConstructionMethod.enveloped.value
            )

        signer._build_transforms_for_reference = _build_transforms_for_reference
        signed3 = signer.sign(**sign_args)
        self.assertEqual(
            signed3.find(".//ds:SignatureValue", namespaces=namespaces).text,
            "/iezjApGBVMMUspj5WyZwIOEw30qLX3Gv576vwFMAbQ=",
        )
        XMLVerifier().verify(signed3, hmac_key=b"secret", require_x509=False)

    def test_excision_of_untrusted_comments(self):
        pass  # TODO: test comments excision

    def test_doctype_rejection(self):
        doc = """<!DOCTYPE samlp:Response [<!ATTLIST saml:Assertion xmlns:saml CDATA "urn:oasis:names:tc:SAML:2.0:assertion">]><samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:Assertion"><saml:Assertion Version="2.0" ID="_test">
          <saml:Subject><saml:NameID>admin@example.com</saml:NameID></saml:Subject>
          <ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#_test"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>qMAYPT7tK9U5s0OuDLgiY7t3uXBgXxmM8doM849sH2g=</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>VfrFy9IakkV48zDp0NJxdueUPG8Ec9II0I9InWHDaQzIlNm+F8fwdvYU6JEoXoIKHv3Bj8beE9qcNh03xzL/l7DVtKV31YQc0+cylp/5YvkZBZHza643tKKPIXag3tR6Zo/wR+X+e1YuDlbb1oAOcl85Ob9ZPmW7wnVqu27kGratcYbU2vHh4jbYua3ZkPyUajwbw8O5R/LLIg3uko1oWdQxWnmNM9zoxLT3V5O7rYPp/gwvebhYTX6tnxkKrHK7CsslEINRbEDCXbpc0gT9TuADSP/aHrQmFN8eLXahpyBygYnNIdbil4usKfdcf2L13x03OkWiLdhvqMbOQZOV0g==</ds:SignatureValue><ds:KeyInfo><ds:X509Data><ds:X509Certificate>MIIC/zCCAeegAwIBAgIUZd6NULqQQPpHUImmpZ5d8KO0meYwDQYJKoZIhvcNAQEL
          BQAwDzENMAsGA1UEAwwEdGVzdDAeFw0yNjAzMDExNzExNTlaFw0yNjAzMDIxNzEx
          NTlaMA8xDTALBgNVBAMMBHRlc3QwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEK
          AoIBAQDAyHLFxknSg8igmRlNJwSnZ1HzRtaqmLb6THv2cyNdGspvce6LmfOE/0dz
          KEqh7XVhvK3pMfsDi0NEjddyENA+IRZIcjQinBaG6d1+k/LmJybO+SBtopKbOMi2
          EsjlTbcOj/TzvEkdSJukHvZWd/AfUJcl7YWHTYCeevtad/ko454AfS6fGSWg4HXd
          7s6SI/RlcDW3VAzY19C6bIX8GPVW5aZZg0Dihe2QW1ghN5n/6Etp9No2zooBdV1f
          zq79xvECUdTSwGEvEZz92sxjFnOJKVFZetDuE+BylpYxnc7akiPQZbhHCeiTheiL
          yiDE2BVp6q2zxXuhNjbkXvVLI0qtAgMBAAGjUzBRMB0GA1UdDgQWBBQcgXR3Y2y/
          jjlgm1DyvNLu/+NN4TAfBgNVHSMEGDAWgBQcgXR3Y2y/jjlgm1DyvNLu/+NN4TAP
          BgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3DQEBCwUAA4IBAQATqMPgzLiUaxJBBvKa
          +TyUTiH/ZFjGY3eYEWxbjzaBvRll8r09rd8roORdPr299EKKfDMn4N9l9X+nYvAY
          //sJ+NO54yO6uiWW6ScOqq9igj5Q6bnNgvuz/5PBai/i/sb8cFKHzY+TEIRnRMBb
          8LAynzKgh9IXyTvjeBCiIT06C0nP4tKIygIoXcESBzzLjOO9rxG9nLqznZYfUKMT
          4h8Lh2DO5VeLsZawPsR9VU99MjrYsMrcHPXdW42KUTY7IpjBcd69xI6lhwTOqOV0
          TStby5C4JWMZtMpJPwBJjczYSBsxx91OTDzMhQuEqH4WiCOcrBtqLjT7DSj6kAHx
          ea+x
          </ds:X509Certificate></ds:X509Data></ds:KeyInfo></ds:Signature></saml:Assertion></samlp:Response>"""

        with self.assertRaises(InvalidInput):
            XMLVerifier().verify(doc)

    def test_mismatched_key_value_with_x509_data(self):
        crt, key = self.load_example_keys()
        data = etree.parse(os.path.join(os.path.dirname(__file__), "example.xml")).getroot()
        signer = XMLSigner()
        signed = signer.sign(data, key=key, cert=crt, always_add_key_value=True)
        key_info = signed.find(".//ds:KeyInfo", namespaces=namespaces)
        key_value = key_info.find("ds:KeyValue", namespaces=namespaces)
        key_info.remove(key_value)
        mismatched_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        signer._serialize_key_value(mismatched_key, key_info)
        signed_xml = etree.tostring(signed)

        with self.assertRaisesRegex(
            InvalidInput,
            "Both X509Data and KeyValue found and they represent different public keys",
        ):
            XMLVerifier().verify(signed_xml, x509_cert=crt, expect_config=example_cert_config)

        XMLVerifier().verify(
            signed_xml, x509_cert=crt, ignore_ambiguous_key_info=True, expect_config=example_cert_config
        )

    def test_rsa_pss_key_values_with_x509_data(self):
        crt, key = self.load_example_keys()
        signer = XMLSigner(signature_algorithm=SignatureMethod.SHA256_RSA_MGF1)
        signed = signer.sign(etree.Element("Test"), key=key, cert=crt, always_add_key_value=True)
        key_info = signed.find(".//ds:KeyInfo", namespaces)
        verify = partial(XMLVerifier().verify, x509_cert=crt, expect_config=example_cert_config)

        verify(signed)
        key_info.find("ds:KeyValue/ds:RSAKeyValue/ds:Exponent", namespaces).text = "Aw=="
        with self.assertRaisesRegex(InvalidInput, "different public keys"):
            verify(signed)

        key_info.remove(key_info.find("ds:KeyValue", namespaces))
        encoded_key = etree.SubElement(key_info, f"{{{namespaces.dsig11}}}DEREncodedKeyValue")
        encoding = serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        encoded_key.text = b64encode(x509.load_pem_x509_certificate(crt).public_key().public_bytes(*encoding))
        verify(signed)
        encoded_key.text = b64encode(self.keys["rsa"].public_key().public_bytes(*encoding))
        with self.assertRaisesRegex(InvalidInput, "different public keys"):
            verify(signed)

    def test_mismatched_ecdsa_key_value_with_x509_data(self):
        crt, key = self.load_example_ecdsa_keys()
        data = etree.parse(os.path.join(os.path.dirname(__file__), "example.xml")).getroot()
        signer = XMLSigner(
            signature_algorithm=SignatureMethod.ECDSA_SHA384,
        )
        signed = signer.sign(data, key=key, cert=crt, always_add_key_value=True)
        key_info = signed.find(".//ds:KeyInfo", namespaces=namespaces)
        key_value = key_info.find("ds:KeyValue", namespaces=namespaces)
        key_info.remove(key_value)
        mismatched_key = ec.generate_private_key(curve=ec.SECP384R1())
        signer._serialize_key_value(mismatched_key, key_info)
        signed_xml = etree.tostring(signed)

        with self.assertRaisesRegex(
            InvalidInput,
            "Both X509Data and KeyValue found and they represent different public keys",
        ):
            XMLVerifier().verify(signed_xml, x509_cert=crt)

        XMLVerifier().verify(signed_xml, x509_cert=crt, ignore_ambiguous_key_info=True)

    def test_matched_ecdsa_key_value_with_x509_data(self):
        crt, key = self.load_example_ecdsa_keys()
        data = etree.parse(os.path.join(os.path.dirname(__file__), "example.xml")).getroot()
        signer = XMLSigner(
            signature_algorithm=SignatureMethod.ECDSA_SHA384,
        )
        signed = signer.sign(data, key=key, cert=crt, always_add_key_value=True)
        signed_xml = etree.tostring(signed)

        XMLVerifier().verify(signed_xml, x509_cert=crt, ignore_ambiguous_key_info=False)

    def test_bytes_to_long(self):
        self.assertEqual(bytes_to_long(42), 42)
        self.assertEqual(bytes_to_long(b""), 0)
        self.assertEqual(bytes_to_long(b"\x00\xff\x01"), 0xFF01)
        self.assertEqual(bytes_to_long(b"\x80" + b"\x00" * 511), 1 << 4095)

    def test_long_to_bytes(self):
        self.assertEqual(long_to_bytes(0), b"\x00")
        self.assertEqual(long_to_bytes(0, blocksize=4), b"\x00" * 4)
        self.assertEqual(long_to_bytes(-1), b"\x00")
        self.assertEqual(long_to_bytes(0xFF01, blocksize=2), b"\xff\x01")
        self.assertEqual(long_to_bytes(0x010203, blocksize=2), b"\x00\x01\x02\x03")
        self.assertEqual(long_to_bytes(1 << 4095), b"\x80" + b"\x00" * 511)

    def test_ecdsa_key_value_coordinate_padding(self):
        # Fixed private scalars produce points with neither, only X, only Y, or both coordinates starting with zero.
        cases = (
            (ec.SECP256R1(), (1, 379, 43, 49350)),
            (ec.SECP384R1(), (1, 197, 176, 6394)),
            (ec.SECP521R1(), (3, 1, 9, 2)),
        )
        data = b"<root><a>1</a></root>"
        verification_time = datetime(2025, 1, 1, tzinfo=timezone.utc)
        for curve, private_values in cases:
            for private_value in private_values:
                key = ec.derive_private_key(private_value, curve)
                name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "EC coordinate padding test")])
                cert = (
                    x509.CertificateBuilder()
                    .subject_name(name)
                    .issuer_name(name)
                    .public_key(key.public_key())
                    .serial_number(1)
                    .not_valid_before(datetime(2024, 1, 1, tzinfo=timezone.utc))
                    .not_valid_after(datetime(2026, 1, 1, tzinfo=timezone.utc))
                    .sign(key, hashes.SHA256())
                )
                for signer_class, verifier_class, cert_chain, config in (
                    (XMLSigner, XMLVerifier, None, SignatureConfiguration(require_x509=False)),
                    (XMLSigner, XMLVerifier, [cert], SignatureConfiguration()),
                    (XAdESSigner, XAdESVerifier, [cert], XAdESSignatureConfiguration()),
                ):
                    with self.subTest(
                        curve=curve.name,
                        private_value=private_value,
                        signer=signer_class.__name__,
                        with_certificate=cert_chain is not None,
                    ):
                        signed = signer_class(signature_algorithm=SignatureMethod.ECDSA_SHA256).sign(
                            etree.fromstring(data), key=key, cert=cert_chain, always_add_key_value=True
                        )
                        public_key = signed.find(".//dsig11:ECKeyValue/dsig11:PublicKey", namespaces=namespaces)
                        encoded_point = b64decode(public_key.text)
                        self.assertEqual(len(encoded_point), 1 + 2 * ((curve.key_size + 7) // 8))
                        self.assertEqual(encoded_point[0], 4)
                        self.assertEqual(
                            ec.EllipticCurvePublicKey.from_encoded_point(curve, encoded_point).public_numbers(),
                            key.public_key().public_numbers(),
                        )
                        result = verifier_class().verify(
                            etree.tostring(signed),
                            x509_cert=cert if cert_chain is not None else None,
                            expect_config=replace(config, verification_time=verification_time),
                        )
                        if isinstance(result, list):
                            result = result[0]
                        self.assertEqual(result.signed_data, data)

    def test_ws_security(self):
        wsse_dir = os.path.join(interop_dir, "ws-security", "ws.js")
        with open(os.path.join(wsse_dir, "examples", "server_public.pem"), "rb") as fh:
            crt = fh.read()
        data = etree.parse(os.path.join(wsse_dir, "test", "unit", "client", "files", "valid wss resp.xml"))
        XMLVerifier().verify(data, x509_cert=crt, validate_schema=False, expect_references=2, expect_config=sha1_ok)

        data = etree.parse(
            os.path.join(wsse_dir, "test", "unit", "client", "files", "invalid wss resp - changed content.xml")
        )
        with self.assertRaisesRegex(InvalidDigest, "Digest mismatch for reference 0"):
            XMLVerifier().verify(data, x509_cert=crt, validate_schema=False, expect_references=2, expect_config=sha1_ok)

    def test_psha1(self):
        from signxml.util import p_sha1

        a, b, c, d = (
            "grrlUUfhuNwlvQzQ4bV6TT3wA8ieZPltIf4+H7nIvCE=",
            "YLABh3ZmZyiO5gvVLZe9J4JPd9w59KGeTFwE85XlzxE=",
            "Wv3QzY84KfgwSkn1z3QV+LXEoo3nPraZPysJYtA3u4c=",
            "g/uYZmYX7rOm/X7UV4usrvjIPCiWMWwNZJL0ejvz6Y4=",
        )
        self.assertEqual(p_sha1(a, b), c)
        self.assertEqual(p_sha1(b, a), d)

    def test_xml_attacks(self):
        for filename in glob(os.path.join(os.path.dirname(__file__), "defusedxml-test-data", "*.xml")):
            with open(filename, "rb") as fh, self.assertRaises((InvalidInput, etree.XMLSyntaxError)):
                XMLVerifier().verify(fh.read())

    def test_signature_properties_with_detached_method(self):
        doc = etree.Element("Test", attrib={"Id": "mytest"})
        sigprop = etree.Element("{http://somenamespace}MyCustomProperty")
        sigprop.text = "Some Text"
        cert, key = self.load_example_keys()
        signature = XMLSigner(method=methods.detached).sign(
            doc, cert=cert, key=key, reference_uri="#mytest", signature_properties=sigprop
        )
        fulldoc = b"<root>" + etree.tostring(signature) + etree.tostring(doc) + b"</root>"
        XMLVerifier().verify(
            etree.fromstring(fulldoc), x509_cert=cert, expect_references=2, expect_config=example_cert_config
        )

    def test_signature_properties_with_detached_method_re_enveloping(self):
        doc = etree.Element("{http://somenamespace}Test", attrib={"Id": "mytest"})
        sigprop = etree.Element("{http://somenamespace}MyCustomProperty")
        sigprop.text = "Some Text"
        cert, key = self.load_example_keys()
        signer = XMLSigner(method=methods.detached, c14n_algorithm="http://www.w3.org/TR/2001/REC-xml-c14n-20010315")
        signer.namespaces["ns0"] = "http://enveloping.namespace"
        signature = signer.sign(doc, cert=cert, key=key, reference_uri="#mytest", signature_properties=sigprop)
        fulldoc = (
            b'<ns0:root xmlns:ns0="http://enveloping.namespace">'
            + etree.tostring(signature)
            + etree.tostring(doc)
            + b"</ns0:root>"
        )
        XMLVerifier().verify(
            etree.fromstring(fulldoc), x509_cert=cert, expect_references=2, expect_config=example_cert_config
        )

    def test_payload_c14n(self):
        doc = etree.fromstring('<abc xmlns="http://example.com"><foo xmlns="">bar</foo></abc>')
        self.assertEqual(
            XMLSignatureProcessor()._c14n(doc, algorithm=CanonicalizationMethod.CANONICAL_XML_1_1),
            b'<abc xmlns="http://example.com"><foo xmlns="">bar</foo></abc>',
        )

    def test_excise_empty_xmlns_declarations_is_deprecated_noop(self):
        source = b'<abc xmlns="http://example.com"><foo xmlns="">bar</foo></abc>'
        doc = etree.fromstring(source)
        processor = XMLSignatureProcessor()
        processor.excise_empty_xmlns_declarations = True
        for algorithm in CanonicalizationMethod:
            with self.subTest(algorithm=algorithm):
                with self.assertWarnsRegex(DeprecationWarning, "excise_empty_xmlns_declarations is deprecated"):
                    self.assertEqual(processor._c14n(doc, algorithm=algorithm), source)

    def test_subtree_c14n_namespaces(self):
        cases = (
            (
                b'<r xmlns="urn:a" xmlns:p="urn:unused"><a><b><c/></b></a>tail</r>',
                b'<a xmlns="urn:a" xmlns:p="urn:unused"><b><c></c></b></a>',
            ),
            (
                b'<r xmlns="urn:a"><a><b xmlns=""><c/></b></a></r>',
                b'<a xmlns="urn:a"><b xmlns=""><c></c></b></a>',
            ),
            (
                b'<r xmlns="urn:a"><a><b xmlns="urn:b"><c/></b><d/></a></r>',
                b'<a xmlns="urn:a"><b xmlns="urn:b"><c></c></b><d></d></a>',
            ),
            (
                b'<r xmlns="urn:a" xmlns:p="urn:p"><a><p:b xmlns:p="urn:q"><c xmlns=""/></p:b></a></r>',
                b'<a xmlns="urn:a" xmlns:p="urn:p"><p:b xmlns:p="urn:q"><c xmlns=""></c></p:b></a>',
            ),
        )
        for source, expected in cases:
            root = etree.fromstring(source)
            for algorithm in (
                CanonicalizationMethod.CANONICAL_XML_1_0,
                CanonicalizationMethod.CANONICAL_XML_1_0_WITH_COMMENTS,
                CanonicalizationMethod.CANONICAL_XML_1_1,
                CanonicalizationMethod.CANONICAL_XML_1_1_WITH_COMMENTS,
            ):
                with self.subTest(source=source, algorithm=algorithm):
                    self.assertEqual(XMLSignatureProcessor()._c14n(root[0], algorithm=algorithm), expected)
                    self.assertEqual(etree.tostring(root), source)

    def test_xmlns_insulation_of_reference_c14n(self):
        cert, key = self.load_example_keys()
        doc = etree.fromstring(
            '<rDE xmlns="http://example.com/ns1">'
            '<DE Id="target"><dDVId>9</dDVId><gOpeDE><iTipEmi>1</iTipEmi></gOpeDE></DE>'
            "</rDE>"
        )
        root = XMLSigner().sign(doc, cert=cert, key=key, reference_uri="#target")
        XMLVerifier().verify(root, x509_cert=cert, expect_config=example_cert_config)

    def test_include_c14n_transform_element_by_default(self):
        cert, key = self.load_example_keys()
        doc = etree.fromstring(
            '<rDE xmlns="http://example.com/ns1">'
            '<DE Id="target"><dDVId>9</dDVId><gOpeDE><!-- comment --><iTipEmi>1</iTipEmi></gOpeDE></DE>'
            "</rDE>"
        )
        root = XMLSigner().sign(doc, cert=cert, key=key, reference_uri="#target")
        XMLVerifier().verify(root, x509_cert=cert, expect_config=example_cert_config)
        transform_elements = root.findall(
            "ds:Signature/ds:SignedInfo/ds:Reference/ds:Transforms/ds:Transform", namespaces=namespaces
        )
        transform_algorithms = [el.attrib["Algorithm"] for el in transform_elements]
        self.assertEqual(len(transform_elements), 2)
        self.assertIn("http://www.w3.org/2000/09/xmldsig#enveloped-signature", transform_algorithms)
        self.assertIn("http://www.w3.org/2006/12/xml-c14n11", transform_algorithms)

    def test_exclude_c14n_transform_element_option(self):
        cert, key = self.load_example_keys()
        doc = etree.fromstring(
            '<rDE xmlns="http://example.com/ns1">'
            '<DE Id="target"><dDVId>9</dDVId><gOpeDE><!-- comment --><iTipEmi>1</iTipEmi></gOpeDE></DE>'
            "</rDE>"
        )
        root = XMLSigner(c14n_algorithm=CanonicalizationMethod.CANONICAL_XML_1_0_WITH_COMMENTS).sign(
            doc, cert=cert, key=key, reference_uri="#target", exclude_c14n_transform_element=True
        )

        # Same-document dereferencing removes comments before either canonicalization method.
        XMLVerifier().verify(root, x509_cert=cert, expect_config=example_cert_config)

        config = SignatureConfiguration(
            default_reference_c14n_method=CanonicalizationMethod.CANONICAL_XML_1_0_WITH_COMMENTS,
            verification_time=example_cert_verification_time,
        )
        XMLVerifier().verify(root, x509_cert=cert, expect_config=config)
        transform_elements = root.findall(
            "ds:Signature/ds:SignedInfo/ds:Reference/ds:Transforms/ds:Transform", namespaces=namespaces
        )
        transform_algorithms = [el.attrib["Algorithm"] for el in transform_elements]
        self.assertEqual(len(transform_elements), 1)
        self.assertIn("http://www.w3.org/2000/09/xmldsig#enveloped-signature", transform_algorithms)
        self.assertNotIn("http://www.w3.org/2006/12/xml-c14n11", transform_algorithms)

    def test_verify_config(self):
        data = etree.parse(self.example_xml_files[0]).getroot()
        cert, key = self.load_example_keys()
        signer = XMLSigner()
        signed = signer.sign(data, cert=cert, key=key)
        verifier = XMLVerifier()
        verifier.verify(signed, x509_cert=cert, expect_config=example_cert_config)
        config = SignatureConfiguration(location="./foo/bar/")
        with self.assertRaisesRegex(
            InvalidInput, "Expected to find XML element Signature in data using XPath ./foo/bar/ds:Signature"
        ):
            verifier.verify(signed, x509_cert=cert, expect_config=config)
        config = SignatureConfiguration(signature_methods=[])
        with self.assertRaisesRegex(InvalidInput, "Signature method RSA_SHA256 forbidden by configuration"):
            verifier.verify(signed, x509_cert=cert, expect_config=config)
        config = SignatureConfiguration(
            digest_algorithms=[DigestAlgorithm.SHA3_512], verification_time=example_cert_verification_time
        )
        with self.assertRaisesRegex(InvalidInput, "Digest algorithm SHA256 forbidden by configuration"):
            verifier.verify(signed, x509_cert=cert, expect_config=config)
        config = SignatureConfiguration(digest_algorithms=[], verification_time=example_cert_verification_time)
        with self.assertRaisesRegex(InvalidInput, "Digest algorithm SHA256 forbidden by configuration"):
            verifier.verify(signed, x509_cert=cert, expect_config=config)

    def test_signer_rejects_sha1(self):
        for method in SignatureMethod:
            if "SHA1" in method.name:
                with self.subTest(method=method), self.assertRaisesRegex(InvalidInput, "SHA1"):
                    XMLSigner(signature_algorithm=method)
        with self.assertRaisesRegex(InvalidInput, "SHA1"):
            XMLSigner(digest_algorithm=DigestAlgorithm.SHA1)

    def test_sha1_verification_requires_explicit_algorithms(self):
        signed = (Path(interop_dir) / "TR2012" / "signature-enveloping-p256_sha1.xml").read_bytes()
        verify = partial(XMLVerifier().verify, signed, require_x509=False)
        signatures = frozenset({SignatureMethod.ECDSA_SHA1})
        digests = frozenset({DigestAlgorithm.SHA1})
        with self.assertRaisesRegex(InvalidInput, "Signature method ECDSA_SHA1 forbidden by configuration"):
            verify()
        with self.assertRaisesRegex(InvalidInput, "Signature method ECDSA_SHA1 forbidden by configuration"):
            verify(expect_config=SignatureConfiguration(digest_algorithms=digests))
        with self.assertRaisesRegex(InvalidInput, "Digest algorithm SHA1 forbidden by configuration"):
            verify(expect_config=SignatureConfiguration(signature_methods=signatures))
        verify(expect_config=SignatureConfiguration(signature_methods=signatures, digest_algorithms=digests))


class TestDetachedFiles(unittest.TestCase, LoadExampleKeys):
    def setUp(self):
        self.cert, self.key = self.load_example_keys()

    def test_byte_references(self):
        files = {"report.pdf": b"%PDF-1.7\x00\xff", "data.xml": b"<Doc />\r\n", "empty.bin": b""}
        signer = XMLSigner(method=methods.detached, digest_algorithm=DigestAlgorithm.SHA384)
        signed = signer.sign(files, key=self.key, cert=self.cert)
        references = signed.findall("ds:SignedInfo/ds:Reference", namespaces)
        self.assertEqual([ref.get("URI") for ref in references], list(files))
        for ref, data in zip(references, files.values()):
            self.assertIsNone(ref.find("ds:Transforms", namespaces))
            digest = b64decode(ref.findtext("ds:DigestValue", namespaces=namespaces))
            self.assertEqual(digest, hashlib.sha384(data).digest())

        config = replace(example_cert_config, expect_references=len(files))
        verify = partial(XMLVerifier().verify, etree.tostring(signed), x509_cert=self.cert, expect_config=config)
        results = verify(uri_resolver=files.get)
        self.assertEqual([result.signed_data for result in results], list(files.values()))
        with self.assertRaises(InvalidDigest):
            verify(uri_resolver={**files, "data.xml": b"<Doc></Doc>"}.get)

    def test_binary_stream(self):
        class _ShortReads(BytesIO):
            def read(self, size):
                if size <= 0:
                    raise AssertionError("Expected a bounded read")
                return super().read(min(size, 3))

        data = b"\x00\xffbinary data"
        stream = _ShortReads(b"skip" + data)
        stream.seek(4)
        signed = XMLSigner(method=methods.detached).sign({"file.bin": stream}, key=self.key, cert=self.cert)
        self.assertFalse(stream.closed)
        self.assertEqual(stream.tell(), 4 + len(data))
        result = XMLVerifier().verify(
            signed, x509_cert=self.cert, expect_config=example_cert_config, uri_resolver={"file.bin": data}.get
        )
        self.assertEqual(result.signed_data, data)

    def test_mixed_xml_and_bytes(self):
        xml = b'<Doc b="2" a="1" />'
        files = {"raw.xml": xml, "parsed.xml": etree.fromstring(xml)}
        signed = XMLSigner(method=methods.detached).sign(files, key=self.key, cert=self.cert)
        raw_ref, xml_ref = signed.findall("ds:SignedInfo/ds:Reference", namespaces)
        self.assertIsNone(raw_ref.find("ds:Transforms", namespaces))
        self.assertIsNotNone(xml_ref.find("ds:Transforms/ds:Transform", namespaces))
        config = replace(example_cert_config, expect_references=2)
        raw, parsed = XMLVerifier().verify(signed, x509_cert=self.cert, expect_config=config, uri_resolver=files.get)
        self.assertEqual(raw.signed_data, xml)
        self.assertEqual(parsed.signed_data, b'<Doc a="1" b="2"></Doc>')

    def test_file_with_signature_properties(self):
        with tempfile.NamedTemporaryFile() as stream:
            stream.write(b"data")
            stream.seek(0)
            signed = XMLSigner(method=methods.detached).sign(
                {"file.bin": stream},
                key=self.key,
                cert=self.cert,
                signature_properties=etree.Element("{urn:example}Property"),
            )
        file, props = XMLVerifier().verify(
            signed,
            x509_cert=self.cert,
            uri_resolver={"file.bin": b"data"}.get,
            expect_config=replace(example_cert_config, expect_references=2),
        )
        self.assertEqual(file.signed_data, b"data")
        self.assertIsNotNone(props.signed_xml.find(".//{urn:example}Property"))

    def test_invalid_file_inputs(self):
        signer = XMLSigner(method=methods.detached)
        blocked = Mock(spec=BytesIO)
        blocked.read.side_effect = [b"partial", None]
        for files in (
            {},
            {"": b"data"},
            {" ": b"data"},
            {"#id": b"data"},
            {1: b"data"},
            {"file": "text"},
            {"file": StringIO("text")},
            {"file": blocked},
            {"file": Path("file")},
        ):
            with self.subTest(files=files), self.assertRaises(InvalidInput):
                signer.sign(files, key=self.key)
        with self.assertRaises(InvalidInput):
            signer.sign({"file": b"data"}, key=self.key, reference_uri="other")
        for method in (methods.enveloped, methods.enveloping):
            with self.subTest(method=method), self.assertRaises(InvalidInput):
                XMLSigner(method=method).sign({"file": b"data"}, key=self.key)

    def test_xades_file_formats(self):
        files = {"report.pdf": b"%PDF-1.7", "scan.jpg": b"\xff\xd8\xff", "doc.xml": etree.Element("Doc")}
        formats = {
            "scan.jpg": XAdESDataObjectFormat(Description="Scan", MimeType="image/jpeg"),
            "report.pdf": XAdESDataObjectFormat(Description="Report", MimeType="application/pdf"),
        }
        for metadata, expected_types, expected_descriptions in (
            (None, ["application/octet-stream", "application/octet-stream", "text/xml"], [None] * 3),
            (XAdESDataObjectFormat(MimeType="text/plain"), ["text/plain"] * 3, [None] * 3),
            (formats, ["application/pdf", "image/jpeg", "text/xml"], ["Report", "Scan", None]),
        ):
            with self.subTest(metadata=metadata):
                signer = XAdESSigner(method=methods.detached, data_object_format=metadata)
                signed = signer.sign(
                    {**files, "scan.jpg": BytesIO(files["scan.jpg"])},
                    key=self.key,
                    cert=self.cert,
                    exclude_c14n_transform_element=True,
                )
                config = replace(xades_example_cert, expect_references=len(files) + 2)
                results = XAdESVerifier().verify(
                    etree.tostring(signed), x509_cert=self.cert, expect_config=config, uri_resolver=files.get
                )
                self.assertEqual(results[0].signed_data, files["report.pdf"])
                self.assertEqual(results[1].signed_data, files["scan.jpg"])
                props, key_info = results[-2:]
                self.assertIsInstance(props, XAdESVerifyResult)
                self.assertEqual(key_info.signed_xml.tag, ds_tag("KeyInfo"))
                nodes = props.signed_xml.findall("xades:SignedDataObjectProperties/xades:DataObjectFormat", namespaces)
                mime_types = [node.findtext("xades:MimeType", namespaces=namespaces) for node in nodes]
                self.assertEqual(mime_types, [*expected_types, "application/xml"])
                descriptions = [node.findtext("xades:Description", namespaces=namespaces) for node in nodes]
                self.assertEqual(descriptions, [*expected_descriptions, None])
                *payload_refs, _, key_ref = signed.findall("ds:SignedInfo/ds:Reference", namespaces)
                self.assertEqual(
                    [node.get("ObjectReference") for node in nodes],
                    ["#" + ref.attrib["Id"] for ref in [*payload_refs, key_ref]],
                )


class TestEdDSA(unittest.TestCase):
    config = SignatureConfiguration(require_x509=False)

    @classmethod
    def setUpClass(cls):
        cls.keys = _eddsa_test_keys()
        if not cls.keys:
            raise unittest.SkipTest("EdDSA is unavailable in the cryptography backend")

    def test_pure_signatures(self):
        for algorithm, fragment in (
            (SignatureMethod.EDDSA_ED25519, "eddsa-ed25519"),
            (SignatureMethod.EDDSA_ED448, "eddsa-ed448"),
        ):
            with self.subTest(algorithm=algorithm):
                if algorithm not in self.keys:
                    self.skipTest(f"{fragment} is unavailable in the cryptography backend")
                key = self.keys[algorithm]
                pem = key.private_bytes(
                    serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
                )
                signer = XMLSigner(
                    signature_algorithm=fragment,
                    c14n_algorithm=CanonicalizationMethod.EXCLUSIVE_XML_CANONICALIZATION_1_0,
                )
                signed = signer.sign(etree.Element("Test"), key=pem)
                info = signed.find(".//ds:SignedInfo", namespaces)
                uri = info.find("ds:SignatureMethod", namespaces).get("Algorithm")
                self.assertEqual(uri, f"http://www.w3.org/2021/04/xmldsig-more#{fragment}")
                signature = b64decode(signed.find(".//ds:SignatureValue", namespaces).text)
                key.public_key().verify(signature, etree.tostring(info, method="c14n", exclusive=True))
                encoded_key = signed.find(".//dsig11:DEREncodedKeyValue", namespaces)
                self.assertEqual(serialization.load_der_public_key(b64decode(encoded_key.text)), key.public_key())
                result = XMLVerifier().verify(etree.tostring(signed), expect_config=self.config)
                self.assertEqual(serialization.load_pem_public_key(result.signature_key), key.public_key())
                self.assertIsNone(result.signing_certificate)

    def test_algorithm_and_key_matching(self):
        ed25519_method, ed448_method = SignatureMethod.EDDSA_ED25519, SignatureMethod.EDDSA_ED448
        for algorithm, key in self.keys.items():
            with self.subTest(algorithm=algorithm):
                other = ed448_method if algorithm == ed25519_method else ed25519_method
                with self.assertRaises(InvalidInput):
                    XMLSigner(signature_algorithm=other).sign(etree.Element("Test"), key=key)
                signed = XMLSigner(signature_algorithm=algorithm).sign(etree.Element("Test"), key=key)
                config = replace(self.config, signature_methods=frozenset({other}))
                with self.assertRaisesRegex(InvalidInput, "forbidden"):
                    XMLVerifier().verify(signed, expect_config=config)
                signed.find(".//ds:SignatureMethod", namespaces).set("Algorithm", other.value)
                with self.assertRaises(InvalidInput):
                    XMLVerifier().verify(signed, expect_config=self.config)

    def test_unsupported_variants_and_context(self):
        for variant in ("eddsa-ed25519ph", "eddsa-ed25519ctx", "eddsa-ed448ph"):
            with self.subTest(variant=variant), self.assertRaises(InvalidInput):
                XMLSigner(signature_algorithm=variant)
        for algorithm, key in self.keys.items():
            with self.subTest(algorithm=algorithm):
                with self.assertRaises(InvalidInput):
                    XMLSigner(signature_algorithm=algorithm, signature_context=b"context")
                signed = XMLSigner(signature_algorithm=algorithm).sign(etree.Element("Test"), key=key)
                method = signed.find(".//ds:SignatureMethod", namespaces)
                etree.SubElement(method, f"{{{namespaces.dsig_more26}}}SignatureContext").text = b64encode(b"context")
                with self.assertRaisesRegex(InvalidInput, "[Cc]ontext"):
                    XMLVerifier().verify(signed, expect_config=self.config)

    def test_external_provider(self):
        for algorithm, key in self.keys.items():
            with self.subTest(algorithm=algorithm):
                callback = Mock(side_effect=lambda request, key=key: key.sign(request.data))
                external = ExternalSigningKey(public_key=key.public_key(), signer=callback)
                signer = XMLSigner(signature_algorithm=algorithm)
                signed = signer.sign(etree.Element("Test"), key=external)
                XMLVerifier().verify(signed, expect_config=self.config)
                callback.assert_called_once()
                request = callback.call_args.args[0]
                self.assertEqual(request.signature_algorithm, algorithm)
                with self.assertRaises(InvalidInput):
                    _ = request.digest
                with self.assertRaises(InvalidInput):
                    _ = request.hash_algorithm
                callback.side_effect = lambda request: b"invalid"
                with self.assertRaises(InvalidSignature):
                    signer.sign(etree.Element("Test"), key=external)


class TestMLDSA(unittest.TestCase):
    config = SignatureConfiguration(require_x509=False)
    algorithm = SignatureMethod.ML_DSA_44
    context_tag = "{http://www.w3.org/2026/08/xmldsig-more#}SignatureContext"

    @classmethod
    def setUpClass(cls):
        keys = _mldsa_test_keys()
        if cls.algorithm not in keys:
            raise unittest.SkipTest("ML-DSA is unavailable in the cryptography backend")
        cls.key = keys[cls.algorithm]

    def test_pure_signatures_and_context(self):
        for context in (b"", bytes(range(255))):
            with self.subTest(context_length=len(context)):
                signer = XMLSigner(
                    signature_algorithm="ml-dsa-44",
                    signature_context=context,
                    c14n_algorithm=CanonicalizationMethod.EXCLUSIVE_XML_CANONICALIZATION_1_0,
                )
                pem = self.key.private_bytes(
                    serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
                )
                signed = signer.sign(etree.Element("Test"), key=pem)
                info = signed.find(".//ds:SignedInfo", namespaces)
                method = info.find("ds:SignatureMethod", namespaces)
                self.assertEqual(method.get("Algorithm"), "http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44")
                if context:
                    self.assertEqual(method.findtext(self.context_tag), b64encode(context).decode())
                else:
                    self.assertIsNone(method.find(self.context_tag))
                sig_value = signed.find(".//ds:SignatureValue", namespaces)
                self.key.public_key().verify(
                    b64decode(sig_value.text), etree.tostring(info, method="c14n", exclusive=True), context
                )
                verified = XMLVerifier().verify(signed, expect_config=self.config)
                self.assertEqual(serialization.load_pem_public_key(verified.signature_key), self.key.public_key())
                for pin in (b"", context, b"another application"):
                    config = replace(self.config, signature_context=pin)
                    if pin == context:
                        XMLVerifier().verify(signed, expect_config=config)
                    else:
                        with self.assertRaises(InvalidSignature):
                            XMLVerifier().verify(signed, expect_config=config)
                # Sign an explicit empty context, or a nonempty one containing legal XML base64 whitespace.
                element = method.find(self.context_tag) if context else etree.SubElement(method, self.context_tag)
                element.text = "\n " + b64encode(context).decode() + "\t"
                sig_value.text = b64encode(self.key.sign(etree.tostring(info, method="c14n", exclusive=True), context))
                XMLVerifier().verify(signed, expect_config=replace(self.config, signature_context=context))

    def test_invalid_parameters(self):
        for algorithm, context in (
            (self.algorithm, bytes(256)),
            (self.algorithm, "text"),
            (SignatureMethod.RSA_SHA256, b"x"),
        ):
            with self.subTest(algorithm=algorithm), self.assertRaises(InvalidInput):
                XMLSigner(signature_algorithm=algorithm, signature_context=context)

        signed = XMLSigner(signature_algorithm=self.algorithm).sign(etree.Element("Test"), key=self.key)
        method = signed.find(".//ds:SignatureMethod", namespaces)
        for values in (("!?",), (b64encode(bytes(256)),), ("", "")):
            with self.subTest(values=values):
                del method[:]
                for value in values:
                    etree.SubElement(method, self.context_tag).text = value
                with self.assertRaises(InvalidInput):
                    XMLVerifier().verify(signed, expect_config=self.config, validate_schema=False)
        del method[:]
        method.set("Algorithm", SignatureMethod.RSA_SHA256.value)
        etree.SubElement(method, self.context_tag)
        with self.assertRaisesRegex(InvalidInput, "[Cc]ontext"):
            XMLVerifier().verify(signed, expect_config=self.config, validate_schema=False)

    def test_algorithm_and_key_matching(self):
        signed = XMLSigner(signature_algorithm=self.algorithm).sign(etree.Element("Test"), key=self.key)
        other = SignatureMethod.ML_DSA_65
        with self.assertRaisesRegex(InvalidInput, "forbidden"):
            XMLVerifier().verify(signed, expect_config=replace(self.config, signature_methods=frozenset({other})))
        with self.assertRaises(InvalidInput):
            XMLSigner(signature_algorithm=other).sign(etree.Element("Test"), key=self.key)
        signed.find(".//ds:SignatureMethod", namespaces).set("Algorithm", other.value)
        with self.assertRaises(InvalidInput):
            XMLVerifier().verify(signed, expect_config=self.config)

    def test_external_provider(self):
        context = b"application"
        callback = Mock(side_effect=lambda req: self.key.sign(req.data, req.signature_context))
        key = ExternalSigningKey(public_key=self.key.public_key(), signer=callback)
        signer = XMLSigner(signature_algorithm=self.algorithm, signature_context=context)
        signed = signer.sign(etree.Element("Test"), key=key)
        XMLVerifier().verify(signed, expect_config=replace(self.config, signature_context=context))
        callback.assert_called_once()
        request = callback.call_args.args[0]
        self.assertEqual((request.signature_context, request.signature_algorithm), (context, self.algorithm))
        with self.assertRaises(InvalidInput):
            _ = request.digest
        with self.assertRaises(InvalidInput):
            _ = request.hash_algorithm
        with self.assertRaises(InvalidInput):
            _ = key.key_size
        with self.assertRaises(InvalidInput):
            XMLSigner(signature_algorithm=SignatureMethod.ML_DSA_87).sign(etree.Element("Test"), key=key)
        callback.assert_called_once()
        callback.side_effect = lambda req: self.key.sign(req.data)
        with self.assertRaises(InvalidSignature):
            signer.sign(etree.Element("Test"), key=key)

    def test_certificate(self):
        cert = _test_certificate(self.key)
        signer = XMLSigner(signature_algorithm=self.algorithm)
        for add_key in (False, True):
            with self.subTest(always_add_key_value=add_key):
                signed = signer.sign(etree.Element("Test"), key=self.key, cert=[cert], always_add_key_value=add_key)
                result = XMLVerifier().verify(signed, x509_cert=cert)
                self.assertEqual(result.signed_xml.tag, "Test")
                encoded_key = signed.find(".//dsig11:DEREncodedKeyValue", namespaces)
                self.assertEqual(encoded_key is not None, add_key)
                if add_key:
                    other = mldsa.MLDSA44PrivateKey.generate().public_key()
                    encoded_key.text = b64encode(
                        other.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
                    )
                    with self.assertRaisesRegex(InvalidInput, "different"):
                        XMLVerifier().verify(signed, x509_cert=cert)


class TestExternalSigning(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.other_rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.ec_key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, "External signing test")])
        now = datetime.now(timezone.utc)
        cls.cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(cls.rsa_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1))
            .not_valid_after(now + timedelta(days=1))
            .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, None, None), critical=True)
            .sign(cls.rsa_key, hashes.SHA256())
        )

    @staticmethod
    def provider_sign(key, request, prehashed=False):
        if request.signature_algorithm.name.startswith("EDDSA_"):
            return key.sign(request.data)
        if request.signature_algorithm.name.startswith("ML_DSA_"):
            return key.sign(request.data, request.signature_context)
        data = request.digest if prehashed else request.data
        algorithm = utils.Prehashed(request.hash_algorithm) if prehashed else request.hash_algorithm
        if isinstance(key, rsa.RSAPrivateKey):
            rsa_padding = (
                padding.PKCS1v15()
                if request.signature_algorithm.name.startswith("RSA_")
                else padding.PSS(
                    mgf=padding.MGF1(request.hash_algorithm), salt_length=request.hash_algorithm.digest_size
                )
            )
            return key.sign(data, rsa_padding, algorithm)
        return key.sign(data, ec.ECDSA(algorithm))

    def test_non_dsa_signing_with_warnings_as_errors(self):
        keys = {
            SignatureMethod.RSA_SHA256: self.rsa_key,
            SignatureMethod.ECDSA_SHA256: self.ec_key,
            **_eddsa_test_keys(),
            **_mldsa_test_keys(),
        }
        with warnings.catch_warnings():
            warnings.simplefilter("error", CryptographyDeprecationWarning)
            for algorithm, key in keys.items():
                signer = XMLSigner(signature_algorithm=algorithm)
                with self.subTest(algorithm=algorithm, external=False):
                    signed = signer.sign(etree.Element("Test"), key=key)
                    XMLVerifier().verify(signed, require_x509=False)
                with self.subTest(algorithm=algorithm, external=True):
                    external = ExternalSigningKey(public_key=key.public_key(), signer=partial(self.provider_sign, key))
                    if isinstance(key, (rsa.RSAPrivateKey, ec.EllipticCurvePrivateKey)):
                        self.assertEqual(external.key_size, key.key_size)
                    else:
                        with self.assertRaises(InvalidInput):
                            _ = external.key_size
                    signed = signer.sign(etree.Element("Test"), key=external)
                    XMLVerifier().verify(signed, require_x509=False)

    def test_asymmetric_methods_with_message_and_digest_providers(self):
        for algorithm in SignatureMethod:
            if "SHA1" in algorithm.name or algorithm.name.startswith(("DSA_", "HMAC_", "EDDSA_", "ML_DSA_")):
                continue
            private_key = self.ec_key if algorithm.name.startswith("ECDSA_") else self.rsa_key
            for prehashed in (False, True):
                with self.subTest(algorithm=algorithm, prehashed=prehashed):
                    callback = Mock(side_effect=partial(self.provider_sign, private_key, prehashed=prehashed))
                    key = ExternalSigningKey(public_key=private_key.public_key(), signer=callback)
                    signed = XMLSigner(signature_algorithm=algorithm, digest_algorithm=DigestAlgorithm.SHA512).sign(
                        etree.fromstring(b'<Test Id="test"><Value>signed</Value></Test>'), key=key
                    )
                    verified = XMLVerifier().verify(etree.tostring(signed), require_x509=False)
                    self.assertEqual(verified.signed_xml.find("Value").text, "signed")
                    callback.assert_called_once()
                    self.assertEqual(callback.call_args.args[0].signature_algorithm, algorithm)
                    signed.find("Value").text = "changed"
                    with self.assertRaises(InvalidDigest):
                        XMLVerifier().verify(etree.tostring(signed), require_x509=False)

    def test_ec_signature_widths(self):
        for curve, width in ((ec.SECP256R1(), 64), (ec.SECP384R1(), 96), (ec.SECP521R1(), 132)):
            with self.subTest(curve=curve.name):
                private_key = ec.generate_private_key(curve)
                key = ExternalSigningKey(
                    public_key=private_key.public_key(), signer=partial(self.provider_sign, private_key)
                )
                signed = XMLSigner(signature_algorithm=SignatureMethod.ECDSA_SHA512).sign(
                    etree.fromstring(b"<Test/>"), key=key
                )
                signature = b64decode(signed.find("ds:Signature/ds:SignatureValue", namespaces).text)
                self.assertEqual(len(signature), width)
                XMLVerifier().verify(etree.tostring(signed), require_x509=False)

    def test_local_and_external_rsa_match_for_all_constructions(self):
        callback = Mock(side_effect=lambda request: self.provider_sign(self.rsa_key, request, prehashed=True))
        key = ExternalSigningKey(public_key=self.rsa_key.public_key(), signer=callback)
        for method in methods:
            with self.subTest(method=method):
                root = etree.fromstring(b'<Test Id="test"><Value>signed</Value></Test>')
                local = XMLSigner(method=method).sign(root, key=self.rsa_key, cert=[self.cert])
                remote = XMLSigner(method=method).sign(root, key=key, cert=[self.cert])
                self.assertEqual(etree.tostring(local), etree.tostring(remote))
                if method == methods.detached:
                    envelope = etree.Element("Envelope")
                    envelope.extend([root, remote])
                    remote = envelope
                XMLVerifier().verify(etree.tostring(remote), x509_cert=self.cert)
        self.assertEqual(callback.call_count, 3)

    def test_xades_request_contains_final_signed_info(self):
        def sign(request):
            self.assertIsInstance(request, SigningRequest)
            self.assertEqual(request.signature_algorithm, SignatureMethod.RSA_SHA384)
            self.assertEqual(request.digest, hashlib.sha384(request.data).digest())
            self.assertIsInstance(request.hash_algorithm, hashes.SHA384)
            info = etree.fromstring(request.data)
            self.assertEqual(len(info.findall("ds:Reference", namespaces)), 3)
            with self.assertRaises(FrozenInstanceError):
                request.data = b"different"
            return self.provider_sign(self.rsa_key, request, prehashed=True)

        callback = Mock(side_effect=sign)
        key = ExternalSigningKey(public_key=self.rsa_key.public_key(), signer=callback)
        signed = XAdESSigner(signature_algorithm=SignatureMethod.RSA_SHA384).sign(
            etree.fromstring(b"<Test/>"), key=key, cert=[self.cert], always_add_key_value=True
        )
        self.assertEqual(len(XAdESVerifier().verify(etree.tostring(signed), x509_cert=self.cert)), 3)
        self.assertIsNotNone(signed.find("ds:Signature/ds:KeyInfo/ds:KeyValue", namespaces))
        callback.assert_called_once()

    def test_certificate_formats_and_custom_key_info(self):
        key = ExternalSigningKey(
            public_key=self.rsa_key.public_key(), signer=lambda request: self.provider_sign(self.rsa_key, request)
        )
        pem = self.cert.public_bytes(serialization.Encoding.PEM)
        for cert in (pem, pem.decode(), [pem], [pem.decode()], [self.cert]):
            for custom_key_info in (False, True):
                with self.subTest(cert_type=type(cert), custom_key_info=custom_key_info):
                    key_info = None
                    if custom_key_info:
                        key_info = etree.fromstring(
                            b'<ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:KeyName>test</ds:KeyName></ds:KeyInfo>'
                        )
                    signed = XMLSigner().sign(etree.fromstring(b"<Test/>"), key=key, cert=cert, key_info=key_info)
                    XMLVerifier().verify(etree.tostring(signed), x509_cert=self.cert)

    def test_rejects_disabled_algorithms_before_provider_call(self):
        callback = Mock()
        key = ExternalSigningKey(public_key=self.rsa_key.public_key(), signer=callback)
        for algorithm, error in (
            (SignatureMethod.RSA_SHA1, "SHA1"),
            (SignatureMethod.DSA_SHA1, "SHA1"),
            (SignatureMethod.DSA_SHA256, "DSA"),
        ):
            with self.subTest(algorithm=algorithm):
                with self.assertRaisesRegex(InvalidInput, error):
                    SigningRequest(data=b"SignedInfo", signature_algorithm=algorithm)
                signer = XMLSigner()
                signer.sign_alg = algorithm
                for signing_key in (self.rsa_key, key):
                    with self.assertRaisesRegex(InvalidInput, error):
                        signer.sign(etree.Element("Test"), key=signing_key)
        signer = XMLSigner()
        signer.digest_alg = DigestAlgorithm.SHA1
        with self.assertRaisesRegex(InvalidInput, "SHA1"):
            signer.sign(etree.Element("Test"), key=key)
        callback.assert_not_called()

    def test_rejects_configuration_errors_before_provider_call(self):
        callback = Mock()
        for public_key, algorithm, kwargs, error in (
            (self.rsa_key.public_key(), SignatureMethod.ECDSA_SHA256, {}, "incompatible"),
            (self.ec_key.public_key(), SignatureMethod.RSA_SHA256, {}, "incompatible"),
            (self.rsa_key.public_key(), SignatureMethod.HMAC_SHA256, {}, "incompatible"),
            (self.rsa_key.public_key(), SignatureMethod.RSA_SHA256, {"passphrase": b""}, "passphrase"),
            (self.other_rsa_key.public_key(), SignatureMethod.RSA_SHA256, {"cert": [self.cert]}, "certificate"),
        ):
            with self.subTest(algorithm=algorithm, error=error):
                key = ExternalSigningKey(public_key=public_key, signer=callback)
                with self.assertRaisesRegex(InvalidInput, error):
                    XMLSigner(signature_algorithm=algorithm).sign(etree.fromstring(b"<Test/>"), key=key, **kwargs)
        callback.assert_not_called()
        with self.assertRaisesRegex(InvalidInput, "public key"):
            ExternalSigningKey(public_key=self.rsa_key, signer=callback)
        with self.assertRaisesRegex(InvalidInput, "callable"):
            ExternalSigningKey(public_key=self.rsa_key.public_key(), signer=None)

    def test_provider_errors_propagate_without_retry_or_input_mutation(self):
        error = TimeoutError("provider timeout")
        callback = Mock(side_effect=error)
        key = ExternalSigningKey(public_key=self.rsa_key.public_key(), signer=callback)
        root = etree.fromstring(b"<Test/>")
        with self.assertRaises(TimeoutError) as raised:
            XMLSigner().sign(root, key=key)
        self.assertIs(raised.exception, error)
        callback.assert_called_once()
        self.assertEqual(etree.tostring(root), b"<Test/>")

    def test_bad_provider_results_are_rejected(self):
        callbacks = [
            lambda request: b"invalid",
            lambda request: self.provider_sign(self.other_rsa_key, request),
            lambda request: self.rsa_key.sign(request.digest, padding.PKCS1v15(), request.hash_algorithm),
            lambda request: self.rsa_key.sign(
                request.data,
                padding.PSS(mgf=padding.MGF1(request.hash_algorithm), salt_length=32),
                request.hash_algorithm,
            ),
            lambda request: b64encode(self.provider_sign(self.rsa_key, request)),
        ]
        for callback in callbacks:
            with self.subTest(callback=callback):
                key = ExternalSigningKey(public_key=self.rsa_key.public_key(), signer=callback)
                with self.assertRaisesRegex(InvalidSignature, "External signer returned"):
                    XMLSigner().sign(etree.fromstring(b"<Test/>"), key=key)
        for value in (None, "base64", bytearray(b"signature")):
            with self.subTest(value=value):
                key = ExternalSigningKey(public_key=self.rsa_key.public_key(), signer=Mock(return_value=value))
                with self.assertRaisesRegex(InvalidInput, "signature bytes"):
                    XMLSigner().sign(etree.fromstring(b"<Test/>"), key=key)

    def test_wrong_pss_salt_length_and_malformed_der_are_rejected(self):
        key = ExternalSigningKey(
            public_key=self.rsa_key.public_key(),
            signer=lambda request: self.rsa_key.sign(
                request.data,
                padding.PSS(mgf=padding.MGF1(request.hash_algorithm), salt_length=padding.PSS.MAX_LENGTH),
                request.hash_algorithm,
            ),
        )
        with self.assertRaises(InvalidSignature):
            XMLSigner(signature_algorithm=SignatureMethod.SHA256_RSA_MGF1).sign(etree.fromstring(b"<Test/>"), key=key)
        key = ExternalSigningKey(public_key=self.ec_key.public_key(), signer=lambda request: b"not DER")
        with self.assertRaises(InvalidSignature):
            XMLSigner(signature_algorithm=SignatureMethod.ECDSA_SHA256).sign(etree.fromstring(b"<Test/>"), key=key)


def _xades_signing_chain():
    root_key = ec.generate_private_key(ec.SECP256R1())
    root = _test_certificate(root_key, "Root", ca=True, serial=1)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca = _test_certificate(ca_key, "Issuer", issuer=(root.subject, root_key), ca=True, serial=2)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    leaf = _test_certificate(key, issuer=(ca.subject, ca_key), serial=3)
    return key, leaf, ca, root


def _xades_key_info(*certificates):
    key_info = etree.Element(ds_tag("KeyInfo"))
    data = etree.SubElement(key_info, ds_tag("X509Data"))
    for certificate in certificates:
        der = certificate.public_bytes(serialization.Encoding.DER)
        etree.SubElement(data, ds_tag("X509Certificate")).text = b64encode(der)
    return key_info


class TestXAdES(unittest.TestCase, LoadExampleKeys):
    expect_references: ClassVar[dict[str, int]] = {
        "factura_ejemplo2_32v1.xml": 3,
        "xades-fake-counter-signature.xml": 3,
        "Signature-X-SK_DIT-1.xml": 5,
        "TEST_S1a_C1a_InTL_VALID.xml": 3,
        "Signature-X-CZ_SEF-4.xml": 4,
        "Signature-X-CZ_SEF-5.xml": 4,
        "xades-counter-signature-injected.xml": 3,
        "11068_signed.xml": 3,
        "signature_property_signed.xml": 3,
        "nonconformant-Signature-X-ES-100.xml": 3,
        "nonconformant-Signature-X-ES-103.xml": 3,
        "nonconformant-dss1770.xml": 3,
    }
    signature_policy = XAdESSignaturePolicy(
        Identifier="urn:sbr:signature-policy:xml:2.0",
        Description="Test description",
        DigestMethod=DigestAlgorithm.SHA256,
        DigestValue="sVHhN1eqNH/PZ1B6h//ehyC1OwRQOrz/tJ3ZYaRrBgA=",
    )
    claimed_roles: ClassVar[list[str]] = ["signer"]
    data_object_format = XAdESDataObjectFormat(Description="Important Document", MimeType="text/xml")

    def test_xades_roundtrip(self):
        cert, key = self.load_example_keys()
        with open(os.path.join(os.path.dirname(__file__), "example.xml"), "rb") as fh:
            doc = etree.parse(fh)
        signer = XAdESSigner(
            signature_policy=self.signature_policy,
            claimed_roles=self.claimed_roles,
            data_object_format=self.data_object_format,
        )
        signed_doc = signer.sign(doc, key=key, cert=cert)

        for ref in signed_doc.findall(".//{http://www.w3.org/2000/09/xmldsig#}Reference"):
            if "SignedProperties" in ref.get("URI"):
                self.assertEqual(ref.get("Type"), "http://uri.etsi.org/01903#SignedProperties")

        verifier = XAdESVerifier()
        verify_results = verifier.verify(
            signed_doc,
            x509_cert=cert,
            expect_references=3,
            expect_signature_policy=self.signature_policy,
            expect_config=xades_example_cert,
        )
        self.assertIsInstance(verify_results[1], XAdESVerifyResult)
        self.assertTrue(hasattr(verify_results[1], "signed_properties"))
        self.assertEqual(verify_results[0].signing_certificate, x509.load_pem_x509_certificate(cert))
        for result in verify_results:
            self.assertIs(result.signing_certificate, verify_results[0].signing_certificate)
        props = verify_results[1].signed_xml
        self.assertEqual(
            props.findtext(".//xades:SigPolicyId/xades:Description", namespaces=namespaces),
            self.signature_policy.Description,
        )
        self.assertEqual(
            props.findtext(".//xades:DataObjectFormat/xades:Description", namespaces=namespaces),
            self.data_object_format.Description,
        )
        key_info = verify_results[2].signed_xml
        self.assertIsNotNone(key_info.find("ds:X509Data/ds:X509Certificate", namespaces))
        self.assertIsNone(key_info.find("ds:KeyValue", namespaces))

    def test_omit_optional_descriptions(self):
        cert, key = self.load_example_keys()
        policy = XAdESSignaturePolicy(
            Identifier=self.signature_policy.Identifier,
            DigestMethod=self.signature_policy.DigestMethod,
            DigestValue=self.signature_policy.DigestValue,
        )
        signed = XAdESSigner(signature_policy=policy).sign(etree.Element("Doc"), key=key, cert=cert)
        _, props, _ = XAdESVerifier().verify(
            signed, x509_cert=cert, expect_config=xades_example_cert, expect_signature_policy=self.signature_policy
        )
        self.assertIsNone(props.signed_xml.find(".//xades:Description", namespaces))

    def test_xades_eddsa_identifiers(self):
        keys = _eddsa_test_keys()
        if not keys:
            self.skipTest("EdDSA is unavailable in the cryptography backend")
        for method, key in keys.items():
            cert = _test_certificate(key)
            config = XAdESSignatureConfiguration(signature_methods=frozenset({method}))
            denied = replace(config, signature_methods=frozenset({SignatureMethod.RSA_SHA256}))
            etsi_uri = method.value.replace("#eddsa-", "#")
            with self.assertRaises(InvalidInput):
                XMLSigner(signature_algorithm=etsi_uri)
            for uri in (method.value, etsi_uri):
                for add_key in (True, False):
                    with self.subTest(uri=uri, always_add_key_value=add_key):
                        signer = XAdESSigner(signature_algorithm=uri)
                        signed = signer.sign(etree.Element("Doc"), key=key, cert=[cert], always_add_key_value=add_key)
                        self.assertEqual(signed.find(".//ds:SignatureMethod", namespaces).get("Algorithm"), uri)
                        verify = partial(XAdESVerifier().verify, etree.tostring(signed), x509_cert=cert)
                        payload, props, _ = verify(expect_config=config)
                        self.assertEqual(payload.signed_xml.tag, "Doc")
                        self.assertIsInstance(props, XAdESVerifyResult)
                        with self.assertRaisesRegex(InvalidInput, "forbidden"):
                            verify(expect_config=denied)

    def test_xades_mldsa(self):
        keys = _mldsa_test_keys()
        if not keys:
            self.skipTest("ML-DSA is unavailable in the cryptography backend")
        for method, key in keys.items():
            with self.subTest(method=method):
                cert = _test_certificate(key)
                config = XAdESSignatureConfiguration(signature_methods=frozenset({method}))
                signed = XAdESSigner(signature_algorithm=method).sign(etree.Element("Doc"), key=key, cert=[cert])
                payload, props, _ = XAdESVerifier().verify(signed, x509_cert=cert, expect_config=config)
                self.assertEqual(payload.signed_xml.tag, "Doc")
                self.assertIsInstance(props, XAdESVerifyResult)

    def test_xades_mldsa_only_rejects_ec_signatures(self):
        config = XAdESSignatureConfiguration(signature_methods=frozenset({SignatureMethod.ML_DSA_65}))
        keys = {SignatureMethod.ECDSA_SHA256: ec.generate_private_key(ec.SECP256R1()), **_eddsa_test_keys()}
        for method, key in keys.items():
            cert = _test_certificate(key)
            for uri in {method.value, method.value.replace("#eddsa-", "#")}:
                with self.subTest(uri=uri):
                    signed = XAdESSigner(signature_algorithm=uri).sign(etree.Element("Doc"), key=key, cert=[cert])
                    verify = partial(XAdESVerifier().verify, signed, x509_cert=cert)
                    self.assertEqual(verify()[0].signed_xml.tag, "Doc")
                    with self.assertRaisesRegex(InvalidInput, f"Signature method {method.name} forbidden"):
                        verify(expect_config=config)

    def test_xades_mldsa_certificate_chain(self):
        try:
            root_key = mldsa.MLDSA65PrivateKey.generate()
            issuer_key = mldsa.MLDSA65PrivateKey.generate()
            key = mldsa.MLDSA65PrivateKey.generate()
        except cryptography.exceptions.UnsupportedAlgorithm:
            self.skipTest("ML-DSA is unavailable in the cryptography backend")
        root = _test_certificate(root_key, "Root", ca=True)
        method = SignatureMethod.ML_DSA_65
        config = XAdESSignatureConfiguration(signature_methods=frozenset({method}))
        with tempfile.TemporaryDirectory() as temp_dir:
            ca_path = Path(temp_dir) / "ca.pem"
            ca_path.write_bytes(root.public_bytes(serialization.Encoding.PEM))
            for intermediate_key in (issuer_key, ec.generate_private_key(ec.SECP256R1())):
                with self.subTest(issuer=type(intermediate_key).__name__):
                    intermediate = _test_certificate(
                        intermediate_key, "Intermediate", issuer=(root.subject, root_key), ca=True
                    )
                    leaf = _test_certificate(key, issuer=(intermediate.subject, intermediate_key))
                    signed = XAdESSigner(signature_algorithm=method).sign(
                        etree.Element("Doc"), key=key, cert=[leaf, intermediate]
                    )
                    payload, props, _ = XAdESVerifier().verify(signed, ca_pem_file=str(ca_path), expect_config=config)
                    self.assertEqual(payload.signed_xml.tag, "Doc")
                    self.assertIsInstance(props, XAdESVerifyResult)

    def test_qualifying_properties_require_signature_id(self):
        cert, key = self.load_example_keys()
        signed = XAdESSigner().sign(etree.Element("Doc"), key=key, cert=cert)
        signature = signed.find("ds:Signature", namespaces)
        del signature.attrib["Id"]
        with self.assertRaisesRegex(InvalidInput, "QualifyingProperties Target"):
            XAdESVerifier().verify(signed, x509_cert=cert, expect_config=xades_example_cert, validate_schema=False)

    def test_signed_properties_type_belongs_to_its_reference(self):
        def swap_types(sig_root, signing_settings):
            payload, properties, _ = sig_root.findall("ds:SignedInfo/ds:Reference", namespaces)
            payload.set("Type", properties.get("Type"))
            properties.set("Type", "urn:example:payload")

        cert, key = self.load_example_keys()
        signer = XAdESSigner()
        signer.signature_annotators.append(swap_types)
        signed = signer.sign(etree.Element("Doc"), key=key, cert=cert)
        with self.assertRaisesRegex(InvalidInput, "SignedProperties reference Type"):
            XAdESVerifier().verify(signed, x509_cert=cert, expect_config=xades_example_cert, validate_schema=False)

    def test_xades_requires_x509(self):
        cert, key = self.load_example_keys()
        signed = XAdESSigner().sign(etree.Element("Doc"), key=key, cert=cert)
        verify = partial(XAdESVerifier().verify, signed, x509_cert=cert, expect_config=xades_example_cert)
        verify(require_x509=True)
        for value in (False, None, 0, 1):
            with self.subTest(value=value):
                config = replace(xades_example_cert, require_x509=value)
                with self.assertRaisesRegex(InvalidInput, "XAdES signatures require X509"):
                    verify(expect_config=config)
                with self.assertRaisesRegex(InvalidInput, "XAdES signatures require X509"):
                    verify(require_x509=value)
                with self.assertRaisesRegex(InvalidInput, "XAdES signatures require X509"):
                    verify(expect_config=config, require_x509=True)

    def test_claimed_roles_match_signing_certificate_version(self):
        cert, key = self.load_example_keys()
        for digest, cert_tag, role_tag in (
            (None, "SigningCertificateV2", "SignerRoleV2"),
            (DigestAlgorithm.SHA256, "SigningCertificate", "SignerRole"),
        ):
            with self.subTest(cert_tag=cert_tag):
                signer = XAdESSigner(
                    claimed_roles=["author", "approver"], legacy_signing_certificate_digest_algorithm=digest
                )
                signed = signer.sign(etree.Element("Doc"), key=key, cert=cert)
                results = XAdESVerifier().verify(signed, x509_cert=cert, expect_config=xades_example_cert)
                props = results[1].signed_properties
                self.assertIsNotNone(props.find(f"xades:{cert_tag}", namespaces))
                self.assertEqual(len(props.findall("*/xades:ClaimedRoles", namespaces)), 1)
                roles = props.findall(f"xades:{role_tag}/xades:ClaimedRoles/xades:ClaimedRole", namespaces)
                self.assertEqual([role.text for role in roles], ["author", "approver"])

    def test_data_object_format_for_payloads_and_key_info(self):
        def add_commitment(properties, sig_root, signing_settings):
            properties.append(
                etree.fromstring(f"""
                <CommitmentTypeIndication xmlns="{namespaces.xades}">
                  <CommitmentTypeId><Identifier>urn:example:approval</Identifier></CommitmentTypeId>
                  <AllSignedDataObjects/>
                </CommitmentTypeIndication>""")
            )

        cert, key = self.load_example_keys()
        doc = etree.fromstring(b'<Doc><A Id="a"/><B Id="b"/></Doc>')
        signer = XAdESSigner(data_object_format=self.data_object_format)
        signer.signed_data_object_properties_annotators.append(add_commitment)
        signed = signer.sign(doc, key=key, cert=cert, reference_uri=["#a", "#b"])
        references = signed.findall(".//ds:SignedInfo/ds:Reference", namespaces)
        config = replace(xades_example_cert, expect_references=4)
        _, _, props, key_info = XAdESVerifier().verify(signed, x509_cert=cert, expect_config=config)
        formats = props.signed_xml.findall("xades:SignedDataObjectProperties/xades:DataObjectFormat", namespaces)
        self.assertEqual(len(formats), 3)
        for reference, data_format in zip(references[:2], formats[:2]):
            self.assertEqual(data_format.get("ObjectReference"), "#" + reference.attrib["Id"])
            self.assertEqual(data_format.findtext("xades:MimeType", namespaces=namespaces), "text/xml")
        self.assertEqual(references[-1].get("URI"), "#" + key_info.signed_xml.attrib["Id"])
        self.assertEqual(formats[-1].get("ObjectReference"), "#" + references[-1].attrib["Id"])
        self.assertEqual(formats[-1].findtext("xades:MimeType", namespaces=namespaces), "application/xml")
        self.assertIsNone(formats[-1].find("xades:Description", namespaces))
        self.assertEqual(formats[-1].getnext().tag, xades_tag("CommitmentTypeIndication"))

    def test_xades_roundtrip_with_c14n_algorithms(self):
        cert, key = self.load_example_keys()
        for c14n_algorithm in (
            CanonicalizationMethod.CANONICAL_XML_1_0,
            CanonicalizationMethod.CANONICAL_XML_1_1,
            CanonicalizationMethod.EXCLUSIVE_XML_CANONICALIZATION_1_0,
        ):
            with self.subTest(c14n_algorithm=c14n_algorithm):
                # ds:Signature declares both ds and xades, so the inclusive and exclusive forms of SignedProperties differ
                doc = etree.fromstring(b'<Doc xmlns="urn:example"><A>1</A></Doc>')
                signed_doc = XAdESSigner(c14n_algorithm=c14n_algorithm).sign(doc, key=key, cert=cert)
                XAdESVerifier().verify(signed_doc, x509_cert=cert, expect_config=xades_example_cert)
                # With exclusive c14n, the SignedProperties and KeyInfo references must name it in ds:Transforms
                for ref in signed_doc.findall(".//ds:SignedInfo/ds:Reference", namespaces=namespaces)[1:]:
                    transforms = ref.findall("ds:Transforms/ds:Transform", namespaces=namespaces)
                    exclusive = c14n_algorithm == CanonicalizationMethod.EXCLUSIVE_XML_CANONICALIZATION_1_0
                    expected = [c14n_algorithm.value] if exclusive else []
                    self.assertEqual([t.get("Algorithm") for t in transforms], expected)

    def test_enveloped_reference_inclusive_namespaces(self):
        cert, key = self.load_example_keys()
        doc = etree.fromstring(
            b'<Doc Id="doc" xmlns:xs="http://www.w3.org/2001/XMLSchema" '
            b'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><N xsi:type="xs:integer">1</N></Doc>'
        )
        reference = SignatureReference(URI="#doc", inclusive_ns_prefixes=["xs"])
        signer = XAdESSigner(c14n_algorithm=CanonicalizationMethod.EXCLUSIVE_XML_CANONICALIZATION_1_0)
        signed = signer.sign(doc, key=key, cert=cert, reference_uri=[reference])
        results = XAdESVerifier().verify(etree.tostring(signed), x509_cert=cert, expect_config=xades_example_cert)
        self.assertEqual(results[0].signed_xml.nsmap["xs"], "http://www.w3.org/2001/XMLSchema")

    def test_xades_roundtrip_with_cert_chain(self):
        cert, key, ca_cert = _rsa_signing_chain()
        with open(os.path.join(os.path.dirname(__file__), "example.xml"), "rb") as fh:
            doc = etree.parse(fh)
        signer = XAdESSigner(
            signature_policy=self.signature_policy,
            claimed_roles=self.claimed_roles,
            data_object_format=self.data_object_format,
        )
        signed_doc = signer.sign(doc, key=key, cert=[cert, ca_cert])

        self.assertEqual(2, len(signed_doc.findall(".//ds:X509Certificate", namespaces=namespaces)))
        self.assertEqual(
            2,
            len(signed_doc.findall(".//xades:SigningCertificateV2/xades:Cert", namespaces=namespaces)),
        )

        verifier = XAdESVerifier()
        verify_results = verifier.verify(
            signed_doc,
            x509_cert=cert,
            expect_references=3,
            expect_signature_policy=self.signature_policy,
            expect_config=xades_example_cert,
        )
        self.assertIsInstance(verify_results[1], XAdESVerifyResult)
        self.assertTrue(hasattr(verify_results[1], "signed_properties"))

    def test_resolved_signing_certificate(self):
        key, leaf, ca, root = _xades_signing_chain()
        key_info = _xades_key_info()
        issuer_serial = etree.SubElement(key_info[0], ds_tag("X509IssuerSerial"))
        etree.SubElement(issuer_serial, ds_tag("X509IssuerName")).text = leaf.issuer.rfc4514_string()
        etree.SubElement(issuer_serial, ds_tag("X509SerialNumber")).text = str(leaf.serial_number)
        signed = XAdESSigner().sign(etree.Element("Doc"), key=key, cert=[leaf], key_info=key_info)
        resolver = Mock(return_value=[leaf, ca])
        with tempfile.TemporaryDirectory() as temp_dir:
            ca_path = Path(temp_dir) / "ca.pem"
            ca_path.write_bytes(root.public_bytes(serialization.Encoding.PEM))
            verify = partial(XAdESVerifier().verify, signed, ca_pem_file=str(ca_path), cert_resolver=resolver)
            results = verify()
            resolver.assert_called_once_with(
                x509_issuer_name=leaf.issuer.rfc4514_string(),
                x509_serial_number=str(leaf.serial_number),
                x509_digest=None,
            )
            for result in results:
                self.assertEqual(result.signing_certificate, leaf)
            with self.assertRaisesRegex(InvalidInput, "requires the signing certificate in KeyInfo"):
                verify(timestamp_verifier=MockTSA().verifier)

    def test_missing_signing_certificate_reference(self):
        def remove_reference(props, **kwargs):
            props.find(xades_tag("SigningCertificateV2")).clear()

        cert, key = self.load_example_keys()
        signer = XAdESSigner()
        signer.signed_signature_properties_annotators.append(remove_reference)
        signed = signer.sign(etree.Element("Doc"), key=key, cert=cert)
        with self.assertRaisesRegex(InvalidInput, "signing certificate reference"):
            XAdESVerifier().verify(signed, x509_cert=cert, expect_config=xades_example_cert, validate_schema=False)

    def test_first_reference_must_match_the_signing_certificate(self):
        key = ec.generate_private_key(ec.SECP256R1())
        ca_key = ec.generate_private_key(ec.SECP256R1())
        ca = _test_certificate(ca_key, "Test CA", ca=True)
        first = _test_certificate(key, issuer=(ca.subject, ca_key), serial=1)
        second = _test_certificate(key, issuer=(ca.subject, ca_key), serial=2)
        for digest in (None, DigestAlgorithm.SHA256):
            with self.subTest(digest=digest):
                signer = XAdESSigner(
                    signature_algorithm=SignatureMethod.ECDSA_SHA256, legacy_signing_certificate_digest_algorithm=digest
                )
                signed = signer.sign(etree.Element("Doc"), key=key, cert=[first, second])
                with self.assertRaisesRegex(InvalidDigest, "signing certificate digest"):
                    XAdESVerifier().verify(signed, x509_cert=second)

    def test_legacy_signing_certificate_chain(self):
        cert, key, ca_cert = _rsa_signing_chain()
        signer = XAdESSigner(legacy_signing_certificate_digest_algorithm=DigestAlgorithm.SHA256)
        signed = signer.sign(etree.Element("Doc"), key=key, cert=[cert, ca_cert])

        self.assertIsNone(signed.find(".//xades:SigningCertificateV2", namespaces))
        (signing_certificate,) = signed.findall(".//xades:SigningCertificate", namespaces)
        entries = signing_certificate.findall("xades:Cert", namespaces)
        self.assertEqual(len(entries), 2)
        for entry, pem in zip(entries, [cert, ca_cert]):
            certificate = x509.load_pem_x509_certificate(pem)
            digest = entry.find("xades:CertDigest", namespaces)
            self.assertEqual(digest.find("ds:DigestMethod", namespaces).get("Algorithm"), DigestAlgorithm.SHA256.value)
            value = b64decode(digest.findtext("ds:DigestValue", namespaces=namespaces))
            self.assertEqual(value, certificate.fingerprint(hashes.SHA256()))
            serial = entry.findtext("xades:IssuerSerial/ds:X509SerialNumber", namespaces=namespaces)
            self.assertEqual(serial, str(certificate.serial_number))
        XAdESVerifier().verify(etree.tostring(signed), x509_cert=cert, expect_config=xades_example_cert)

    def test_certificate_references_independent_of_key_info(self):
        key, leaf, ca, root = _xades_signing_chain()
        pem = serialization.Encoding.PEM
        for digest in (None, DigestAlgorithm.SHA256):
            with self.subTest(digest=digest):
                signer = XAdESSigner(legacy_signing_certificate_digest_algorithm=digest)
                signed = signer.sign(
                    etree.Element("Doc"), key=key, cert=[leaf, ca, root], key_info=_xades_key_info(leaf)
                )
                (embedded,) = signed.findall(".//ds:X509Certificate", namespaces)
                self.assertEqual(b64decode(embedded.text), leaf.public_bytes(serialization.Encoding.DER))
                digests = signed.findall(".//xades:CertDigest/ds:DigestValue", namespaces)
                self.assertEqual(
                    [b64decode(d.text) for d in digests], [c.fingerprint(hashes.SHA256()) for c in (leaf, ca, root)]
                )
                verify = partial(XAdESVerifier().verify, signed, x509_cert=leaf)
                verify(additional_certificates=root.public_bytes(pem) + ca.public_bytes(pem))
                with self.assertRaises(InvalidCertificate):
                    XAdESVerifier().verify(signed, additional_certificates=[ca, root])
                for incomplete in ((), [ca], [root], [leaf, ca]):
                    with self.assertRaisesRegex(InvalidDigest, "certificate digest"):
                        verify(additional_certificates=incomplete)

    def test_reference_only_signer_with_embedded_chain(self):
        key, leaf, ca, root = _xades_signing_chain()
        signed = XAdESSigner().sign(
            etree.Element("Doc"), key=key, cert=[leaf], key_info=_xades_key_info(leaf, ca, root)
        )
        self.assertEqual(len(signed.findall(".//ds:X509Certificate", namespaces)), 3)
        self.assertEqual(len(signed.findall(".//xades:CertDigest", namespaces)), 1)
        XAdESVerifier().verify(signed, x509_cert=leaf)

    def test_additional_certificates_supplement_key_info(self):
        key, leaf, ca, root = _xades_signing_chain()
        signed = XAdESSigner().sign(
            etree.Element("Doc"), key=key, cert=[leaf, ca, root], key_info=_xades_key_info(leaf, ca)
        )
        XAdESVerifier().verify(signed, x509_cert=leaf, additional_certificates=[root])

    def test_additional_certificates_cannot_replace_the_signer(self):
        cert, key, ca = _rsa_signing_chain()

        def substitute_digest(props, **kwargs):
            value = props.find(".//xades:CertDigest/ds:DigestValue", namespaces)
            value.text = b64encode(x509.load_pem_x509_certificate(ca).fingerprint(hashes.SHA256()))

        signer = XAdESSigner()
        signer.signed_signature_properties_annotators.append(substitute_digest)
        signed = signer.sign(etree.Element("Doc"), key=key, cert=cert)
        with self.assertRaisesRegex(InvalidDigest, "signing certificate digest"):
            XAdESVerifier().verify(
                signed, x509_cert=cert, expect_config=xades_example_cert, additional_certificates=[ca]
            )

    def test_invalid_additional_certificates(self):
        cert, key = self.load_example_keys()
        signed = XAdESSigner().sign(etree.Element("Doc"), key=key, cert=cert)
        for invalid in (b"bad PEM", [b"bad PEM"], [None]):
            with self.assertRaises(InvalidInput):
                XAdESVerifier().verify(
                    signed, x509_cert=cert, expect_config=xades_example_cert, additional_certificates=invalid
                )

    def test_legacy_signing_certificate_digest_algorithm(self):
        cert, key = self.load_example_keys()
        signer = XAdESSigner(legacy_signing_certificate_digest_algorithm=DigestAlgorithm.SHA512)
        signed = signer.sign(etree.Element("Doc"), key=key, cert=cert)
        digest = signed.find(".//xades:SigningCertificate/xades:Cert/xades:CertDigest", namespaces)
        self.assertEqual(digest.find("ds:DigestMethod", namespaces).get("Algorithm"), DigestAlgorithm.SHA512.value)
        expected = x509.load_pem_x509_certificate(cert).fingerprint(hashes.SHA512())
        self.assertEqual(b64decode(digest.findtext("ds:DigestValue", namespaces=namespaces)), expected)
        for method in signed.findall(".//ds:Reference/ds:DigestMethod", namespaces):
            self.assertEqual(method.get("Algorithm"), DigestAlgorithm.SHA256.value)
        XAdESVerifier().verify(signed, x509_cert=cert, expect_config=xades_example_cert)

    def test_signer_rejects_sha1_certificate_and_policy_digests(self):
        cert, key = self.load_example_keys()
        signer = XAdESSigner(legacy_signing_certificate_digest_algorithm=DigestAlgorithm.SHA1)
        with self.assertRaisesRegex(InvalidInput, "SHA1"):
            signer.sign(etree.Element("Doc"), key=key, cert=cert)

        policy = replace(self.signature_policy, DigestMethod=DigestAlgorithm.SHA1)
        with self.assertRaisesRegex(InvalidInput, "SHA1"):
            XAdESSigner(signature_policy=policy).sign(etree.Element("Doc"), key=key, cert=cert)

    def test_sha1_property_digests_require_explicit_permission(self):
        # Both signatures use RSA-SHA256 and SHA-256 references. Only the indicated property uses SHA-1.
        for filename, prop in (("dk_tl-sn21.xml", "CertDigest"), ("xades-with-spUserNotice-refs.xml", "SigPolicyHash")):
            with self.subTest(prop=prop):
                doc = etree.parse(str(Path(__file__).parent / "xades" / filename))
                cert = doc.findtext(".//ds:X509Certificate", namespaces=namespaces)
                config = XAdESSignatureConfiguration(
                    expect_references=2, verification_time=get_cert_midpoint_verification_time(cert)
                )
                verify = partial(XAdESVerifier().verify, doc, x509_cert=cert)
                with self.assertRaisesRegex(InvalidInput, "Digest algorithm SHA1 forbidden by configuration"):
                    verify(expect_config=config)
                allowed = config.digest_algorithms | {DigestAlgorithm.SHA1}
                verify(expect_config=replace(config, digest_algorithms=allowed))

    def test_legacy_issuer_names(self):
        signer = XAdESSigner(legacy_signing_certificate_digest_algorithm=DigestAlgorithm.SHA256)
        for filename, expected in (
            ("dk_tl-sn21.xml", "C=DK,O=TRUST2408,CN=TRUST2408 OCES CA II"),
            ("document.signed.c.xml", "C=US,O=U.S. Government,OU=Dod,OU=Testing,CN=CA2-CP.02.01"),
        ):
            with self.subTest(filename=filename):
                doc = etree.parse(str(Path(__file__).parent / "xades" / filename))
                cert = doc.findtext(".//ds:X509Certificate", namespaces=namespaces)
                settings = SigningSettings(
                    key=None, key_name=None, key_info=None, always_add_key_value=False, cert_chain=[cert]
                )
                props = etree.Element("Properties")
                signer.add_signing_certificate(props, sig_root=None, signing_settings=settings)
                self.assertEqual(props.findtext(".//ds:X509IssuerName", namespaces=namespaces), expected)

    def test_expected_signature_policy_requires_explicit_policy(self):
        for policy, fixture in (("absent", "xades-extended-t.xml"), ("implied", "xades-extended-epes.xml")):
            with self.subTest(policy=policy):
                doc = etree.parse(os.path.join(os.path.dirname(__file__), "xades", fixture))
                cert = doc.find(".//ds:X509Certificate", namespaces).text
                config = XAdESSignatureConfiguration(
                    expect_references=2, verification_time=get_cert_midpoint_verification_time(cert)
                )
                with self.assertRaisesRegex(InvalidInput, "SignaturePolicyId"):
                    XAdESVerifier().verify(
                        doc, x509_cert=cert, expect_config=config, expect_signature_policy=self.signature_policy
                    )

    def test_xades_interop_examples(self):
        error_conditions = {
            "altered": InvalidSignature,
            "newlines": InvalidSignature,
            "unsupported-signature-algorithm": InvalidInput,
            "corrupted-cert": etree.DocumentInvalid,  # FIXME - flaky validation
            "cert-v2-wrong-digest": InvalidDigest,
            "wrong-sign-cert-digest": InvalidDigest,
            "sigPolStore-noDigest": InvalidInput,
            "xades-extended-xl.xml": InvalidInput,  # Target="#Signature" differs from Id="signature".
        }
        for sig_file in glob(os.path.join(os.path.dirname(__file__), "xades", "*.xml")):
            print("Verifying", sig_file)
            with open(sig_file, "rb") as fh:
                doc = etree.parse(fh)
            if doc.find(".//ds:Manifest", namespaces) is not None:
                with self.assertRaisesRegex(InvalidInput, "Manifest elements are not supported"):
                    XAdESVerifier().verify(doc)
                continue
            cert = doc.find(".//{http://www.w3.org/2000/09/xmldsig#}X509Certificate").text
            expect_config = xades_sha1_ok
            verification_time = get_cert_midpoint_verification_time(cert)
            if verification_time is not None:
                expect_config = replace(expect_config, verification_time=verification_time)
            kwargs = {
                "x509_cert": cert,
                "expect_references": self.expect_references.get(os.path.basename(sig_file), 2),
                "expect_config": expect_config,
            }
            if "nonconformant" in sig_file:
                kwargs.update(validate_schema=False)
            if "sigPolStore" in sig_file:
                kwargs.update(expect_signature_policy=self.signature_policy)
            if (
                doc.find(
                    './/ds:Transform[@Algorithm="http://www.w3.org/TR/1999/REC-xpath-19991116"]',
                    namespaces=namespaces,
                )
                is not None
            ):
                with self.assertRaisesRegex(InvalidInput, "Unsupported transform"):
                    XAdESVerifier().verify(doc, **kwargs)
                continue
            for condition, error in error_conditions.items():
                if condition in sig_file:
                    with self.assertRaises(error):
                        XAdESVerifier().verify(doc, **kwargs)
                    break
            else:
                XAdESVerifier().verify(doc, **kwargs)


class TestXAdESTimestamps(unittest.TestCase):
    def setUp(self):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.cert = _test_certificate(self.key, serial=1)
        self.tsa = MockTSA()
        self._signer = partial(
            XAdESSigner, signature_algorithm=SignatureMethod.ECDSA_SHA256, timestamp_settings=self.tsa.signing_settings
        )
        self._verify = partial(XAdESVerifier().verify, x509_cert=self.cert, timestamp_verifier=self.tsa.verifier)

    def _sign(self, **kwargs):
        return self._signer(**kwargs).sign(etree.Element("Doc"), key=self.key, cert=[self.cert])

    @staticmethod
    def _timestamp_input(signed):
        value = signed.find(".//ds:SignatureValue", namespaces)
        return etree.tostring(value, method="c14n", exclusive=True, with_comments=False)

    def test_timestamp_covers_signature_value(self):
        files = {"report.pdf": b"%PDF-1.7\x00\xff"}
        for method in methods:
            with self.subTest(method=method):
                data = files if method == methods.detached else etree.Element("Doc")
                signed = self._signer(method=method).sign(data, key=self.key, cert=[self.cert])
                resolver = files.get if method == methods.detached else None
                _, props, _ = self._verify(etree.tostring(signed), uri_resolver=resolver)
                (timestamp,) = props.signature_timestamps
                self.assertIsInstance(timestamp, tsp_client.VerifyResult)
                stamp = signed.find(".//xades:SignatureTimeStamp", namespaces)
                self.assertEqual(
                    stamp.find(ds_tag("CanonicalizationMethod")).get("Algorithm"),
                    CanonicalizationMethod.EXCLUSIVE_XML_CANONICALIZATION_1_0.value,
                )
                token = b64decode(stamp.findtext(xades_tag("EncapsulatedTimeStamp")))
                verified = self.tsa.verifier.verify(token, message=self._timestamp_input(signed))
                self.assertEqual(timestamp.gen_time, verified.gen_time)

    def test_timestamp_with_signed_properties_last(self):
        def move_properties_last(sig_root, signing_settings):
            signed_info = sig_root.find("ds:SignedInfo", namespaces)
            _, properties, _ = signed_info.findall("ds:Reference", namespaces)
            signed_info.append(properties)

        signer = self._signer()
        signer.signature_annotators.append(move_properties_last)
        signed = signer.sign(etree.Element("Doc"), key=self.key, cert=[self.cert])
        payload, key_info, props = self._verify(etree.tostring(signed))
        self.assertEqual(payload.signed_xml.tag, "Doc")
        self.assertEqual(key_info.signed_xml.tag, ds_tag("KeyInfo"))
        self.assertEqual(len(props.signature_timestamps), 1)

    def test_timestamp_verification_is_opt_in(self):
        plain = self._sign(timestamp_settings=None)
        self.assertIsNone(plain.find(".//xades:SignatureTimeStamp", namespaces))
        with self.assertRaises(InvalidInput):
            self._verify(plain)
        for signed in (plain, self._sign()):
            _, props, _ = XAdESVerifier().verify(signed, x509_cert=self.cert)
            self.assertEqual(props.signature_timestamps, ())

    def test_timestamp_binds_the_signature_value_element(self):
        signed = self._sign()
        # The Id changes the timestamp input without changing the signature bytes.
        signed.find(".//ds:SignatureValue", namespaces).set("Id", "new-id")
        XAdESVerifier().verify(signed, x509_cert=self.cert)
        with self.assertRaises(InvalidSignature):
            self._verify(signed)

    def test_timestamp_configuration_requires_verifier(self):
        signed = self._sign()
        for option in ({"timestamp_verification_time": "gen_time"}, {"allow_legacy_signing_certificate": True}):
            with self.subTest(option=option):
                with self.assertRaisesRegex(InvalidInput, "timestamp_verifier"):
                    self._verify(signed, timestamp_verifier=None, expect_config=XAdESSignatureConfiguration(**option))
                with self.assertRaisesRegex(InvalidInput, "XAdESSignatureConfiguration"):
                    self._verify(signed, **option)

    def test_timestamp_verification_time(self):
        signed = self._sign()
        issued = self._verify(signed)[1].signature_timestamps[0].gen_time
        for instant in (issued, "gen_time"):
            with self.subTest(instant=instant):
                config = XAdESSignatureConfiguration(timestamp_verification_time=instant)
                verifier = Mock(wraps=self.tsa.verifier)
                _, props, _ = self._verify(signed, expect_config=config, timestamp_verifier=verifier)
                self.assertEqual(props.signature_timestamps[0].gen_time, issued)
                self.assertEqual(verifier.verify.call_args.kwargs["verification_time"], instant)
        with self.assertRaises(InvalidSignature):
            self._verify(
                signed, expect_config=replace(config, timestamp_verification_time=issued - timedelta(seconds=1))
            )
        with self.assertRaisesRegex(InvalidInput, "timezone-aware"):
            self._verify(signed, expect_config=replace(config, timestamp_verification_time=issued.replace(tzinfo=None)))
        with self.assertRaises(InvalidCertificate):
            self._verify(signed, expect_config=replace(config, verification_time=example_cert_verification_time))

    def test_timestamp_must_belong_to_the_signed_properties_container(self):
        signed = self._sign()
        props = signed.find(".//xades:QualifyingProperties", namespaces)
        extra = etree.SubElement(props.getparent(), xades_tag("QualifyingProperties"), Target=props.get("Target"))
        extra.append(props.find(xades_tag("UnsignedProperties")))
        with self.assertRaisesRegex(InvalidInput, "QualifyingProperties"):
            self._verify(signed, validate_schema=False)

    def test_legacy_unsigned_properties_rejected_only_for_baseline_t(self):
        xades_c_doc = etree.parse(str(Path(__file__).parent / "xades" / "document.signed.c.xml"))
        refs = xades_c_doc.find(".//xades:CompleteCertificateRefs", namespaces)
        stamp = xades_c_doc.find(".//xades:SignatureTimeStamp", namespaces)
        for name, source in (
            ("CompleteCertificateRefs", refs),
            ("AttributeCertificateRefs", refs),
            ("SigAndRefsTimeStamp", stamp),
            ("RefsOnlyTimeStamp", stamp),
            ("ArchiveTimeStamp", stamp),
        ):
            with self.subTest(name=name):
                signed = self._sign()
                prop = deepcopy(source)
                prop.tag = xades_tag(name)
                signed.find(".//xades:UnsignedSignatureProperties", namespaces).append(prop)
                XAdESVerifier().verify(signed, x509_cert=self.cert)
                with self.assertRaisesRegex(InvalidInput, name):
                    self._verify(signed)

    def test_timestamp_allows_newer_unsigned_properties(self):
        signed = self._sign()
        props = signed.find(".//xades:UnsignedSignatureProperties", namespaces)
        extended = etree.parse(str(Path(__file__).parent / "xades" / "xades-x-level-v2.xml"))
        for name in (
            "xades141:CompleteCertificateRefsV2",
            "xades:CompleteRevocationRefs",
            "xades141:SigAndRefsTimeStampV2",
        ):
            props.append(extended.find(f".//{name}", namespaces))
        archive = deepcopy(props.find(xades_tag("SignatureTimeStamp")))
        archive.tag = f"{{{namespaces.xades141}}}ArchiveTimeStamp"
        props.append(archive)
        self.assertEqual(len(self._verify(signed)[1].signature_timestamps), 1)

    def test_all_timestamps_must_match(self):
        signed = self._sign()
        first = signed.find(".//xades:SignatureTimeStamp", namespaces)
        second = deepcopy(first)
        first.addnext(second)
        token = second.find(xades_tag("EncapsulatedTimeStamp"))
        settings = replace(self.tsa.signing_settings, policy="1.2.3.5")
        stamp = partial(tsp_client.TSPSigner().sign, signing_settings=settings)
        token.text = b64encode(stamp(self._timestamp_input(signed)))
        timestamps = self._verify(signed)[1].signature_timestamps
        self.assertEqual(len(timestamps), 2)
        self.assertEqual(timestamps[1].policy, settings.policy)
        token.text = b64encode(stamp(b"another signature"))
        with self.assertRaises(InvalidSignature):
            self._verify(signed)

    def test_malformed_and_tampered_timestamp(self):
        signed = self._sign()
        node = signed.find(".//xades:EncapsulatedTimeStamp", namespaces)
        token = b64decode(node.text)
        tampered = token[:-1] + bytes([token[-1] ^ 1])
        for data in (b"bad DER", token + token, tampered):
            with self.subTest(length=len(data)):
                node.text = b64encode(data)
                with self.assertRaises(InvalidSignature):
                    self._verify(signed)
        node.text = "not-base64!"
        with self.assertRaises(InvalidSignature):
            self._verify(signed, validate_schema=False)
        node.text = b64encode(token)
        node.addnext(deepcopy(node))
        with self.assertRaises(InvalidInput):
            self._verify(signed, validate_schema=False)

    def test_untrusted_tsa(self):
        signed = self._sign()
        with self.assertRaises(InvalidSignature):
            self._verify(signed, timestamp_verifier=MockTSA().verifier)

    def test_timestamp_digest_must_be_allowed(self):
        config = XAdESSignatureConfiguration(digest_algorithms=frozenset({DigestAlgorithm.SHA256}))
        with self.assertRaisesRegex(InvalidInput, "SHA512 forbidden"):
            self._verify(self._sign(), expect_config=config)

    def test_timestamp_settings(self):
        settings = replace(
            self.tsa.signing_settings, policy="1.2.3.5", digest_algorithm=tsp_client.DigestAlgorithm.SHA256
        )
        signed = self._sign(timestamp_settings=settings)
        (timestamp,) = self._verify(signed)[1].signature_timestamps
        self.assertEqual(timestamp.policy, settings.policy)
        self.assertEqual(timestamp.digest_algorithm, settings.digest_algorithm)

    def _add_timestamp(self, signed):
        # Give signatures that fail the signer's B-T checks a valid timestamp for verification tests.
        unsigned = self._sign().find(".//xades:UnsignedProperties", namespaces)
        signed.find(".//xades:QualifyingProperties", namespaces).append(unsigned)
        token = tsp_client.TSPSigner().sign(self._timestamp_input(signed), signing_settings=self.tsa.signing_settings)
        unsigned.find(".//xades:EncapsulatedTimeStamp", namespaces).text = b64encode(token)

    def test_timestamp_after_signer_expiry(self):
        expired = _test_certificate(self.key, now=example_cert_verification_time)
        signer = self._signer(timestamp_settings=None)
        signed = signer.sign(etree.Element("Doc"), key=self.key, cert=[expired])
        self._add_timestamp(signed)
        # The certificate was valid at the configured verification time, but had expired by the TSA's time.
        with self.assertRaisesRegex(InvalidCertificate, "timestamp"):
            self._verify(signed, x509_cert=expired, expect_config=xades_example_cert)

    def test_timestamp_with_legacy_signing_certificate(self):
        signer = self._signer(
            timestamp_settings=None, legacy_signing_certificate_digest_algorithm=DigestAlgorithm.SHA256
        )
        signed = signer.sign(etree.Element("Doc"), key=self.key, cert=[self.cert])
        config = XAdESSignatureConfiguration(
            allow_legacy_signing_certificate=True, timestamp_verification_time="gen_time"
        )
        with self.assertRaisesRegex(InvalidInput, "UnsignedProperties"):
            self._verify(signed, expect_config=config)
        self._add_timestamp(signed)
        with self.assertRaisesRegex(InvalidInput, "SigningCertificateV2"):
            self._verify(signed)
        _, props, _ = self._verify(signed, expect_config=config)
        self.assertEqual(len(props.signature_timestamps), 1)
        self.assertIsNotNone(props.signed_properties.find(xades_tag("SigningCertificate")))
        with self.assertRaises(InvalidSignature):
            self._verify(signed, expect_config=config, timestamp_verifier=MockTSA().verifier)
        signed.find(".//ds:SignatureValue", namespaces).set("Id", "changed")
        with self.assertRaises(InvalidSignature):
            self._verify(signed, expect_config=config)

    def test_legacy_certificate_does_not_allow_other_legacy_properties(self):
        signer = self._signer(
            timestamp_settings=None,
            claimed_roles=["signer"],
            legacy_signing_certificate_digest_algorithm=DigestAlgorithm.SHA256,
        )
        signed = signer.sign(etree.Element("Doc"), key=self.key, cert=[self.cert])
        self._add_timestamp(signed)
        with self.assertRaisesRegex(InvalidInput, "SignerRole"):
            self._verify(signed, expect_config=XAdESSignatureConfiguration(allow_legacy_signing_certificate=True))

    def test_signer_rejects_duplicate_signing_certificate(self):
        with self.assertRaisesRegex(InvalidInput, "Duplicate signing certificate"):
            self._signer().sign(etree.Element("Doc"), key=self.key, cert=[self.cert, self.cert])

    def test_verifier_rejects_duplicate_signing_certificate_with_different_digest(self):
        def repeat_certificate(props, **kwargs):
            certs = props.find(xades_tag("SigningCertificateV2"))
            duplicate = deepcopy(certs[0])
            digest = duplicate.find(xades_tag("CertDigest"))
            digest.find(ds_tag("DigestMethod")).set("Algorithm", DigestAlgorithm.SHA512.value)
            digest.find(ds_tag("DigestValue")).text = b64encode(self.cert.fingerprint(hashes.SHA512()))
            certs.append(duplicate)

        signer = self._signer(timestamp_settings=None)
        signer.signed_signature_properties_annotators.append(repeat_certificate)
        signed = signer.sign(etree.Element("Doc"), key=self.key, cert=[self.cert])
        self._add_timestamp(signed)
        XAdESVerifier().verify(signed, x509_cert=self.cert)
        with self.assertRaisesRegex(InvalidInput, "Duplicate signing certificate"):
            self._verify(signed)

    def test_timestamp_with_certificate_chain(self):
        ca_key = ec.generate_private_key(ec.SECP256R1())
        ca = _test_certificate(ca_key, common_name="Test CA", ca=True)
        cert = _test_certificate(self.key, issuer=(ca.subject, ca_key))
        signed = self._signer().sign(etree.Element("Doc"), key=self.key, cert=[cert, ca])
        self.assertEqual(len(self._verify(signed, x509_cert=cert)[1].signature_timestamps), 1)

        signed = self._signer().sign(
            etree.Element("Doc"), key=self.key, cert=[cert, ca], key_info=_xades_key_info(cert)
        )
        verified = self._verify(signed, x509_cert=cert, additional_certificates=[ca])
        self.assertEqual(len(verified[1].signature_timestamps), 1)

    def test_timestamp_uses_verified_certificate_after_key_reuse(self):
        ca_key = ec.generate_private_key(ec.SECP256R1())
        ca = _test_certificate(ca_key, "Test CA", ca=True)
        issuer = ca.subject, ca_key
        current = _test_certificate(self.key, issuer=issuer)
        renewal = _test_certificate(self.key, issuer=issuer, now=datetime.now(timezone.utc) + timedelta(days=2))
        # The first certificate has the same public key but is not yet valid.
        signed = self._signer().sign(
            etree.Element("Doc"), key=self.key, cert=[current], key_info=_xades_key_info(renewal, current)
        )
        with tempfile.TemporaryDirectory() as temp_dir:
            ca_path = Path(temp_dir) / "ca.pem"
            ca_path.write_bytes(ca.public_bytes(serialization.Encoding.PEM))
            results = XAdESVerifier().verify(signed, ca_pem_file=str(ca_path), timestamp_verifier=self.tsa.verifier)
        self.assertEqual(results[1].signing_certificate, current)
        self.assertEqual(len(results[1].signature_timestamps), 1)
        for result in results:
            self.assertIs(result.signing_certificate, results[1].signing_certificate)

    def test_invalid_mime_type_in_timestamped_signature(self):
        for mime_type in ("invalid", "text/", "/xml", "text/plain/extra", "text/xml; charset", "text/*", "téxt/xml"):
            with self.subTest(mime_type=mime_type):
                fmt = XAdESDataObjectFormat(MimeType=mime_type)
                with self.assertRaisesRegex(InvalidInput, "MimeType"):
                    self._sign(data_object_format=fmt)
                signed = self._sign(timestamp_settings=None, data_object_format=fmt)
                self._add_timestamp(signed)
                XAdESVerifier().verify(signed, x509_cert=self.cert)
                with self.assertRaisesRegex(InvalidInput, "MimeType"):
                    self._verify(signed)

    def test_timestamp_preserves_mime_type_parameters(self):
        mime_type = 'Application/atom+xml; charset="UTF-8"'
        signed = self._sign(data_object_format=XAdESDataObjectFormat(MimeType=mime_type))
        props = self._verify(signed)[1].signed_xml
        self.assertEqual(props.findtext(".//xades:DataObjectFormat/xades:MimeType", namespaces=namespaces), mime_type)

    def test_reject_before_requesting_timestamp(self):
        post = Mock(side_effect=AssertionError("Unexpected timestamp request"))
        settings = replace(self.tsa.signing_settings, transport=post)
        expired = _test_certificate(self.key, now=example_cert_verification_time)
        callback = Mock(side_effect=AssertionError("Unexpected signing request"))
        external = ExternalSigningKey(public_key=self.key.public_key(), signer=callback)
        with self.assertRaises(InvalidCertificate):
            self._signer(timestamp_settings=settings).sign(etree.Element("Doc"), key=external, cert=[expired])
        callback.assert_not_called()
        legacy_signer = self._signer(
            timestamp_settings=settings, legacy_signing_certificate_digest_algorithm=DigestAlgorithm.SHA256
        )
        with self.assertRaises(InvalidInput):
            legacy_signer.sign(etree.Element("Doc"), key=self.key, cert=[self.cert])
        missing_time = self._signer(timestamp_settings=settings)
        missing_time.signed_signature_properties_annotators.remove(missing_time.add_signing_time)
        with self.assertRaisesRegex(InvalidInput, "SigningTime"):
            missing_time.sign(etree.Element("Doc"), key=self.key, cert=[self.cert])
        with self.assertRaisesRegex(InvalidInput, "MimeType"):
            self._sign(timestamp_settings=settings, data_object_format=XAdESDataObjectFormat(MimeType=""))
        post.assert_not_called()


class TestXAdESInterop(unittest.TestCase):
    _fixtures = Path(__file__).parent / "xades" / "interop"
    _xml_sec_fingerprint = "b77e6878076e42aeb916698199f27f2123c2561bced05f43ca1887405c30813d"
    _bsi_fingerprint = "c9152159e3b6bc39a2263a24c840a72615747018b86787fe847b988b5de92321"

    def _fixture(self, path, fingerprint):
        data = (self._fixtures / path).read_bytes()
        root = etree.fromstring(data, etree.XMLParser(resolve_entities=False, no_network=True))
        cert_text = root.find(".//ds:KeyInfo/ds:X509Data/ds:X509Certificate", namespaces).text
        cert = x509.load_der_x509_certificate(b64decode(cert_text))
        self.assertEqual(cert.fingerprint(hashes.SHA256()).hex(), fingerprint)
        config = XAdESSignatureConfiguration(
            expect_references=2,
            verification_time=get_cert_midpoint_verification_time(cert_text),
        )
        return data, cert, config

    def _verify(self, path, fingerprint, *, documents=None, policy=None):
        data, cert, config = self._fixture(path, fingerprint)
        payload, properties = XAdESVerifier().verify(
            data,
            x509_cert=cert,
            expect_config=config,
            expect_signature_policy=policy,
            uri_resolver=documents.get if documents else None,
        )
        self.assertIsInstance(properties, XAdESVerifyResult)
        self.assertEqual(properties.signed_xml.tag, f"{{{namespaces.xades}}}SignedProperties")
        return payload, properties.signed_properties

    def test_dss_detached_baseline_t(self):
        # DSS 6.5.2 and a Bouncy Castle 1.87 test TSA. The timestamp uses inclusive Canonical XML 1.0.
        data, cert, config = self._fixture(
            "dss/detached-b-t.xml", "1c095f1302953482920c0bbb3e514b862cff7652b7f0c85537f9a394d779fd9a"
        )
        files = {"message.txt": b"SignXML XAdES B-T interop"}
        payload, properties = XAdESVerifier().verify(
            data,
            x509_cert=cert,
            expect_config=config,
            uri_resolver=files.get,
            timestamp_verifier=tsp_client.TSPVerifier(ca_pem_file=str(self._fixtures / "dss/ca.pem")),
        )
        self.assertEqual(payload.signed_data, files["message.txt"])
        (timestamp,) = properties.signature_timestamps
        self.assertEqual(timestamp.gen_time, datetime(2025, 1, 2, 3, 4, 5, tzinfo=timezone.utc))

    def test_xpath_signature_exclusions(self):
        # Fedict/fts-sign-validation@fb82d33640d87cb2a190f7599b7d2dbdf0ebd529, test_suite/data/signed_documents/ (MIT)
        fedict_fingerprint = "dbc79be862d2af2f55825f86baf0ae5a027f93d04c4efb4888e2690b81df2515"
        # structured-world/xml-sec@63e2ff6c69f1db0252056edb031307c9a2734c2e, interop/xades/fixtures/ (Apache-2.0)
        for path, fingerprint, field, expected in (
            ("fedict/Signed_ok.xml", fedict_fingerprint, "mesg", "Hello World"),
            ("xml-sec/filter2-subtract.xml", self._xml_sec_fingerprint, "Box/Data", "Synthetic invoice 123"),
        ):
            with self.subTest(path=path):
                data, cert, config = self._fixture(path, fingerprint)
                verifier = XAdESVerifier()
                with self.assertRaisesRegex(InvalidInput, "Unsupported transform algorithm"):
                    verifier.verify(data, x509_cert=cert, expect_config=config)

                config = replace(config, allow_xpath_signature_exclusion=True)
                payload, properties = verifier.verify(data, x509_cert=cert, expect_config=config)
                self.assertIsInstance(properties, XAdESVerifyResult)
                self.assertEqual(payload.signed_xml.findtext(field), expected)
                self.assertIsNone(payload.signed_xml.find(".//ds:Signature", namespaces))

                with self.assertRaises(InvalidDigest):
                    verifier.verify(
                        data.replace(expected.encode(), b"changed", 1), x509_cert=cert, expect_config=config
                    )

    def test_bsi_rsa_pss(self):
        verify = partial(self._verify, fingerprint=self._bsi_fingerprint)
        documents = {"XML_DATA.xml": (self._fixtures / "bsi/XML_DATA.xml").read_bytes()}
        payload, properties = verify("bsi/002-test-document-XADES-detached.xml", documents=documents)
        self.assertEqual(payload.signed_data, documents["XML_DATA.xml"])
        self.assertEqual(len(properties.findall("xades:SigningCertificateV2/xades:Cert", namespaces)), 3)
        with self.assertRaisesRegex(InvalidSignature, "Signature verification failed"):
            verify("bsi/002-test-document-XADES-detached-NOK.xml", documents=documents)

        payload, _ = verify("bsi/document-XADES-enveloping.xml")
        self.assertEqual(payload.signed_xml.tag, ds_tag("Object"))
        self.assertEqual(payload.signed_xml.get("Id"), "obj-1")
        with self.assertRaisesRegex(InvalidDigest, "reference 0"):
            verify("bsi/document-XADES-enveloping-NOK.xml")

    def test_xml_sec_certificate_digest(self):
        payload, _ = self._verify("xml-sec/enveloped.xml", self._xml_sec_fingerprint)
        self.assertEqual(payload.signed_xml.findtext("Data"), "Enveloped baseline payload")
        with self.assertRaisesRegex(InvalidDigest, "certificate digest"):
            self._verify("xml-sec/certificate-digest-mismatch.xml", self._xml_sec_fingerprint)

    def test_xades_unsigned_properties_schema(self):
        root = etree.fromstring((self._fixtures / "xml-sec/enveloped.xml").read_bytes())
        signature = root.find("ds:Signature", namespaces)
        properties = signature.find("ds:Object/xades:QualifyingProperties", namespaces)
        unsigned = etree.fromstring(
            f"""<UnsignedProperties xmlns="{namespaces.xades}" xmlns:v="{namespaces.xades141}" xmlns:ds="{namespaces.ds}">
                <UnsignedSignatureProperties>
                    <v:AnyValidationData><CertificateValues/></v:AnyValidationData>
                    <v:RenewedDigestsV2>
                        <ds:CanonicalizationMethod Algorithm="{CanonicalizationMethod.CANONICAL_XML_1_1.value}"/>
                        <ds:DigestMethod Algorithm="{DigestAlgorithm.SHA256.value}"/>
                        <v:RecomputedDigestValue>
                            <v:NewSDODigestValue>AQ==</v:NewSDODigestValue>
                            <v:OriginalRefDigest>Ag==</v:OriginalRefDigest>
                        </v:RecomputedDigestValue>
                    </v:RenewedDigestsV2>
                </UnsignedSignatureProperties>
            </UnsignedProperties>"""
        )
        properties.append(unsigned)
        verifier = XAdESVerifier()
        verifier.validate_schema(signature)
        for tag in ("AnyValidationData", "RenewedDigestsV2"):
            with self.subTest(tag=tag):
                node = unsigned.find(f".//xades141:{tag}", namespaces)
                invalid = etree.SubElement(node, f"{{{namespaces.xades141}}}Unknown")
                with self.assertRaises(etree.DocumentInvalid):
                    verifier.validate_schema(signature)
                node.remove(invalid)

    def test_xml_sec_wrong_target(self):
        with self.assertRaisesRegex(InvalidInput, "QualifyingProperties Target"):
            self._verify("xml-sec/wrong-target.xml", self._xml_sec_fingerprint)

    def test_xml_sec_missing_signed_properties_type(self):
        with self.assertRaisesRegex(InvalidInput, "SignedProperties reference Type"):
            self._verify("xml-sec/untyped-signed-properties.xml", self._xml_sec_fingerprint)

    def test_xroad_detached_policy(self):
        message = (self._fixtures / "xroad/message-0.xml").read_bytes()
        verify = partial(
            self._verify,
            fingerprint="abcf43a3d46f4db4a0bad9c8b329d1d18b15b0a024d08c9980506b856323c6ff",
            documents={"/message.xml": message},
        )
        policy = XAdESSignaturePolicy(
            Identifier="urn:oid:1.3.6.1.4.1.3516.16.2",
            Description="Profile for High Performance Digital Signatures (version 1.2)",
            DigestMethod=DigestAlgorithm.SHA512,
            DigestValue="BuO0EDNfkxSVlUbxCzmQPzX1AUF1/xx9ytWHk3/6SAOePxQiniEfDYk+90QeYb3lWpV3Izhuz9fKaYyE+lTcXw==",
        )
        for path, expected in (("sign-0.xml", policy), ("sign-0-old-format.xml", None)):
            with self.subTest(path=path):
                payload, props = verify("xroad/" + path, policy=expected)
                self.assertEqual(payload.signed_data, message)
                self.assertIsNotNone(props.find("xades:SigningCertificate", namespaces))
        with self.assertRaisesRegex(InvalidSignature, "Signature verification failed"):
            verify("xroad/sign-0-invalid-signature-value.xml", policy=policy)

    def test_seclay_enveloped_ecdsa(self):
        payload, props = self._verify(
            "seclay/expected_signed_result.xml", "2c747a9a468f4c4a6713c54a4459c70ca22eb41fd9f992e698c1b1411bed2851"
        )
        self.assertEqual(payload.signed_xml.tag, "{urn:oasis:names:tc:SAML:2.0:metadata}EntityDescriptor")
        self.assertIsNotNone(props.find("xades:SignaturePolicyIdentifier/xades:SignaturePolicyImplied", namespaces))


class TestXAdESXPath(unittest.TestCase, LoadExampleKeys):
    _xpath = "http://www.w3.org/TR/1999/REC-xpath-19991116"
    _filter2 = "http://www.w3.org/2002/06/xmldsig-filter2"
    _fixtures = Path(__file__).parent / "xades"

    def _fixture(self, name):
        if name == "TEST_S1a_C1a_InTL_VALID.xml":
            path = self._fixtures / name
            fingerprint = "a390d4d4774879ef567eb55875997a036ef3819e1ab515d3baaea29d62425d67"
            count = 3
        else:
            # Generated for SignXML with XMLSec. Both signatures cover the text after each signature.
            path = self._fixtures / "interop/xpath" / name
            fingerprint = "1c57255040b6cf78d3b5acd529381c57eca6a5e81d52192e0f0617232506e785"
            count = 2
        data = path.read_bytes()
        cert_text = etree.fromstring(data).findtext(".//ds:X509Certificate", namespaces=namespaces)
        cert = x509.load_der_x509_certificate(b64decode(cert_text))
        self.assertEqual(cert.fingerprint(hashes.SHA256()).hex(), fingerprint)
        config = XAdESSignatureConfiguration(
            expect_references=count, verification_time=get_cert_midpoint_verification_time(cert_text)
        )
        return data, cert, config

    def test_signature_exclusions(self):
        for name in ("TEST_S1a_C1a_InTL_VALID.xml", "enveloped.xml", "subtract.xml"):
            with self.subTest(fixture=name):
                data, cert, config = self._fixture(name)
                opted_in = replace(config, allow_xpath_signature_exclusion=True)
                verifier = XAdESVerifier()
                results = verifier.verify(data, x509_cert=cert, expect_config=opted_in)
                self.assertIsInstance(results[1], XAdESVerifyResult)
                if config.expect_references == 3:
                    self.assertEqual(results[0].signed_data, b"<Data><DataToSign>PLEASE SIGN ME!!!</DataToSign></Data>")
                else:
                    self.assertEqual(results[0].signed_data, b"<Report>First and last<Amount>120</Amount></Report>")
                    with self.assertRaises(InvalidDigest):
                        verifier.verify(data.replace(b"and ", b"or ", 1), x509_cert=cert, expect_config=opted_in)
                self.assertIsNone(results[0].signed_xml.find(".//ds:Signature", namespaces))
                with self.assertRaisesRegex(InvalidInput, "Unsupported transform"):
                    verifier.verify(data, x509_cert=cert, expect_config=config)
                with self.assertRaisesRegex(InvalidInput, "Unsupported transform"):
                    XMLVerifier().verify(data, x509_cert=cert, expect_config=opted_in)

    def test_xpath_namespace_binding(self):
        data, cert, config = self._fixture("TEST_S1a_C1a_InTL_VALID.xml")
        # Exclusive C14N omits this declaration, so the signature value still verifies.
        data = data.replace(b'xmlns:dsig="http://www.w3.org/2000/09/xmldsig#"', b'xmlns:dsig="urn:other"', 1)
        with self.assertRaisesRegex(InvalidInput, "XPath namespace"):
            XAdESVerifier().verify(
                data, x509_cert=cert, expect_config=replace(config, allow_xpath_signature_exclusion=True)
            )

    def _sign_with_transform(self, algorithm, expression, operation=None, *, c14n=True, change=None):
        # Sign the modified SignedInfo so verification reaches the transform checks.
        def annotate(sig_root, signing_settings):
            refs = sig_root.findall("ds:SignedInfo/ds:Reference", namespaces)
            transforms = refs[0].find(ds_tag("Transforms"))
            transforms[0].set("Algorithm", algorithm)
            tag = f"{{{self._filter2}}}XPath" if algorithm == self._filter2 else ds_tag("XPath")
            node = etree.SubElement(transforms[0], tag, nsmap={"dsig": namespaces.ds})
            node.text = expression
            if operation:
                node.set("Filter", operation)
            if not c14n:
                transforms.remove(transforms[1])
            if change:
                change(refs, transforms, node)

        cert, key = self.load_example_keys()
        signer = XAdESSigner(c14n_algorithm=CanonicalizationMethod.EXCLUSIVE_XML_CANONICALIZATION_1_0)
        signer.signature_annotators.append(annotate)
        signed = signer.sign(etree.fromstring(b'<Doc><Item Id="part"/></Doc>'), key=key, cert=cert)
        return partial(
            XAdESVerifier().verify,
            signed,
            x509_cert=cert,
            expect_config=replace(xades_example_cert, allow_xpath_signature_exclusion=True),
        )

    def test_literal_exclusions(self):
        for algorithm, expression, operation in (
            (self._xpath, "not(ancestor-or-self::ds:Signature)", None),
            (self._xpath, "not(ancestor-or-self::dsig:Signature)", None),
            (self._filter2, "/descendant::ds:Signature", "subtract"),
            (self._filter2, "//ds:Signature", "subtract"),
        ):
            for c14n in (True, False):
                with self.subTest(expression=expression, c14n=c14n):
                    verify = self._sign_with_transform(algorithm, expression, operation, c14n=c14n)
                    self.assertEqual(verify()[0].signed_data, b'<Doc><Item Id="part"></Item></Doc>')

    def test_reject_other_expressions(self):
        for algorithm, expression, operation in (
            (self._xpath, "true()", None),
            (self._xpath, 'document("file:///outside.xml")', None),
            (self._xpath, "not(ancestor-or-self::ds:Amount)", None),
            (self._xpath, "not(ancestor-or-self::ds:Signature) ", None),
            (self._xpath, "not(//ancestor-or-self::ds:Signature)", None),
            (self._xpath, "//ds:Signature", None),
            (self._filter2, "/descendant::dsig:Signature", "subtract"),
            (self._filter2, "//dsig:Signature", "subtract"),
            (self._filter2, "//ds:Signature", "union"),
            (self._filter2, "//ds:Signature", "intersect"),
            (self._filter2, "//ds:Signature", None),
            (self._filter2, "//ds:Amount", "subtract"),
        ):
            with self.subTest(expression=expression, operation=operation):
                verify = self._sign_with_transform(algorithm, expression, operation)
                with self.assertRaises(InvalidInput):
                    verify(validate_schema=False)

    def test_xpath_scope(self):
        for change in (
            lambda refs, ts, node: etree.SubElement(node, "Other"),
            lambda refs, ts, node: node.set("Filter", "subtract"),
            lambda refs, ts, node: ts[0].set("Algorithm", self._filter2),
            lambda refs, ts, node: ts.append(etree.fromstring(etree.tostring(ts[0]))),
            lambda refs, ts, node: refs[0].set("URI", "#part"),
            lambda refs, ts, node: refs[0].set("URI", "https://example.invalid/data"),
            lambda refs, ts, node: refs[1].set("URI", "file:///outside.xml"),
            lambda refs, ts, node: refs[1].set("URI", ""),
        ):
            with self.subTest(change=change):
                verify = self._sign_with_transform(self._xpath, "not(ancestor-or-self::ds:Signature)", change=change)
                resolver = Mock(side_effect=AssertionError("External access"))
                with self.assertRaises(InvalidInput):
                    verify(uri_resolver=resolver, validate_schema=False)
                resolver.assert_not_called()


if __name__ == "__main__":
    unittest.main()
