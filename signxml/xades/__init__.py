"""
`XAdES ("XML Advanced Electronic Signatures") <https://en.wikipedia.org/wiki/XAdES>`_ is a standard for attaching
metadata to XML Signature objects. This standard is endorsed by the European Union as the implementation for its
`eSignature <https://ec.europa.eu/digital-building-blocks/wikis/display/DIGITAL/eSignature+Overview>`_ regulations.
ETSI defines the XAdES formats in two parts.

* `ETSI EN 319 132-1 V1.3.1 (2024-07)
  <https://www.etsi.org/deliver/etsi_en/319100_319199/31913201/01.03.01_60/en_31913201v010301p.pdf>`_,
  "Part 1: Building blocks and XAdES baseline signatures"
* `ETSI EN 319 132-2 V1.1.1 (2016-04)
  <https://www.etsi.org/deliver/etsi_en/319100_319199/31913202/01.01.01_60/en_31913202v010101p.pdf>`_,
  "Part 2: Extended XAdES signatures"

XAdES metadata is attached to the XML Signature object as sub-elements under the ``ds:Signature/ds:Object`` path. The
elements required by each XAdES level are summarized in clause 6.3 of Part 1.

Clause 6.2.1 of Part 1 recommends the cryptographic suites in
`ETSI TS 119 312 V2.1.1, Table A.2
<https://www.etsi.org/deliver/etsi_ts/119300_119399/119312/02.01.01_60/ts_119312v020101p.pdf#page=28>`_.
SignXML supports RSA PKCS#1 v1.5, RSA-PSS with fixed MGF1 parameters, ECDSA, Ed25519, Ed448 [#eddsa]_
and ML-DSA with X.509 certificates. DSA is supported only for verification.
ML-DSA certificates require a compatible backend and
``cryptography`` 49 or later. SignXML does not yet support the required SLH-DSA verification
or the recommended legacy EC-SDSA-opt verification.

In SignXML, use :class:`signxml.xades.XAdESSigner` and :class:`signxml.xades.XAdESVerifier` to sign and verify XAdES
signatures, respectively. See `XAdES Signatures <#xades-signatures>`_ for examples.

XAdES B-T signature timestamps
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

**Signing with a timestamp**

When you pass ``timestamp_settings`` to ``XAdESSigner``, each call to ``sign()`` requests an RFC 3161
timestamp from the configured time-stamp authority (TSA) after computing the signature.
`tsp-client <https://pyauth.github.io/tsp-client/>`_ sends the digest of the canonicalized
``ds:SignatureValue`` element and verifies the response before SignXML embeds the token.
The document stays local. Without ``timestamp_settings``, ``sign()`` makes no request to a TSA.

.. code-block:: python

    import tsp_client
    from signxml.xades import XAdESSigner

    tsa_verifier = tsp_client.TSPVerifier(ca_pem_file=tsa_roots)
    settings = tsp_client.SigningSettings(tsp_server=tsa_url, verifier=tsa_verifier)
    signed = XAdESSigner(timestamp_settings=settings).sign(root, key=key, cert=cert)

**Verifying timestamps offline**

With ``timestamp_verifier``, ``XAdESVerifier.verify()`` checks each embedded signature timestamp
against the trusted TSA certificates in ``tsa_roots`` and fails if none are present.
``verify()`` makes no network requests to the TSA. Without ``timestamp_verifier``, it ignores timestamps.

.. code-block:: python

    import tsp_client
    from signxml.xades import XAdESVerifier, XAdESVerifyResult

    tsa_verifier = tsp_client.TSPVerifier(ca_pem_file=tsa_roots)
    results = XAdESVerifier().verify(signed, x509_cert=trusted_cert, timestamp_verifier=tsa_verifier)
    properties = next(result for result in results if isinstance(result, XAdESVerifyResult))
    for timestamp in properties.signature_timestamps:
        print(timestamp.gen_time)

**Verifying older signatures**

Set ``verification_time`` for the document signer and ``timestamp_verification_time`` for the TSA.
Each defaults to the current time. Supply a timezone-aware datetime for a known validation time
on or after issuance. To validate each TSA chain at its token's authenticated generation time,
use ``"gen_time"``. SignXML never uses the signer's claimed **SigningTime** to establish trust.

.. code-block:: python

    from signxml.xades import XAdESSignatureConfiguration

    config = XAdESSignatureConfiguration(
        verification_time=signer_validation_time,
        timestamp_verification_time="gen_time",
    )
    results = XAdESVerifier().verify(
        signed, x509_cert=trusted_cert, timestamp_verifier=tsa_verifier, expect_config=config
    )

Choose trust anchors valid for the time being checked. A compromised TSA key can backdate tokens.
These checks do not establish historical revocation status.

For signatures that use **SigningCertificate** instead of **SigningCertificateV2**, set
``allow_legacy_signing_certificate=True`` on the same configuration. This verifies the timestamps
without claiming current B-T conformance. Signing still requires **SigningCertificateV2** for B-T.

.. [#eddsa] For Ed25519 and Ed448, :class:`signxml.SignatureMethod` uses the RFC 9231 URIs.
   To emit the shorter URIs in ETSI TS 119 312 V2.1.1, Table 16, pass
   ``http://www.w3.org/2021/04/xmldsig-more#ed25519`` or ``http://www.w3.org/2021/04/xmldsig-more#ed448``
   as ``signature_algorithm`` to :class:`signxml.xades.XAdESSigner`.
"""

from .xades import (
    XAdESDataObjectFormat,
    XAdESSignatureConfiguration,
    XAdESSignaturePolicy,
    XAdESSigner,
    XAdESVerifier,
    XAdESVerifyResult,
)
