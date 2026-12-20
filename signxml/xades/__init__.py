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
SignXML supports RSA PKCS#1 v1.5, RSA-PSS with fixed MGF1 parameters, DSA, ECDSA, Ed25519, Ed448 [#eddsa]_
and ML-DSA with X.509 certificates. ML-DSA certificates require a compatible backend and
``cryptography`` 49 or later. SignXML does not yet support the required SLH-DSA verification
or the recommended legacy EC-SDSA-opt verification.

In SignXML, use :class:`signxml.xades.XAdESSigner` and :class:`signxml.xades.XAdESVerifier` to sign and verify XAdES
signatures, respectively. See `XAdES Signatures <#xades-signatures>`_ for examples.

XAdES B-T signature timestamps
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Pass ``timestamp_settings`` to request an RFC 3161 timestamp from a time-stamp authority (TSA).
`tsp-client <https://pyauth.github.io/tsp-client/>`_ sends the digest of the canonicalized
``ds:SignatureValue`` element and verifies the response before SignXML embeds the token.
The signed document stays local.

.. code-block:: python

    import tsp_client
    from signxml.xades import XAdESSigner, XAdESVerifier, XAdESVerifyResult

    settings = tsp_client.SigningSettings(tsp_server=tsa_url)
    signed = XAdESSigner(timestamp_settings=settings).sign(root, key=key, cert=cert)

    results = XAdESVerifier().verify(
        signed, x509_cert=cert, timestamp_verifier=tsp_client.TSPVerifier(ca_pem_file=tsa_roots)
    )
    properties = next(result for result in results if isinstance(result, XAdESVerifyResult))
    for timestamp in properties.signature_timestamps:
        print(timestamp.tst_info["gen_time"])

The TSA attests that the signature existed by ``gen_time``. The signer supplies the separate
``SigningTime`` claim. Pass ``timestamp_verifier`` to require a timestamp and check every
``SignatureTimeStamp`` offline. Omitting it leaves unsigned timestamps unchecked and the result tuple empty.

During signing, tsp-client 1.0.0 uses its default CA bundle. If ``SigningSettings.policy`` is set,
SignXML checks the returned policy OID. Version 1.0.0 omits it from the request, so the TSA must
issue that policy by default. During verification, ``tsa_roots`` is the
path to a PEM file of trusted TSA roots, independent of the document signing certificate.
SignXML checks the signer's certificate validity period at each timestamp in addition to the usual document
verification checks. tsp-client checks the TSA chain at the current time. This does not check revocation
or establish long-term validity.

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
