# XAdES interoperability fixtures

These files are unmodified copies from the revisions below. Each directory
includes its upstream LICENSE. Run `python test/test.py TestXAdESInterop`
to check them offline. The tests pin the certificate fingerprints, use a
time inside each certificate's validity period and map detached URIs to
local data. They check the signatures without establishing public trust in
the test certificates.

* [BSI TR-ESOR C.2 testbed](https://github.com/de-bund-bsi-tr-esor/TR-ESOR-C.2-Testbed/tree/ce72cd2da46e57c20f4e49584ed4e7ab60fddda2/TESTDATA)
  (Apache-2.0). `bsi/` contains detached and enveloping RSA-PSS signatures,
  their negative cases and `XML_DATA.xml`. Preserve its BOM and CRLF.
* [EU Digital Signature Services](https://github.com/esig/dss/tree/9f3af8f2ca672b8948e0a3ee8687e53adf9f5c33/dss-xades/src/test/resources)
  (LGPL-2.1). `dss/` contains the two sample documents, detached signatures
  from `validation/dss2011` and a base64 transform with a multiline issuer
  from `validation/dss3758`.
* [Identinetics SecLay](https://github.com/identinetics/seclay_xmlsig_proxy/tree/2af8de9cbcf965d716080c0e0cdf42b991b15a09/tests/testdata)
  (MIT). `seclay/` contains ECDSA-signed SAML metadata with exclusive
  SignedInfo canonicalization and no explicit SignedProperties transform.
* [structured-world xml-sec](https://github.com/structured-world/xml-sec/tree/63e2ff6c69f1db0252056edb031307c9a2734c2e/interop/xades/fixtures/baseline)
  (Apache-2.0). The four `xml-sec/` signatures have valid XMLDSig signatures.
  Three violate XAdES requirements on the signing certificate digest, the
  qualifying properties target or the signed properties reference type.
* [NIIS X-Road](https://github.com/nordic-institute/X-Road/tree/5a1e0fb7b05ab4a999edb5dd19cbaf2a84591327/src/common/common-test/src/test/signatures)
  (MIT). `xroad/` contains two versions of an ASiC signature over a SOAP
  message and an
  [invalid signature value](https://github.com/nordic-institute/X-Road/blob/5a1e0fb7b05ab4a999edb5dd19cbaf2a84591327/src/lib/globalconf-impl/src/test/signatures/sign-0-invalid-signature-value.xml).
