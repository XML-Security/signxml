# XAdES interoperability examples

Run `python test/test.py TestXAdESInterop` offline. The tests pin the signing
certificates and use a verification time within each certificate's validity period.
The XML files retain their original bytes, including line endings.

* [BSI TR-ESOR C.2 testbed](https://github.com/de-bund-bsi-tr-esor/TR-ESOR-C.2-Testbed/tree/ce72cd2da46e57c20f4e49584ed4e7ab60fddda2/TESTDATA)
  (Apache-2.0). `bsi/` contains detached and enveloping RSA-PSS signatures,
  two invalid signatures and the detached payload.
* [structured-world xml-sec](https://github.com/structured-world/xml-sec/tree/63e2ff6c69f1db0252056edb031307c9a2734c2e/interop/xades/fixtures/baseline)
  (Apache-2.0). `xml-sec/` covers the certificate digest, the qualifying
  properties target and the signed properties reference type.
* [X-Road](https://github.com/nordic-institute/X-Road/tree/5a1e0fb7b05ab4a999edb5dd19cbaf2a84591327/src/common/common-test/src/test/signatures)
  (MIT). `xroad/` contains two signatures over a SOAP message and an
  [invalid signature](https://github.com/nordic-institute/X-Road/blob/5a1e0fb7b05ab4a999edb5dd19cbaf2a84591327/src/lib/globalconf-impl/src/test/signatures/sign-0-invalid-signature-value.xml).
* [Identinetics SecLay](https://github.com/identinetics/seclay_xmlsig_proxy/tree/2af8de9cbcf965d716080c0e0cdf42b991b15a09/tests/testdata)
  (MIT). `seclay/` contains SAML metadata signed with ECDSA.

## MIT notice for X-Road

The MIT License

Copyright (c) 2019- Nordic Institute for Interoperability Solutions (NIIS)
Copyright (c) 2018 Estonian Information System Authority (RIA),
Nordic Institute for Interoperability Solutions (NIIS), Population Register Centre (VRK)
Copyright (c) 2015-2017 Estonian Information System Authority (RIA), Population Register Centre (VRK)

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
THE SOFTWARE.
