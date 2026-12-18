"""Bundled XML Signature and Exclusive Canonicalization schemas.

Sizes and SHA-256 digests cover the files as stored in Git, including line endings.

``exc-c14n.xsd`` (1567 bytes)
    W3C Exclusive Canonicalization, corrected by erratum E02.
    https://www.w3.org/2009/08/exc-c14n.xsd

    SHA-256 ``1e79e344bd814251580ae5d6ded4b394de2d59f2601ad9a5e2c5429106de0f46``

``xmldsig-core-schema.xsd`` (10624 bytes)
    W3C XML Signature Core, Second Edition. SignXML added the marked ML-DSA import in
    `PR #309 <https://github.com/XML-Security/signxml/pull/309>`_.
    https://www.w3.org/TR/2008/REC-xmldsig-core-20080610/xmldsig-core-schema.xsd

    SHA-256 ``34f085ca8ade079a448cb550d40c4bab389d00afb9a2378a2819f2e4ef84059c``

``xmldsig-more-2026.xsd`` (601 bytes)
    SignXML reformatted the ``SignatureContext`` schema from Appendix E of the IETF draft
    and changed the comments and attribute order.
    https://www.ietf.org/archive/id/draft-eastlake-rfc9231bis-xmlsec-uris-11.html#appendix-E

    SHA-256 ``25c15997a29204307be61697a9efdc0e7413c796f178072b3a057d07ad64ea23``

``xmldsig1-schema.xsd`` (900 bytes)
    W3C XML Signature 1.1 schema driver. SignXML replaced both schema URLs with local filenames.
    https://www.w3.org/TR/2013/REC-xmldsig-core1-20130411/xmldsig1-schema.xsd

    SHA-256 ``9bea2b18a0209b0ef1bf3149a56baf7bf7afaf77d8a8a3a8d20e9aeab3fc3f6f``

``xmldsig11-schema.xsd`` (4664 bytes)
    W3C XML Signature 1.1 schema.
    https://www.w3.org/TR/2013/REC-xmldsig-core1-20130411/xmldsig11-schema.xsd

    SHA-256 ``5e01d78590a7d362a14b743be118dc0d1a4b184a26dd4ca56d6db1536a342de2``
"""
