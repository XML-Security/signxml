"""Fixed XAdES document exclusions. Never pass input expressions to an XPath evaluator."""

from __future__ import annotations

from lxml import etree
from lxml.etree import _Element

from ..algorithms import CanonicalizationMethod, SignatureConstructionMethod
from ..exceptions import InvalidInput
from ..util import _remove_sig, ds_tag, namespaces

_XPATH = "http://www.w3.org/TR/1999/REC-xpath-19991116"
_FILTER2 = "http://www.w3.org/2002/06/xmldsig-filter2"
_ENVELOPED = SignatureConstructionMethod.enveloped.value
_C14N = CanonicalizationMethod.CANONICAL_XML_1_0
_EXCLUSIVE = CanonicalizationMethod.EXCLUSIVE_XML_CANONICALIZATION_1_0
_C14N11 = CanonicalizationMethod.CANONICAL_XML_1_1

_UBL = "urn:oasis:names:specification:ubl:schema:xsd:"
_EXT = _UBL + "CommonExtensionComponents-2"
_CAC = _UBL + "CommonAggregateComponents-2"
_CBC = _UBL + "CommonBasicComponents-2"
_INVOICE_NS = {
    "ds": namespaces.ds,
    "ext": _EXT,
    "sig": _UBL + "CommonSignatureComponents-2",
    "sac": _UBL + "SignatureAggregateComponents-2",
}


def _has_xpath(transforms: _Element | None) -> bool:
    return transforms is not None and any(t.get("Algorithm") in (_XPATH, _FILTER2) for t in transforms)


def _expression(transform: _Element, original: _Element) -> str:
    filter2 = transform.get("Algorithm") == _FILTER2
    tag = f"{{{_FILTER2}}}XPath" if filter2 else ds_tag("XPath")
    attrs = {"Filter": "subtract"} if filter2 else {}
    if len(transform) != 1 or len(original) != 1:
        raise InvalidInput("Expected one XPath parameter")
    node, source = transform[0], original[0]
    if (
        node.tag != tag
        or source.tag != tag
        or node.attrib != attrs
        or source.attrib != attrs
        or len(node)
        or len(source)
        or (node.tail or "").strip(" \t\r\n")
        or not node.text
        or len(node.text) > 128
        or node.text != source.text
    ):
        raise InvalidInput("Unsupported XPath parameter")
    return node.text.strip(" \t\r\n")


def _check_bindings(transform: _Element, original: _Element, bindings: dict[str, str]) -> None:
    # Exclusive C14N can omit namespace declarations used only in text. Check the
    # source bindings against constants. Never let a binding choose what to remove.
    for prefix, uri in bindings.items():
        if original[0].nsmap.get(prefix) != uri or transform[0].nsmap.get(prefix, uri) != uri:
            raise InvalidInput("Unexpected XPath namespace")


def _exclude_signatures(
    root: _Element, transforms: _Element, original: _Element, algorithms: tuple
) -> CanonicalizationMethod:
    # For AutoFirma's C14N 1.0 before XPath, removing entire subtrees commutes
    # with inclusive C14N 1.0 and its implicit final canonicalization.
    if algorithms in ((_ENVELOPED, _C14N.value, _XPATH), (_C14N.value, _ENVELOPED, _XPATH)):
        index, method = 2, _C14N
    else:
        chain = algorithms
        method = _C14N
        if chain[-1] in (_EXCLUSIVE.value, _C14N.value, _C14N11.value):
            method = CanonicalizationMethod(chain[-1])
            chain = chain[:-1]
        if chain not in ((_XPATH,), (_ENVELOPED, _XPATH), (_FILTER2,)):
            raise InvalidInput("Unsupported XPath transform sequence")
        index = len(chain) - 1

    transform = transforms[index]
    expression = _expression(transform, original[index])
    for prefix in ("ds", "dsig"):
        allowed: tuple[str, ...]
        if transform.get("Algorithm") == _FILTER2:
            allowed = (f"/descendant::{prefix}:Signature", f"//{prefix}:Signature")
        else:
            allowed = (f"not(ancestor-or-self::{prefix}:Signature)",)
        if expression in allowed:
            _check_bindings(transform, original[index], {prefix: namespaces.ds})
            etree.strip_elements(root, ds_tag("Signature"), with_tail=False)
            return method
    raise InvalidInput("Unsupported signature exclusion")


def _exclude_invoice_data(
    root: _Element, signature: _Element, transforms: _Element, original: _Element, algorithms: tuple, profile: str
) -> CanonicalizationMethod:
    if root.tag != f"{{{_UBL}Invoice-2}}Invoice":
        raise InvalidInput("Expected a UBL invoice")
    expected = [
        ("ext:UBLExtensions", {"ext": _EXT}),
        ("cac:Signature", {"cac": _CAC}),
    ]
    if profile == "zatca":
        expected.append(("cac:AdditionalDocumentReference[cbc:ID='QR']", {"cac": _CAC, "cbc": _CBC}))
    if algorithms != (_XPATH,) * len(expected) + (_C14N11.value,):
        raise InvalidInput("Unsupported UBL transform sequence")
    expressions = [_expression(transforms[i], original[i]) for i in range(len(expected))]
    # The published invoice templates use // but prescribe digesting the invoice
    # after these exclusions. Accept only a complete template, never an empty digest.
    if not any(expressions == [f"not({axis}ancestor-or-self::{name})" for name, _ in expected] for axis in ("", "//")):
        raise InvalidInput("Unsupported UBL exclusion")

    for i, (_, bindings) in enumerate(expected):
        _check_bindings(transforms[i], original[i], bindings)

    extensions = list(root.iter(f"{{{_EXT}}}UBLExtensions"))
    locations = root.findall(
        "ext:UBLExtensions/ext:UBLExtension/ext:ExtensionContent/"
        "sig:UBLDocumentSignatures/sac:SignatureInformation/ds:Signature",
        _INVOICE_NS,
    )
    if len(extensions) != 1 or locations != [signature]:
        raise InvalidInput("Expected the signature inside UBL extensions")
    _remove_sig(extensions[0])
    signatures = list(root.iter(f"{{{_CAC}}}Signature"))
    if len(signatures) != 1 or signatures[0].getparent() is not root:
        raise InvalidInput("Expected one UBL signature on the invoice")
    _remove_sig(signatures[0])
    if profile == "zatca":
        qr = None
        for node in root.iter(f"{{{_CAC}}}AdditionalDocumentReference"):
            ids = node.findall(f"{{{_CBC}}}ID")
            if len(ids) != 1 or len(ids[0]):
                raise InvalidInput("Expected one UBL document reference ID")
            if ids[0].text == "QR":
                if qr is not None or node.getparent() is not root:
                    raise InvalidInput("Ambiguous QR reference")
                qr = node
        if qr is not None:
            _remove_sig(qr)
    return _C14N11


def _filter_document(root: _Element, transforms: _Element, signature: _Element, profile: str) -> CanonicalizationMethod:
    # The verifier supplies authenticated SignedInfo and a private copy of the
    # document for this reference. Limit exclusions to the whole enveloped payload.
    ref = transforms.getparent()
    if (
        ref is None
        or ref.get("URI") != ""
        or ref.get("Type") is not None
        or root.getparent() is not None
        or root.tag == ds_tag("Signature")
        or root not in signature.iterancestors()
        or len(transforms) > 4
        or transforms.attrib
        or (transforms.text or "").strip(" \t\r\n")
    ):
        raise InvalidInput("XPath requires a single enveloped document reference")
    refs = signature.findall("ds:SignedInfo/ds:Reference[@URI='']", namespaces)
    if len(refs) != 1:
        raise InvalidInput("Ambiguous XPath document reference")
    original = refs[0].find(ds_tag("Transforms"))
    if original is None or len(original) != len(transforms):
        raise InvalidInput("Ambiguous XPath transforms")
    for t in transforms:
        if (
            t.tag != ds_tag("Transform")
            or set(t.attrib) != {"Algorithm"}
            or (t.text or "").strip(" \t\r\n")
            or (t.tail or "").strip(" \t\r\n")
            or (t.get("Algorithm") not in (_XPATH, _FILTER2) and len(t))
        ):
            raise InvalidInput("Unexpected XPath transform content")

    algorithms = tuple(t.get("Algorithm") for t in transforms)
    if profile == "exclude-signatures":
        return _exclude_signatures(root, transforms, original, algorithms)
    return _exclude_invoice_data(root, signature, transforms, original, algorithms, profile)
