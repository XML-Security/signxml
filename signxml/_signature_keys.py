"""EdDSA and ML-DSA sign SignedInfo directly and use DER-encoded public keys."""

from __future__ import annotations

from typing import TYPE_CHECKING, Union

from cryptography.hazmat.primitives.asymmetric import ed448, ed25519

from .algorithms import SignatureMethod
from .exceptions import InvalidInput

_EdDSAPrivateKey = Union[ed25519.Ed25519PrivateKey, ed448.Ed448PrivateKey]
_EdDSAPublicKey = Union[ed25519.Ed25519PublicKey, ed448.Ed448PublicKey]

_private_key_types: dict[SignatureMethod, type[_MessagePrivateKey]] = {
    SignatureMethod.EDDSA_ED25519: ed25519.Ed25519PrivateKey,
    SignatureMethod.EDDSA_ED448: ed448.Ed448PrivateKey,
}
_public_key_types: dict[SignatureMethod, type[_MessagePublicKey]] = {
    SignatureMethod.EDDSA_ED25519: ed25519.Ed25519PublicKey,
    SignatureMethod.EDDSA_ED448: ed448.Ed448PublicKey,
}

try:
    from cryptography.hazmat.primitives.asymmetric import mldsa
except ImportError:  # cryptography < 47
    if not TYPE_CHECKING:
        _MessagePrivateKey = _EdDSAPrivateKey
        _MessagePublicKey = _EdDSAPublicKey
else:
    _MessagePrivateKey = Union[
        _EdDSAPrivateKey, mldsa.MLDSA44PrivateKey, mldsa.MLDSA65PrivateKey, mldsa.MLDSA87PrivateKey
    ]
    _MessagePublicKey = Union[_EdDSAPublicKey, mldsa.MLDSA44PublicKey, mldsa.MLDSA65PublicKey, mldsa.MLDSA87PublicKey]
    _private_key_types.update(
        {
            SignatureMethod.ML_DSA_44: mldsa.MLDSA44PrivateKey,
            SignatureMethod.ML_DSA_65: mldsa.MLDSA65PrivateKey,
            SignatureMethod.ML_DSA_87: mldsa.MLDSA87PrivateKey,
        }
    )
    _public_key_types.update(
        {
            SignatureMethod.ML_DSA_44: mldsa.MLDSA44PublicKey,
            SignatureMethod.ML_DSA_65: mldsa.MLDSA65PublicKey,
            SignatureMethod.ML_DSA_87: mldsa.MLDSA87PublicKey,
        }
    )


def _validate_signature_context(signature_algorithm: SignatureMethod, context: bytes) -> None:
    if not isinstance(context, bytes) or len(context) > 255:
        raise InvalidInput("Signature context must be bytes with a maximum length of 255")
    if signature_algorithm.name.startswith("ML_DSA_"):
        if signature_algorithm not in _public_key_types:
            raise InvalidInput("ML-DSA requires cryptography 47 or later with an ML-DSA-capable backend")
    elif context:
        raise InvalidInput("Signature context is only supported for ML-DSA signatures")
