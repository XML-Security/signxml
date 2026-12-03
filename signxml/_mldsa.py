"""ML-DSA parameter sets supported by the installed cryptography library."""

from __future__ import annotations

from typing import TYPE_CHECKING, NoReturn, Union

from .algorithms import SignatureMethod
from .exceptions import InvalidInput

_private_key_types: dict[SignatureMethod, type[_MLDSAPrivateKey]]
_public_key_types: dict[SignatureMethod, type[_MLDSAPublicKey]]

try:
    from cryptography.hazmat.primitives.asymmetric import mldsa
except ImportError:  # cryptography < 47
    if not TYPE_CHECKING:
        _MLDSAPrivateKey = NoReturn
        _MLDSAPublicKey = NoReturn
    _private_key_types = {}
    _public_key_types = {}
else:
    _MLDSAPrivateKey = Union[mldsa.MLDSA44PrivateKey, mldsa.MLDSA65PrivateKey, mldsa.MLDSA87PrivateKey]
    _MLDSAPublicKey = Union[mldsa.MLDSA44PublicKey, mldsa.MLDSA65PublicKey, mldsa.MLDSA87PublicKey]
    _private_key_types = {
        SignatureMethod.ML_DSA_44: mldsa.MLDSA44PrivateKey,
        SignatureMethod.ML_DSA_65: mldsa.MLDSA65PrivateKey,
        SignatureMethod.ML_DSA_87: mldsa.MLDSA87PrivateKey,
    }
    _public_key_types = {
        SignatureMethod.ML_DSA_44: mldsa.MLDSA44PublicKey,
        SignatureMethod.ML_DSA_65: mldsa.MLDSA65PublicKey,
        SignatureMethod.ML_DSA_87: mldsa.MLDSA87PublicKey,
    }


def _validate_signature_context(signature_algorithm: SignatureMethod, context: bytes) -> None:
    if not isinstance(context, bytes) or len(context) > 255:
        raise InvalidInput("Signature context must be bytes with a maximum length of 255")
    if signature_algorithm.name.startswith("ML_DSA_"):
        if not _public_key_types:
            raise InvalidInput("ML-DSA requires cryptography 47 or later with an ML-DSA-capable backend")
    elif context:
        raise InvalidInput("Signature context is only supported for ML-DSA signatures")
