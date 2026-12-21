"""Signing key requirements and key types for EdDSA and ML-DSA."""

from __future__ import annotations

from cryptography.hazmat.primitives.asymmetric import dsa, ed448, ed25519, mldsa, rsa

from .algorithms import SignatureMethod
from .exceptions import InvalidInput

# EdDSA and ML-DSA sign SignedInfo directly and use DER-encoded public keys.
_MessagePrivateKey = (
    ed25519.Ed25519PrivateKey
    | ed448.Ed448PrivateKey
    | mldsa.MLDSA44PrivateKey
    | mldsa.MLDSA65PrivateKey
    | mldsa.MLDSA87PrivateKey
)
_MessagePublicKey = (
    ed25519.Ed25519PublicKey
    | ed448.Ed448PublicKey
    | mldsa.MLDSA44PublicKey
    | mldsa.MLDSA65PublicKey
    | mldsa.MLDSA87PublicKey
)

_private_key_types: dict[SignatureMethod, type[_MessagePrivateKey]] = {
    SignatureMethod.EDDSA_ED25519: ed25519.Ed25519PrivateKey,
    SignatureMethod.EDDSA_ED448: ed448.Ed448PrivateKey,
    SignatureMethod.ML_DSA_44: mldsa.MLDSA44PrivateKey,
    SignatureMethod.ML_DSA_65: mldsa.MLDSA65PrivateKey,
    SignatureMethod.ML_DSA_87: mldsa.MLDSA87PrivateKey,
}
_public_key_types: dict[SignatureMethod, type[_MessagePublicKey]] = {
    SignatureMethod.EDDSA_ED25519: ed25519.Ed25519PublicKey,
    SignatureMethod.EDDSA_ED448: ed448.Ed448PublicKey,
    SignatureMethod.ML_DSA_44: mldsa.MLDSA44PublicKey,
    SignatureMethod.ML_DSA_65: mldsa.MLDSA65PublicKey,
    SignatureMethod.ML_DSA_87: mldsa.MLDSA87PublicKey,
}


def _check_signing_key(key: object, algorithm: SignatureMethod) -> None:
    # Apply the XML Signature 1.1 section 6.4.2 minimum to both RSA padding schemes.
    if isinstance(key, (rsa.RSAPrivateKey, rsa.RSAPublicKey)) and key.key_size < 2048:
        raise InvalidInput("RSA signing keys must be at least 2048 bits")
    # cryptography 51 warns on access to the DSA classes, even inside isinstance().
    if algorithm == SignatureMethod.DSA_SHA256:
        if not isinstance(key, (dsa.DSAPrivateKey, dsa.DSAPublicKey)):
            raise InvalidInput("DSA-SHA256 requires a DSA key")
        # XML Signature 1.1 section 6.4.1 defines two (L, N) pairs for DSA-SHA256.
        params = key.parameters().parameter_numbers()
        if (params.p.bit_length(), params.q.bit_length()) not in ((2048, 256), (3072, 256)):
            raise InvalidInput("DSA-SHA256 requires a 2048- or 3072-bit p and a 256-bit q")


def _validate_signature_context(signature_algorithm: SignatureMethod, context: bytes) -> None:
    if not isinstance(context, bytes) or len(context) > 255:
        raise InvalidInput("Signature context must be bytes with a maximum length of 255")
    if context and not signature_algorithm.name.startswith("ML_DSA_"):
        raise InvalidInput("Signature context is only supported for ML-DSA signatures")
