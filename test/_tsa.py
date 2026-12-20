"""Offline RFC 3161 responder for XAdES timestamp tests."""

from datetime import datetime, timedelta, timezone
from hashlib import sha256

from asn1crypto import cms, tsp
from asn1crypto.x509 import Certificate
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding
from requests import Response


def _certificate(name, key, issuer=None):
    ca = issuer is None
    subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, name)])
    issuer_name, issuer_key = issuer or (subject, key)
    now = datetime.now(timezone.utc)
    usage = x509.KeyUsage(not ca, False, False, False, False, ca, ca, False, False)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer_name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        .add_extension(usage, critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()), critical=False)
    )
    if not ca:
        builder = builder.add_extension(x509.ExtendedKeyUsage([x509.ExtendedKeyUsageOID.TIME_STAMPING]), critical=True)
    return builder.sign(issuer_key, hashes.SHA256())


class _TestTSA:
    def __init__(self):
        root_key = ec.generate_private_key(ec.SECP256R1())
        root = _certificate("Test root", root_key)
        self.ca_pem = root.public_bytes(Encoding.PEM)
        self._key = ec.generate_private_key(ec.SECP256R1())
        leaf = _certificate("Test TSA", self._key, issuer=(root.subject, root_key))
        self._cert = Certificate.load(leaf.public_bytes(Encoding.DER))

    def post(self, url, headers, data):
        """Sign the requested imprint and nonce and return a DER TimeStampResp."""
        request = tsp.TimeStampReq.load(data, strict=True)
        info = tsp.TSTInfo(
            {
                "version": "v1",
                "policy": "1.2.3.4",
                "message_imprint": request["message_imprint"],
                "serial_number": x509.random_serial_number(),
                "gen_time": datetime.now(timezone.utc),
                "nonce": request["nonce"].native,
            }
        )
        attrs = cms.CMSAttributes(
            [
                {"type": "content_type", "values": ["tst_info"]},
                {"type": "message_digest", "values": [sha256(info.dump()).digest()]},
                {"type": "signing_certificate_v2", "values": [{"certs": [{"cert_hash": self._cert.sha256}]}]},
            ]
        )
        signer = {
            "version": "v1",
            "sid": {
                "issuer_and_serial_number": {"issuer": self._cert.issuer, "serial_number": self._cert.serial_number}
            },
            "digest_algorithm": {"algorithm": "sha256"},
            "signed_attrs": attrs,
            "signature_algorithm": {"algorithm": "sha256_ecdsa"},
            "signature": self._key.sign(attrs.dump(), ec.ECDSA(hashes.SHA256())),
        }
        signed = cms.SignedData(
            {
                "version": "v3",
                "digest_algorithms": [{"algorithm": "sha256"}],
                "encap_content_info": {"content_type": "tst_info", "content": info},
                "certificates": [self._cert],
                "signer_infos": [signer],
            }
        )
        response = Response()
        response.status_code = 200
        response.headers["Content-Type"] = "application/timestamp-reply"
        response._content = tsp.TimeStampResp(
            {"status": {"status": "granted"}, "time_stamp_token": {"content_type": "signed_data", "content": signed}}
        ).dump()
        return response
