from __future__ import annotations

import base64
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import hmac
import logging
from pathlib import Path
import struct
import time
from typing import Any

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509.oid import ObjectIdentifier
import httpx
import jwt

logger = logging.getLogger("eke_hive_gateway.attestation")

CERTS_DIR = Path(__file__).resolve().parent / "certs"
GOOGLE_ROOTS_PEM = CERTS_DIR / "google_hardware_attestation_roots.pem"
APPLE_ROOT_PEM = CERTS_DIR / "apple_app_attest_root.pem"

ANDROID_KEY_ATTESTATION_OID = ObjectIdentifier("1.3.6.1.4.1.11129.2.1.17")
APPLE_APP_ATTEST_NONCE_OID = ObjectIdentifier("1.2.840.113635.100.8.2")

IOS_AAGUID_PROD = b"appattest\x00\x00\x00\x00\x00\x00\x00"
IOS_AAGUID_DEV = b"appattestdevelop"

APPLE_DEVICECHECK_PROD_BASE = "https://api.devicecheck.apple.com"
APPLE_DEVICECHECK_DEV_BASE = "https://api.development.devicecheck.apple.com"

_MAX_CBOR_DEPTH = 16
_MAX_DER_DEPTH = 16


class AttestationError(Exception):
    """Raised when hardware attestation verification fails with a machine-readable error code."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass
class AttestationResult:
    verified: bool
    platform: str
    integrity_level: str
    key_fingerprint: str = ""
    details: dict[str, Any] = field(default_factory=dict)


# ---------- Base64 Helpers ----------

def b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def b64url_decode(val: str) -> bytes:
    s = (val or "").strip()
    if not s:
        raise AttestationError("invalid_encoding", "Empty base64url value.")
    pad = "=" * ((4 - (len(s) % 4)) % 4)
    try:
        return base64.urlsafe_b64decode(s + pad)
    except Exception as exc:
        raise AttestationError("invalid_encoding", f"Invalid base64url encoding: {exc}") from exc


def b64_decode(val: str) -> bytes:
    s = "".join((val or "").split())
    if not s:
        raise AttestationError("invalid_encoding", "Empty base64 value.")
    pad = "=" * ((4 - (len(s) % 4)) % 4)
    try:
        return base64.b64decode(s + pad, validate=False)
    except Exception as exc:
        raise AttestationError("invalid_encoding", f"Invalid base64 encoding: {exc}") from exc


# ---------- Bundled Root CA Loaders ----------

def load_pem_certs_from_bytes(pem_bytes: bytes) -> list[x509.Certificate]:
    certs: list[x509.Certificate] = []
    marker = b"-----BEGIN CERTIFICATE-----"
    end_marker = b"-----END CERTIFICATE-----"
    idx = 0
    while True:
        start = pem_bytes.find(marker, idx)
        if start == -1:
            break
        end = pem_bytes.find(end_marker, start)
        if end == -1:
            break
        chunk = pem_bytes[start : end + len(end_marker)]
        certs.append(x509.load_pem_x509_certificate(chunk))
        idx = end + len(end_marker)
    return certs


_CACHED_GOOGLE_ROOTS: list[x509.Certificate] | None = None
_CACHED_APPLE_ROOTS: list[x509.Certificate] | None = None


def get_google_attestation_roots() -> list[x509.Certificate]:
    global _CACHED_GOOGLE_ROOTS
    if _CACHED_GOOGLE_ROOTS is None:
        if not GOOGLE_ROOTS_PEM.is_file():
            raise AttestationError("attestation_roots_missing", "Google Hardware Attestation root CA bundle is missing.")
        _CACHED_GOOGLE_ROOTS = load_pem_certs_from_bytes(GOOGLE_ROOTS_PEM.read_bytes())
    return _CACHED_GOOGLE_ROOTS


def get_apple_app_attest_roots() -> list[x509.Certificate]:
    global _CACHED_APPLE_ROOTS
    if _CACHED_APPLE_ROOTS is None:
        if not APPLE_ROOT_PEM.is_file():
            raise AttestationError("attestation_roots_missing", "Apple App Attestation root CA bundle is missing.")
        _CACHED_APPLE_ROOTS = load_pem_certs_from_bytes(APPLE_ROOT_PEM.read_bytes())
    return _CACHED_APPLE_ROOTS


# ---------- X.509 Chain Verification ----------

def verify_x509_chain(
    certs: list[x509.Certificate],
    trusted_roots: list[x509.Certificate],
    *,
    now: datetime | None = None,
    check_leaf_validity: bool = False,
) -> x509.Certificate:
    """Verify an X.509 certificate chain [leaf, intermediate..., optional root] against trusted roots."""
    if not certs:
        raise AttestationError("invalid_cert_chain", "Certificate chain is empty.")
    if not trusted_roots:
        raise AttestationError("attestation_roots_missing", "No trusted root CAs configured.")

    ts = now or datetime.now(timezone.utc)
    root_by_fp = {c.fingerprint(hashes.SHA256()): c for c in trusted_roots}

    # Verify each child is directly issued by its parent in the chain
    for i in range(len(certs) - 1):
        child = certs[i]
        parent = certs[i + 1]
        if i > 0 or check_leaf_validity:
            if ts < child.not_valid_before_utc or ts > child.not_valid_after_utc:
                raise AttestationError("cert_expired", f"Certificate at index {i} is outside its validity period.")
        _assert_ca_if_constrained(parent, i + 1)
        try:
            child.verify_directly_issued_by(parent)
        except Exception as exc:
            raise AttestationError("invalid_cert_chain", f"Certificate chain signature check failed at index {i}: {exc}") from exc

    # Verify chain tail anchors to a trusted root (either equals a trusted root or is directly signed by one)
    tail = certs[-1]
    tail_fp = tail.fingerprint(hashes.SHA256())
    matched_root = root_by_fp.get(tail_fp)
    if matched_root is not None:
        if ts < matched_root.not_valid_before_utc or ts > matched_root.not_valid_after_utc:
            raise AttestationError("root_cert_expired", "Matched root CA certificate is expired.")
        return certs[0]

    # Tail is not itself in trusted_roots; check whether a trusted root signed it
    if len(certs) > 1 or check_leaf_validity:
        if ts < tail.not_valid_before_utc or ts > tail.not_valid_after_utc:
            raise AttestationError("cert_expired", "Chain tail certificate is outside its validity period.")
    if len(certs) > 1:
        _assert_ca_if_constrained(tail, len(certs) - 1)

    for root in trusted_roots:
        if ts < root.not_valid_before_utc or ts > root.not_valid_after_utc:
            continue
        try:
            tail.verify_directly_issued_by(root)
            return certs[0]
        except Exception:
            continue

    raise AttestationError("untrusted_cert_chain", "Certificate chain does not anchor to a trusted hardware attestation root CA.")


def _assert_ca_if_constrained(cert: x509.Certificate, idx: int) -> None:
    try:
        bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
    except x509.ExtensionNotFound:
        return
    if not bc.ca:
        raise AttestationError("invalid_cert_chain", f"Issuer certificate at index {idx} is not a CA.")


# ---------- Minimal Strict ASN.1 DER TLV Parser ----------

@dataclass
class _DerNode:
    tag_class: int  # 0=universal, 1=application, 2=context, 3=private
    constructed: bool
    tag_num: int
    value: bytes


def _parse_der_tlv(data: bytes, offset: int = 0) -> tuple[_DerNode, int]:
    if offset >= len(data):
        raise AttestationError("invalid_asn1", "Unexpected end of DER input.")
    first = data[offset]
    offset += 1
    tag_class = (first >> 6) & 0x03
    constructed = bool((first >> 5) & 0x01)
    tag_num = first & 0x1F
    if tag_num == 0x1F:
        # High-tag-number form (base-128 big-endian; used for Android tags 704, 709, etc.)
        tag_num = 0
        count = 0
        while True:
            if offset >= len(data):
                raise AttestationError("invalid_asn1", "Truncated high-form DER tag.")
            b = data[offset]
            offset += 1
            count += 1
            if count > 5:
                raise AttestationError("invalid_asn1", "DER tag number too large.")
            tag_num = (tag_num << 7) | (b & 0x7F)
            if not (b & 0x80):
                break

    if offset >= len(data):
        raise AttestationError("invalid_asn1", "Truncated DER length.")
    lb = data[offset]
    offset += 1
    if lb < 0x80:
        length = lb
    else:
        num_octets = lb & 0x7F
        if num_octets == 0 or num_octets > 4:
            raise AttestationError("invalid_asn1", "Unsupported DER length encoding.")
        if offset + num_octets > len(data):
            raise AttestationError("invalid_asn1", "Truncated long-form DER length.")
        length = int.from_bytes(data[offset : offset + num_octets], "big")
        offset += num_octets

    end = offset + length
    if end > len(data):
        raise AttestationError("invalid_asn1", "DER value exceeds buffer length.")
    return _DerNode(tag_class=tag_class, constructed=constructed, tag_num=tag_num, value=data[offset:end]), end


def _parse_der_children(data: bytes, *, depth: int = 0) -> list[_DerNode]:
    if depth > _MAX_DER_DEPTH:
        raise AttestationError("invalid_asn1", "DER nesting depth exceeded.")
    nodes: list[_DerNode] = []
    pos = 0
    while pos < len(data):
        node, pos = _parse_der_tlv(data, pos)
        nodes.append(node)
    return nodes


def _parse_der_int(node: _DerNode) -> int:
    if node.tag_class != 0 or node.tag_num not in (2, 10) or not node.value:
        raise AttestationError("invalid_asn1", "Expected DER INTEGER or ENUMERATED.")
    return int.from_bytes(node.value, "big", signed=True)


def _parse_der_bool(node: _DerNode) -> bool:
    if node.tag_class != 0 or node.tag_num != 1 or len(node.value) != 1:
        raise AttestationError("invalid_asn1", "Expected DER BOOLEAN.")
    return node.value[0] != 0


def _parse_der_octet_string(node: _DerNode) -> bytes:
    if node.tag_class != 0 or node.tag_num != 4:
        raise AttestationError("invalid_asn1", "Expected DER OCTET STRING.")
    return node.value


def _parse_auth_list(node: _DerNode) -> dict[int, _DerNode]:
    if node.tag_class != 0 or node.tag_num != 16 or not node.constructed:
        raise AttestationError("invalid_asn1", "Expected AuthorizationList SEQUENCE.")
    out: dict[int, _DerNode] = {}
    for child in _parse_der_children(node.value):
        if child.tag_class == 2:
            out[child.tag_num] = child
    return out


# ---------- Android Keystore Key Attestation ----------

def _parse_android_application_id(raw_octet_bytes: bytes) -> tuple[list[str], list[str]]:
    """Parse AttestationApplicationId (tag 709) -> (package_names, signature_sha256_hex_list)."""
    seq, end = _parse_der_tlv(raw_octet_bytes, 0)
    if end != len(raw_octet_bytes) or seq.tag_class != 0 or seq.tag_num != 16 or not seq.constructed:
        raise AttestationError("invalid_attestation_ext", "Malformed AttestationApplicationId SEQUENCE.")
    fields = _parse_der_children(seq.value)
    if len(fields) < 2:
        raise AttestationError("invalid_attestation_ext", "AttestationApplicationId missing required fields.")

    pkg_set, sig_set = fields[0], fields[1]
    if pkg_set.tag_class != 0 or pkg_set.tag_num != 17 or not pkg_set.constructed:
        raise AttestationError("invalid_attestation_ext", "Malformed packageInfos SET.")
    if sig_set.tag_class != 0 or sig_set.tag_num != 17 or not sig_set.constructed:
        raise AttestationError("invalid_attestation_ext", "Malformed signatureDigests SET.")

    packages: list[str] = []
    for pkg_info in _parse_der_children(pkg_set.value):
        if pkg_info.tag_class != 0 or pkg_info.tag_num != 16 or not pkg_info.constructed:
            continue
        pfields = _parse_der_children(pkg_info.value)
        if pfields and pfields[0].tag_class == 0 and pfields[0].tag_num == 4:
            packages.append(pfields[0].value.decode("utf-8", errors="replace"))

    sig_digests: list[str] = []
    for digest_node in _parse_der_children(sig_set.value):
        if digest_node.tag_class == 0 and digest_node.tag_num == 4:
            sig_digests.append(digest_node.value.hex().lower())

    return packages, sig_digests


def _parse_android_root_of_trust(rot_wrapper: _DerNode) -> tuple[bool, int]:
    """Parse teeEnforced.rootOfTrust (tag 704) -> (device_locked, verified_boot_state)."""
    rot_seq, _ = _parse_der_tlv(rot_wrapper.value, 0)
    if rot_seq.tag_class != 0 or rot_seq.tag_num != 16 or not rot_seq.constructed:
        raise AttestationError("invalid_attestation_ext", "Malformed RootOfTrust SEQUENCE.")
    fields = _parse_der_children(rot_seq.value)
    if len(fields) < 3:
        raise AttestationError("invalid_attestation_ext", "RootOfTrust missing required fields.")
    device_locked = _parse_der_bool(fields[1])
    verified_boot_state = _parse_der_int(fields[2])
    return device_locked, verified_boot_state


def verify_android_key_attestation(
    *,
    cert_chain_b64: list[str],
    key_alias_sig_b64: str,
    nonce_bytes: bytes,
    allowed_packages: set[str],
    allowed_cert_sha256: set[str],
    allow_unlocked_bootloader: bool = False,
    trusted_roots: list[x509.Certificate] | None = None,
    now: datetime | None = None,
) -> AttestationResult:
    """Verify Android Keystore Key Attestation certificate chain, leaf signature, and KeyDescription."""
    if not allowed_packages or not allowed_cert_sha256:
        raise AttestationError(
            "attestation_policy_unconfigured",
            "ANDROID_ALLOWED_PACKAGES and ANDROID_ALLOWED_CERT_SHA256 must be configured for strict Android attestation.",
        )
    if not cert_chain_b64 or len(cert_chain_b64) < 2:
        raise AttestationError("invalid_cert_chain", "Android attestation requires at least 2 DER certificates.")

    certs: list[x509.Certificate] = []
    for idx, b64_cert in enumerate(cert_chain_b64):
        raw_der = b64_decode(b64_cert)
        try:
            certs.append(x509.load_der_x509_certificate(raw_der))
        except Exception as exc:
            raise AttestationError("invalid_cert_chain", f"Failed to parse X.509 DER certificate at index {idx}: {exc}") from exc

    roots = trusted_roots if trusted_roots is not None else get_google_attestation_roots()
    leaf = verify_x509_chain(certs, roots, now=now, check_leaf_validity=False)

    # Verify leaf key possession via signature over raw nonce bytes
    sig_bytes = b64_decode(key_alias_sig_b64)
    pub = leaf.public_key()
    try:
        if isinstance(pub, ec.EllipticCurvePublicKey):
            pub.verify(sig_bytes, nonce_bytes, ec.ECDSA(hashes.SHA256()))
        elif isinstance(pub, rsa.RSAPublicKey):
            pub.verify(sig_bytes, nonce_bytes, padding.PKCS1v15(), hashes.SHA256())
        else:
            raise AttestationError("unsupported_leaf_key", "Unsupported Android attestation leaf key type.")
    except InvalidSignature as exc:
        raise AttestationError("invalid_key_signature", "Leaf key signature over challenge nonce is invalid.") from exc

    # Extract and parse Android Key Attestation extension (OID 1.3.6.1.4.1.11129.2.1.17)
    try:
        ext = leaf.extensions.get_extension_for_oid(ANDROID_KEY_ATTESTATION_OID)
    except x509.ExtensionNotFound as exc:
        raise AttestationError("missing_attestation_ext", "Leaf certificate is missing Android Key Attestation extension.") from exc

    ext_bytes = ext.value.value  # type: ignore[attr-defined]
    root_seq, end = _parse_der_tlv(ext_bytes, 0)
    if end != len(ext_bytes) or root_seq.tag_class != 0 or root_seq.tag_num != 16 or not root_seq.constructed:
        raise AttestationError("invalid_attestation_ext", "Malformed Android KeyDescription SEQUENCE.")
    kd = _parse_der_children(root_seq.value)
    if len(kd) < 8:
        raise AttestationError("invalid_attestation_ext", "Android KeyDescription has fewer than 8 fields.")

    att_sec_level = _parse_der_int(kd[1])
    km_sec_level = _parse_der_int(kd[3])
    challenge = _parse_der_octet_string(kd[4])
    sw_enforced = _parse_auth_list(kd[6])
    tee_enforced = _parse_auth_list(kd[7])

    if not hmac.compare_digest(challenge, nonce_bytes):
        raise AttestationError("challenge_mismatch", "attestationChallenge does not match issued nonce.")

    if att_sec_level not in (1, 2) or km_sec_level not in (1, 2):
        raise AttestationError(
            "software_attestation_rejected",
            f"Hardware security level required (attestation={att_sec_level}, keymaster={km_sec_level}).",
        )

    # Verify teeEnforced.rootOfTrust (tag 704)
    rot_node = tee_enforced.get(704)
    device_locked = False
    verified_boot_state = -1
    if rot_node is not None:
        device_locked, verified_boot_state = _parse_android_root_of_trust(rot_node)

    if not allow_unlocked_bootloader:
        if rot_node is None:
            raise AttestationError("missing_root_of_trust", "teeEnforced.rootOfTrust is missing.")
        if not device_locked or verified_boot_state != 0:
            raise AttestationError(
                "bootloader_not_verified",
                f"Device bootloader must be locked and verified (locked={device_locked}, state={verified_boot_state}).",
            )

    # Verify attestationApplicationId (tag 709) in softwareEnforced (or teeEnforced)
    app_id_node = sw_enforced.get(709) or tee_enforced.get(709)
    if app_id_node is None:
        raise AttestationError("missing_application_id", "attestationApplicationId (tag 709) is missing.")
    app_id_octet, _ = _parse_der_tlv(app_id_node.value, 0)
    packages, sig_digests = _parse_android_application_id(_parse_der_octet_string(app_id_octet))

    if not any(pkg in allowed_packages for pkg in packages):
        raise AttestationError("disallowed_package", "Android package name is not in ANDROID_ALLOWED_PACKAGES.")

    normalized_allowed = {d.lower() for d in allowed_cert_sha256}
    if not any(d in normalized_allowed for d in sig_digests):
        raise AttestationError("disallowed_signing_cert", "Android APK signing certificate digest is not allowed.")

    pub_der = pub.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    key_fp = hashlib.sha256(pub_der).hexdigest()
    integrity_level = "strongbox" if (att_sec_level == 2 or km_sec_level == 2) else "tee"

    return AttestationResult(
        verified=True,
        platform="android",
        integrity_level=integrity_level,
        key_fingerprint=key_fp,
        details={
            "attestation_security_level": att_sec_level,
            "keymaster_security_level": km_sec_level,
            "device_locked": device_locked,
            "verified_boot_state": verified_boot_state,
            "package": packages[0] if packages else "",
        },
    )


# ---------- Minimal RFC 8949 CBOR Decoder ----------

def decode_cbor(data: bytes) -> Any:
    val, pos = _cbor_read_item(data, 0, depth=0)
    if pos != len(data):
        raise AttestationError("invalid_cbor", "Trailing bytes after CBOR object.")
    return val


def _cbor_read_arg(data: bytes, pos: int, ai: int) -> tuple[int, int]:
    if ai < 24:
        return ai, pos
    if ai == 24:
        if pos + 1 > len(data):
            raise AttestationError("invalid_cbor", "Truncated CBOR 1-byte arg.")
        return data[pos], pos + 1
    if ai == 25:
        if pos + 2 > len(data):
            raise AttestationError("invalid_cbor", "Truncated CBOR 2-byte arg.")
        return int.from_bytes(data[pos : pos + 2], "big"), pos + 2
    if ai == 26:
        if pos + 4 > len(data):
            raise AttestationError("invalid_cbor", "Truncated CBOR 4-byte arg.")
        return int.from_bytes(data[pos : pos + 4], "big"), pos + 4
    if ai == 27:
        if pos + 8 > len(data):
            raise AttestationError("invalid_cbor", "Truncated CBOR 8-byte arg.")
        return int.from_bytes(data[pos : pos + 8], "big"), pos + 8
    raise AttestationError("invalid_cbor", f"Unsupported CBOR additional info: {ai}")


def _cbor_read_item(data: bytes, pos: int, *, depth: int) -> tuple[Any, int]:
    if depth > _MAX_CBOR_DEPTH:
        raise AttestationError("invalid_cbor", "CBOR nesting depth exceeded.")
    if pos >= len(data):
        raise AttestationError("invalid_cbor", "Unexpected end of CBOR buffer.")
    ib = data[pos]
    pos += 1
    mt = ib >> 5
    ai = ib & 0x1F

    if mt == 0:
        return _cbor_read_arg(data, pos, ai)
    if mt == 1:
        val, pos = _cbor_read_arg(data, pos, ai)
        return -1 - val, pos
    if mt == 2:
        ln, pos = _cbor_read_arg(data, pos, ai)
        if pos + ln > len(data):
            raise AttestationError("invalid_cbor", "Truncated CBOR byte string.")
        return data[pos : pos + ln], pos + ln
    if mt == 3:
        ln, pos = _cbor_read_arg(data, pos, ai)
        if pos + ln > len(data):
            raise AttestationError("invalid_cbor", "Truncated CBOR text string.")
        try:
            return data[pos : pos + ln].decode("utf-8"), pos + ln
        except UnicodeDecodeError as exc:
            raise AttestationError("invalid_cbor", f"Invalid UTF-8 in CBOR text: {exc}") from exc
    if mt == 4:
        ln, pos = _cbor_read_arg(data, pos, ai)
        if ln > 1024:
            raise AttestationError("invalid_cbor", "CBOR array too large.")
        arr = []
        for _ in range(ln):
            item, pos = _cbor_read_item(data, pos, depth=depth + 1)
            arr.append(item)
        return arr, pos
    if mt == 5:
        ln, pos = _cbor_read_arg(data, pos, ai)
        if ln > 1024:
            raise AttestationError("invalid_cbor", "CBOR map too large.")
        out = {}
        for _ in range(ln):
            k, pos = _cbor_read_item(data, pos, depth=depth + 1)
            v, pos = _cbor_read_item(data, pos, depth=depth + 1)
            out[k] = v
        return out, pos
    if mt == 6:
        _, pos = _cbor_read_arg(data, pos, ai)
        return _cbor_read_item(data, pos, depth=depth + 1)
    if mt == 7:
        if ai == 20:
            return False, pos
        if ai == 21:
            return True, pos
        if ai == 22:
            return None, pos
        if ai == 26:
            if pos + 4 > len(data):
                raise AttestationError("invalid_cbor", "Truncated CBOR float32.")
            return struct.unpack(">f", data[pos : pos + 4])[0], pos + 4
        if ai == 27:
            if pos + 8 > len(data):
                raise AttestationError("invalid_cbor", "Truncated CBOR float64.")
            return struct.unpack(">d", data[pos : pos + 8])[0], pos + 8
        raise AttestationError("invalid_cbor", f"Unsupported CBOR simple value: {ai}")
    raise AttestationError("invalid_cbor", f"Unknown CBOR major type: {mt}")


# ---------- iOS App Attest Verification ----------

def _extract_apple_nonce_ext(cert: x509.Certificate) -> bytes:
    """Extract 32-byte nonce from Apple App Attest extension OID 1.2.840.113635.100.8.2."""
    try:
        ext = cert.extensions.get_extension_for_oid(APPLE_APP_ATTEST_NONCE_OID)
    except x509.ExtensionNotFound as exc:
        raise AttestationError("missing_attestation_ext", "Leaf certificate is missing Apple App Attest nonce extension.") from exc

    raw = ext.value.value  # type: ignore[attr-defined]
    seq, end = _parse_der_tlv(raw, 0)
    if end != len(raw) or seq.tag_class != 0 or seq.tag_num != 16 or not seq.constructed:
        raise AttestationError("invalid_attestation_ext", "Malformed Apple nonce extension SEQUENCE.")
    children = _parse_der_children(seq.value)
    for child in children:
        if child.tag_class == 2 and child.tag_num == 1:
            inner, _ = _parse_der_tlv(child.value, 0)
            return _parse_der_octet_string(inner)
    raise AttestationError("invalid_attestation_ext", "Apple nonce extension missing context tag [1] OCTET STRING.")


def verify_ios_app_attest(
    *,
    key_id_b64: str,
    attestation_object_b64: str,
    nonce_bytes: bytes,
    allowed_app_ids: set[str],
    allow_dev_attest: bool = False,
    trusted_roots: list[x509.Certificate] | None = None,
    now: datetime | None = None,
) -> AttestationResult:
    """Verify Apple App Attest CBOR attestationObject against Apple App Attestation Root CA."""
    if not allowed_app_ids:
        raise AttestationError(
            "attestation_policy_unconfigured",
            "IOS_ALLOWED_APP_IDS must be configured for strict iOS App Attest verification.",
        )

    raw_key_id = b64_decode(key_id_b64)
    if len(raw_key_id) != 32:
        raise AttestationError("invalid_key_id", "iOS App Attest key_id must decode to 32 bytes (SHA-256).")

    raw_cbor = b64_decode(attestation_object_b64)
    obj = decode_cbor(raw_cbor)
    if not isinstance(obj, dict):
        raise AttestationError("invalid_attestation_object", "Attestation object must be a CBOR map.")

    fmt = obj.get("fmt")
    if fmt != "apple-appattest":
        raise AttestationError("invalid_attestation_fmt", f"Expected fmt='apple-appattest', got {fmt!r}.")

    att_stmt = obj.get("attStmt")
    auth_data = obj.get("authData")
    if not isinstance(att_stmt, dict) or not isinstance(auth_data, (bytes, bytearray)):
        raise AttestationError("invalid_attestation_object", "Missing attStmt or authData.")
    auth_bytes = bytes(auth_data)

    x5c = att_stmt.get("x5c")
    if not isinstance(x5c, list) or len(x5c) < 2:
        raise AttestationError("invalid_cert_chain", "attStmt.x5c must contain at least 2 DER certificates.")

    certs: list[x509.Certificate] = []
    for idx, der in enumerate(x5c):
        if not isinstance(der, (bytes, bytearray)):
            raise AttestationError("invalid_cert_chain", f"x5c entry {idx} is not bytes.")
        try:
            certs.append(x509.load_der_x509_certificate(bytes(der)))
        except Exception as exc:
            raise AttestationError("invalid_cert_chain", f"Failed to parse x5c certificate {idx}: {exc}") from exc

    roots = trusted_roots if trusted_roots is not None else get_apple_app_attest_roots()
    leaf = verify_x509_chain(certs, roots, now=now, check_leaf_validity=True)

    # 1. Verify leaf extension nonce == SHA-256(authData || SHA-256(raw_nonce_bytes))
    client_data_hash = hashlib.sha256(nonce_bytes).digest()
    expected_nonce = hashlib.sha256(auth_bytes + client_data_hash).digest()
    actual_nonce = _extract_apple_nonce_ext(leaf)
    if not hmac.compare_digest(actual_nonce, expected_nonce):
        raise AttestationError("nonce_mismatch", "Leaf certificate App Attest nonce does not match authData + clientDataHash.")

    # 2. Verify SHA-256(leaf uncompressed EC public key) == key_id
    pub = leaf.public_key()
    if not isinstance(pub, ec.EllipticCurvePublicKey):
        raise AttestationError("unsupported_leaf_key", "iOS App Attest leaf certificate must use an EC public key.")
    uncompressed = pub.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    pub_sha256 = hashlib.sha256(uncompressed).digest()
    if not hmac.compare_digest(pub_sha256, raw_key_id):
        raise AttestationError("key_id_mismatch", "Leaf public key SHA-256 does not match key_id.")

    # 3. Parse and validate authenticator data
    if len(auth_bytes) < 55:
        raise AttestationError("invalid_auth_data", "authData is too short.")
    rp_id_hash = auth_bytes[0:32]
    flags = auth_bytes[32]
    sign_count = int.from_bytes(auth_bytes[33:37], "big")
    aaguid = auth_bytes[37:53]
    cred_id_len = int.from_bytes(auth_bytes[53:55], "big")
    if len(auth_bytes) < 55 + cred_id_len:
        raise AttestationError("invalid_auth_data", "authData credentialId length exceeds buffer.")
    cred_id = auth_bytes[55 : 55 + cred_id_len]

    allowed_rp_hashes = {hashlib.sha256(aid.encode("utf-8")).digest() for aid in allowed_app_ids}
    if not any(hmac.compare_digest(rp_id_hash, h) for h in allowed_rp_hashes):
        raise AttestationError("disallowed_app_id", "authData rpIdHash does not match any IOS_ALLOWED_APP_IDS.")

    if not (flags & 0x40):
        raise AttestationError("invalid_auth_data", "authData attested credential flag (AT) is not set.")

    if sign_count != 0:
        raise AttestationError("invalid_sign_count", f"Initial App Attest signCount must be 0, got {sign_count}.")

    allowed_aaguids = {IOS_AAGUID_PROD}
    if allow_dev_attest:
        allowed_aaguids.add(IOS_AAGUID_DEV)
    if aaguid not in allowed_aaguids:
        raise AttestationError("disallowed_aaguid", "App Attest AAGUID is not permitted (dev environment disabled or invalid).")

    if not hmac.compare_digest(cred_id, raw_key_id):
        raise AttestationError("credential_id_mismatch", "authData credentialId does not match key_id.")

    env_label = "app_attest_dev" if aaguid == IOS_AAGUID_DEV else "app_attest"
    return AttestationResult(
        verified=True,
        platform="ios",
        integrity_level=env_label,
        key_fingerprint=raw_key_id.hex(),
        details={
            "environment": "development" if aaguid == IOS_AAGUID_DEV else "production",
            "sign_count": sign_count,
        },
    )


# ---------- Optional Apple DeviceCheck Integration ----------

def _build_apple_devicecheck_jwt(private_key_pem: bytes, team_id: str, key_id: str) -> str:
    now = int(time.time())
    return jwt.encode(
        {"iss": team_id, "iat": now},
        private_key_pem,
        algorithm="ES256",
        headers={"kid": key_id},
    )


async def query_apple_devicecheck_bit0(
    *,
    device_token: str,
    key_path: str,
    team_id: str,
    key_id: str,
    use_sandbox: bool = False,
    http_client: httpx.AsyncClient | None = None,
) -> bool:
    """Query Apple DeviceCheck bit0 (True = device previously claimed free grant even before factory reset)."""
    if not (device_token and key_path and team_id and key_id):
        return False
    p = Path(key_path)
    if not p.is_file():
        logger.warning("Apple DeviceCheck key file not found at configured path; skipping query.")
        return False

    token_jwt = _build_apple_devicecheck_jwt(p.read_bytes(), team_id, key_id)
    base = APPLE_DEVICECHECK_DEV_BASE if use_sandbox else APPLE_DEVICECHECK_PROD_BASE
    url = f"{base}/v1/query_two_bits"
    payload = {
        "device_token": device_token,
        "transaction_id": f"tx-{int(time.time() * 1000)}",
        "timestamp": int(time.time() * 1000),
    }
    headers = {"Authorization": f"Bearer {token_jwt}", "Content-Type": "application/json"}

    try:
        if http_client is not None:
            resp = await http_client.post(url, json=payload, headers=headers, timeout=10.0)
        else:
            async with httpx.AsyncClient(timeout=10.0) as client:
                resp = await client.post(url, json=payload, headers=headers)
        if resp.status_code != 200:
            logger.warning("Apple DeviceCheck query_two_bits returned HTTP %s", resp.status_code)
            return False
        # Apple returns HTTP 200 with plain text "Failed to find bit state" when bits have never been set
        try:
            body = resp.json()
        except ValueError:
            return False
        return bool(body.get("bit0", False))
    except Exception as exc:
        logger.warning("Apple DeviceCheck query_two_bits failed: %s", exc)
        return False


async def update_apple_devicecheck_bits(
    *,
    device_token: str,
    key_path: str,
    team_id: str,
    key_id: str,
    bit0: bool = True,
    bit1: bool = False,
    use_sandbox: bool = False,
    http_client: httpx.AsyncClient | None = None,
) -> bool:
    """Persist DeviceCheck bit0=True on Apple servers after granting initial free credits."""
    if not (device_token and key_path and team_id and key_id):
        return False
    p = Path(key_path)
    if not p.is_file():
        return False

    token_jwt = _build_apple_devicecheck_jwt(p.read_bytes(), team_id, key_id)
    base = APPLE_DEVICECHECK_DEV_BASE if use_sandbox else APPLE_DEVICECHECK_PROD_BASE
    url = f"{base}/v1/update_two_bits"
    payload = {
        "device_token": device_token,
        "transaction_id": f"tx-{int(time.time() * 1000)}",
        "timestamp": int(time.time() * 1000),
        "bit0": bool(bit0),
        "bit1": bool(bit1),
    }
    headers = {"Authorization": f"Bearer {token_jwt}", "Content-Type": "application/json"}

    try:
        if http_client is not None:
            resp = await http_client.post(url, json=payload, headers=headers, timeout=10.0)
        else:
            async with httpx.AsyncClient(timeout=10.0) as client:
                resp = await client.post(url, json=payload, headers=headers)
        return resp.status_code == 200
    except Exception as exc:
        logger.warning("Apple DeviceCheck update_two_bits failed: %s", exc)
        return False
