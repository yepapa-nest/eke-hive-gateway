from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
import uuid

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
import httpx
from httpx import ASGITransport
import pytest

from app.attestation import (
    ANDROID_KEY_ATTESTATION_OID,
    APPLE_APP_ATTEST_NONCE_OID,
    IOS_AAGUID_DEV,
    IOS_AAGUID_PROD,
    AttestationError,
    b64url_decode,
    get_apple_app_attest_roots,
    get_google_attestation_roots,
    verify_android_key_attestation,
    verify_ios_app_attest,
)
from app.config import Settings
from app.main import create_app
from app.security import hash_identity

RUN_INTEGRATION = os.getenv("EHG_RUN_INTEGRATION_TESTS") == "1"
TEST_PEPPER = "test-pepper-0123456789abcdef0123456789abcdef"
TEST_HMAC_SECRET = "test-hmac-0123456789abcdef0123456789abcdef"
TEST_ADMIN_EMAIL = "admin@example.com"
TEST_ANDROID_PKG = "com.example.testapp"
TEST_ANDROID_CERT_SHA256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
TEST_IOS_APP_ID = "TEAM123456.com.example.testapp"


# ---------- Minimal DER & CBOR Encoders for Mock Attestation Fixtures ----------

def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _der_tag(tag_class: int, constructed: bool, tag_num: int) -> bytes:
    prefix = (tag_class << 6) | (0x20 if constructed else 0)
    if tag_num < 31:
        return bytes([prefix | tag_num])
    out = []
    v = tag_num
    while v:
        out.append(v & 0x7F)
        v >>= 7
    out.reverse()
    encoded = bytes([b | 0x80 for b in out[:-1]] + [out[-1]])
    return bytes([prefix | 0x1F]) + encoded


def _der_tlv(tag_class: int, constructed: bool, tag_num: int, val: bytes) -> bytes:
    return _der_tag(tag_class, constructed, tag_num) + _der_len(len(val)) + val


def _der_int(v: int, tag_num: int = 2) -> bytes:
    if v == 0:
        raw = b"\x00"
    else:
        length = (v.bit_length() + 8) // 8
        raw = v.to_bytes(length, "big", signed=True)
    return _der_tlv(0, False, tag_num, raw)


def _der_bool(v: bool) -> bytes:
    return _der_tlv(0, False, 1, b"\xff" if v else b"\x00")


def _der_octets(v: bytes) -> bytes:
    return _der_tlv(0, False, 4, v)


def _der_seq(items: list[bytes]) -> bytes:
    return _der_tlv(0, True, 16, b"".join(items))


def _der_set(items: list[bytes]) -> bytes:
    return _der_tlv(0, True, 17, b"".join(items))


def _der_ctx(tag_num: int, inner: bytes) -> bytes:
    return _der_tlv(2, True, tag_num, inner)


def _cbor_head(mt: int, n: int) -> bytes:
    base = mt << 5
    if n < 24:
        return bytes([base | n])
    if n < 256:
        return bytes([base | 24, n])
    if n < 65536:
        return bytes([base | 25]) + n.to_bytes(2, "big")
    return bytes([base | 26]) + n.to_bytes(4, "big")


def _encode_cbor(obj) -> bytes:
    if isinstance(obj, bool):
        return b"\xf5" if obj else b"\xf4"
    if obj is None:
        return b"\xf6"
    if isinstance(obj, int):
        if obj >= 0:
            return _cbor_head(0, obj)
        return _cbor_head(1, -1 - obj)
    if isinstance(obj, (bytes, bytearray)):
        b = bytes(obj)
        return _cbor_head(2, len(b)) + b
    if isinstance(obj, str):
        b = obj.encode("utf-8")
        return _cbor_head(3, len(b)) + b
    if isinstance(obj, list):
        return _cbor_head(4, len(obj)) + b"".join(_encode_cbor(x) for x in obj)
    if isinstance(obj, dict):
        return _cbor_head(5, len(obj)) + b"".join(_encode_cbor(k) + _encode_cbor(v) for k, v in obj.items())
    raise TypeError(type(obj))


# ---------- Mock X.509 Chain & Attestation Builders ----------

def _make_ca(cn: str, issuer_cert: x509.Certificate | None = None, issuer_key=None):
    key = ec.generate_private_key(ec.SECP256R1())
    subj = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.now(timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subj)
        .issuer_name(issuer_cert.subject if issuer_cert else subj)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
    )
    cert = builder.sign(issuer_key or key, hashes.SHA256())
    return cert, key


def _build_android_key_description_der(
    *,
    challenge: bytes,
    att_sec_level: int = 2,
    km_sec_level: int = 2,
    device_locked: bool = True,
    verified_boot_state: int = 0,
    package_name: str = TEST_ANDROID_PKG,
    cert_sha256_hex: str = TEST_ANDROID_CERT_SHA256,
) -> bytes:
    pkg_info = _der_seq([_der_octets(package_name.encode("utf-8")), _der_int(1)])
    app_id_seq = _der_seq([_der_set([pkg_info]), _der_set([_der_octets(bytes.fromhex(cert_sha256_hex))])])
    sw_enforced = _der_seq([_der_ctx(709, _der_octets(app_id_seq))])

    rot_seq = _der_seq([
        _der_octets(b"\xaa" * 32),
        _der_bool(device_locked),
        _der_int(verified_boot_state, tag_num=10),
        _der_octets(b"\xbb" * 32),
    ])
    tee_enforced = _der_seq([_der_ctx(704, rot_seq)])

    return _der_seq([
        _der_int(4),
        _der_int(att_sec_level, tag_num=10),
        _der_int(41),
        _der_int(km_sec_level, tag_num=10),
        _der_octets(challenge),
        _der_octets(b""),
        sw_enforced,
        tee_enforced,
    ])


def _make_android_attestation_fixture(
    nonce_bytes: bytes,
    *,
    att_sec_level: int = 2,
    km_sec_level: int = 2,
    device_locked: bool = True,
    verified_boot_state: int = 0,
    package_name: str = TEST_ANDROID_PKG,
    cert_sha256_hex: str = TEST_ANDROID_CERT_SHA256,
    challenge_override: bytes | None = None,
    tamper_sig: bool = False,
):
    root_cert, root_key = _make_ca("Mock Android Hardware Root CA")
    inter_cert, inter_key = _make_ca("Mock Android Intermediate CA", root_cert, root_key)
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(timezone.utc)
    kd_der = _build_android_key_description_der(
        challenge=challenge_override if challenge_override is not None else nonce_bytes,
        att_sec_level=att_sec_level,
        km_sec_level=km_sec_level,
        device_locked=device_locked,
        verified_boot_state=verified_boot_state,
        package_name=package_name,
        cert_sha256_hex=cert_sha256_hex,
    )
    leaf_cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Android Keystore Key")]))
        .issuer_name(inter_cert.subject)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(hours=1))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.UnrecognizedExtension(ANDROID_KEY_ATTESTATION_OID, kd_der), critical=False)
        .sign(inter_key, hashes.SHA256())
    )
    sig = leaf_key.sign(b"wrong-nonce" if tamper_sig else nonce_bytes, ec.ECDSA(hashes.SHA256()))
    chain_b64 = [
        base64.b64encode(c.public_bytes(serialization.Encoding.DER)).decode("ascii")
        for c in (leaf_cert, inter_cert, root_cert)
    ]
    return root_cert, chain_b64, base64.b64encode(sig).decode("ascii")


def _make_ios_attestation_fixture(
    nonce_bytes: bytes,
    *,
    app_id: str = TEST_IOS_APP_ID,
    aaguid: bytes = IOS_AAGUID_PROD,
    sign_count: int = 0,
    tamper_nonce: bool = False,
    tamper_key_id: bool = False,
):
    root_cert, root_key = _make_ca("Mock Apple App Attestation Root CA")
    inter_cert, inter_key = _make_ca("Mock Apple App Attestation Intermediate CA", root_cert, root_key)
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    uncompressed = leaf_key.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    raw_key_id = hashlib.sha256(uncompressed).digest()
    used_key_id = hashlib.sha256(b"tampered").digest() if tamper_key_id else raw_key_id

    rp_id_hash = hashlib.sha256(app_id.encode("utf-8")).digest()
    auth_data = (
        rp_id_hash
        + bytes([0x40])  # AT flag
        + sign_count.to_bytes(4, "big")
        + aaguid
        + len(raw_key_id).to_bytes(2, "big")
        + raw_key_id
    )
    client_data_hash = hashlib.sha256(nonce_bytes).digest()
    expected_nonce = hashlib.sha256(auth_data + client_data_hash).digest()
    ext_nonce = b"\x00" * 32 if tamper_nonce else expected_nonce
    ext_der = _der_seq([_der_ctx(1, _der_octets(ext_nonce))])

    now = datetime.now(timezone.utc)
    leaf_cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Apple App Attest Cred")]))
        .issuer_name(inter_cert.subject)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(hours=1))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.UnrecognizedExtension(APPLE_APP_ATTEST_NONCE_OID, ext_der), critical=False)
        .sign(inter_key, hashes.SHA256())
    )
    # Apple App Attest x5c includes [leaf, intermediate] without root CA
    cbor_obj = _encode_cbor({
        "fmt": "apple-appattest",
        "attStmt": {
            "x5c": [
                leaf_cert.public_bytes(serialization.Encoding.DER),
                inter_cert.public_bytes(serialization.Encoding.DER),
            ],
            "receipt": b"mock-receipt",
        },
        "authData": auth_data,
    })
    return root_cert, base64.b64encode(used_key_id).decode("ascii"), base64.b64encode(cbor_obj).decode("ascii")


# ---------- Unit Tests (No DB/Redis Required) ----------

def test_bundled_official_root_cas_load_cleanly():
    google_roots = get_google_attestation_roots()
    apple_roots = get_apple_app_attest_roots()
    assert len(google_roots) >= 3
    assert len(apple_roots) == 1
    assert all(r.issuer == r.subject for r in google_roots)
    assert apple_roots[0].issuer == apple_roots[0].subject


def test_android_key_attestation_unit_cases():
    nonce = os.urandom(32)
    root, chain_b64, sig_b64 = _make_android_attestation_fixture(nonce)

    res = verify_android_key_attestation(
        cert_chain_b64=chain_b64,
        key_alias_sig_b64=sig_b64,
        nonce_bytes=nonce,
        allowed_packages={TEST_ANDROID_PKG},
        allowed_cert_sha256={TEST_ANDROID_CERT_SHA256},
        trusted_roots=[root],
    )
    assert res.verified is True
    assert res.integrity_level == "strongbox"
    assert len(res.key_fingerprint) == 64

    # Untrusted root rejected
    other_root, _ = _make_ca("Unrelated Root CA")
    with pytest.raises(AttestationError) as exc:
        verify_android_key_attestation(
            cert_chain_b64=chain_b64,
            key_alias_sig_b64=sig_b64,
            nonce_bytes=nonce,
            allowed_packages={TEST_ANDROID_PKG},
            allowed_cert_sha256={TEST_ANDROID_CERT_SHA256},
            trusted_roots=[other_root],
        )
    assert exc.value.code == "untrusted_cert_chain"

    # Software/emulator security level rejected
    r_sw, c_sw, s_sw = _make_android_attestation_fixture(nonce, att_sec_level=0, km_sec_level=0)
    with pytest.raises(AttestationError) as exc:
        verify_android_key_attestation(
            cert_chain_b64=c_sw,
            key_alias_sig_b64=s_sw,
            nonce_bytes=nonce,
            allowed_packages={TEST_ANDROID_PKG},
            allowed_cert_sha256={TEST_ANDROID_CERT_SHA256},
            trusted_roots=[r_sw],
        )
    assert exc.value.code == "software_attestation_rejected"

    # Unlocked bootloader rejected by default, allowed when configured
    r_ul, c_ul, s_ul = _make_android_attestation_fixture(nonce, device_locked=False, verified_boot_state=2)
    with pytest.raises(AttestationError) as exc:
        verify_android_key_attestation(
            cert_chain_b64=c_ul,
            key_alias_sig_b64=s_ul,
            nonce_bytes=nonce,
            allowed_packages={TEST_ANDROID_PKG},
            allowed_cert_sha256={TEST_ANDROID_CERT_SHA256},
            allow_unlocked_bootloader=False,
            trusted_roots=[r_ul],
        )
    assert exc.value.code == "bootloader_not_verified"
    res_ul = verify_android_key_attestation(
        cert_chain_b64=c_ul,
        key_alias_sig_b64=s_ul,
        nonce_bytes=nonce,
        allowed_packages={TEST_ANDROID_PKG},
        allowed_cert_sha256={TEST_ANDROID_CERT_SHA256},
        allow_unlocked_bootloader=True,
        trusted_roots=[r_ul],
    )
    assert res_ul.verified is True

    # Forged package rejected
    r_pkg, c_pkg, s_pkg = _make_android_attestation_fixture(nonce, package_name="com.evil.clone")
    with pytest.raises(AttestationError) as exc:
        verify_android_key_attestation(
            cert_chain_b64=c_pkg,
            key_alias_sig_b64=s_pkg,
            nonce_bytes=nonce,
            allowed_packages={TEST_ANDROID_PKG},
            allowed_cert_sha256={TEST_ANDROID_CERT_SHA256},
            trusted_roots=[r_pkg],
        )
    assert exc.value.code == "disallowed_package"

    # Forged signing cert digest rejected
    r_sig, c_sig, s_sig = _make_android_attestation_fixture(nonce, cert_sha256_hex="ff" * 32)
    with pytest.raises(AttestationError) as exc:
        verify_android_key_attestation(
            cert_chain_b64=c_sig,
            key_alias_sig_b64=s_sig,
            nonce_bytes=nonce,
            allowed_packages={TEST_ANDROID_PKG},
            allowed_cert_sha256={TEST_ANDROID_CERT_SHA256},
            trusted_roots=[r_sig],
        )
    assert exc.value.code == "disallowed_signing_cert"

    # Tampered leaf signature rejected
    r_ts, c_ts, s_ts = _make_android_attestation_fixture(nonce, tamper_sig=True)
    with pytest.raises(AttestationError) as exc:
        verify_android_key_attestation(
            cert_chain_b64=c_ts,
            key_alias_sig_b64=s_ts,
            nonce_bytes=nonce,
            allowed_packages={TEST_ANDROID_PKG},
            allowed_cert_sha256={TEST_ANDROID_CERT_SHA256},
            trusted_roots=[r_ts],
        )
    assert exc.value.code == "invalid_key_signature"


def test_ios_app_attest_unit_cases():
    nonce = os.urandom(32)
    root, key_id_b64, att_obj_b64 = _make_ios_attestation_fixture(nonce)

    res = verify_ios_app_attest(
        key_id_b64=key_id_b64,
        attestation_object_b64=att_obj_b64,
        nonce_bytes=nonce,
        allowed_app_ids={TEST_IOS_APP_ID},
        trusted_roots=[root],
    )
    assert res.verified is True
    assert res.integrity_level == "app_attest"

    # Dev AAGUID rejected unless allow_dev_attest=True
    r_dev, k_dev, o_dev = _make_ios_attestation_fixture(nonce, aaguid=IOS_AAGUID_DEV)
    with pytest.raises(AttestationError) as exc:
        verify_ios_app_attest(
            key_id_b64=k_dev,
            attestation_object_b64=o_dev,
            nonce_bytes=nonce,
            allowed_app_ids={TEST_IOS_APP_ID},
            allow_dev_attest=False,
            trusted_roots=[r_dev],
        )
    assert exc.value.code == "disallowed_aaguid"
    res_dev = verify_ios_app_attest(
        key_id_b64=k_dev,
        attestation_object_b64=o_dev,
        nonce_bytes=nonce,
        allowed_app_ids={TEST_IOS_APP_ID},
        allow_dev_attest=True,
        trusted_roots=[r_dev],
    )
    assert res_dev.verified is True and res_dev.integrity_level == "app_attest_dev"

    # Wrong App ID rejected
    r_app, k_app, o_app = _make_ios_attestation_fixture(nonce, app_id="EVILTEAM00.com.evil.app")
    with pytest.raises(AttestationError) as exc:
        verify_ios_app_attest(
            key_id_b64=k_app,
            attestation_object_b64=o_app,
            nonce_bytes=nonce,
            allowed_app_ids={TEST_IOS_APP_ID},
            trusted_roots=[r_app],
        )
    assert exc.value.code == "disallowed_app_id"

    # Non-zero signCount rejected
    r_sc, k_sc, o_sc = _make_ios_attestation_fixture(nonce, sign_count=1)
    with pytest.raises(AttestationError) as exc:
        verify_ios_app_attest(
            key_id_b64=k_sc,
            attestation_object_b64=o_sc,
            nonce_bytes=nonce,
            allowed_app_ids={TEST_IOS_APP_ID},
            trusted_roots=[r_sc],
        )
    assert exc.value.code == "invalid_sign_count"

    # Nonce mismatch rejected
    r_nm, k_nm, o_nm = _make_ios_attestation_fixture(nonce, tamper_nonce=True)
    with pytest.raises(AttestationError) as exc:
        verify_ios_app_attest(
            key_id_b64=k_nm,
            attestation_object_b64=o_nm,
            nonce_bytes=nonce,
            allowed_app_ids={TEST_IOS_APP_ID},
            trusted_roots=[r_nm],
        )
    assert exc.value.code == "nonce_mismatch"

    # key_id mismatch rejected
    r_km, k_km, o_km = _make_ios_attestation_fixture(nonce, tamper_key_id=True)
    with pytest.raises(AttestationError) as exc:
        verify_ios_app_attest(
            key_id_b64=k_km,
            attestation_object_b64=o_km,
            nonce_bytes=nonce,
            allowed_app_ids={TEST_IOS_APP_ID},
            trusted_roots=[r_km],
        )
    assert exc.value.code == "key_id_mismatch"


# ---------- Integration Tests (PostgreSQL + Redis) ----------

def _make_attestation_settings(tmp_path, *, daily_ip_limit: int = 10, dc_key_path: str = "") -> Settings:
    base = Settings()
    return Settings(
        _env_file=None,
        database_url=os.getenv("DATABASE_URL", base.database_url),
        redis_url=os.getenv("REDIS_URL", base.redis_url),
        gateway_node_id="test-att-node",
        gateway_public_url="https://gateway.example.com",
        default_upstream_url="http://127.0.0.1:8001",
        default_worker_id="worker-att-test",
        default_worker_name="Attestation Test Worker",
        identity_pepper=TEST_PEPPER,
        key_issue_hmac_secret=TEST_HMAC_SECRET,
        key_issue_require_hmac=True,
        key_issue_daily_new_accounts_per_ip=daily_ip_limit,
        android_allowed_packages=TEST_ANDROID_PKG,
        android_allowed_cert_sha256=TEST_ANDROID_CERT_SHA256,
        ios_allowed_app_ids=TEST_IOS_APP_ID,
        apple_devicecheck_key_path=dc_key_path,
        apple_team_id="TEAM123456" if dc_key_path else "",
        apple_key_id="KEYID12345" if dc_key_path else "",
        admin_allowed_email=TEST_ADMIN_EMAIL,
        admin_trust_proxy_email=True,
        admin_internal_token="test-admin-token-0123456789abcdef",
        log_dir=str(tmp_path / "logs"),
    )


@pytest.mark.skipif(not RUN_INTEGRATION, reason="Set EHG_RUN_INTEGRATION_TESTS=1 to run Redis/PostgreSQL tests")
@pytest.mark.asyncio
async def test_android_attestation_replay_and_claimed_grants_integration(tmp_path):
    cfg = _make_attestation_settings(tmp_path)
    app = create_app(cfg)
    dev_id = f"att-android-{uuid.uuid4().hex[:12]}"
    dev_hash = hash_identity(TEST_PEPPER, "device", dev_id)
    created_accounts: list[str] = []
    test_ip = f"198.51.100.{uuid.uuid4().int % 200 + 10}"

    async with app.router.lifespan_context(app):
        try:
            async with httpx.AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as client:
                hdrs = {"X-Real-IP": test_ip}

                # 1) Request challenge
                r_chg = await client.post("/v1/keys/challenge", headers=hdrs, json={"platform": "android", "device_id": dev_id})
                assert r_chg.status_code == 200
                chg = r_chg.json()
                assert chg["challenge_id"].startswith("chg_")
                assert chg["expires_in"] == 120
                raw_nonce = b64url_decode(chg["nonce"])
                assert len(raw_nonce) == 32

                # 2) Valid Android Key Attestation issues key WITHOUT HMAC headers
                root, chain_b64, sig_b64 = _make_android_attestation_fixture(raw_nonce)
                app.state.gw.android_attestation_roots = [root]
                issue_body = {
                    "device_id": dev_id,
                    "platform": "android",
                    "app_version": "1.3.151",
                    "label": "auto-android",
                    "attestation": {
                        "type": "android_key_attestation",
                        "challenge_id": chg["challenge_id"],
                        "nonce": chg["nonce"],
                        "android": {
                            "cert_chain": chain_b64,
                            "key_alias_sig": sig_b64,
                        },
                    },
                }
                r_iss = await client.post("/v1/keys/issue", headers=hdrs, json=issue_body)
                assert r_iss.status_code == 200, r_iss.text
                d1 = r_iss.json()
                created_accounts.append(d1["account_id"])
                assert d1["attestation_verified"] is True
                assert d1["default_model"] == "qwen4-assistant"
                assert d1["quota_credits"] > 0
                assert d1["api_key"].startswith("ehg_live_")

                # 3) Nonce replay must be rejected (401)
                r_replay = await client.post("/v1/keys/issue", headers=hdrs, json=issue_body)
                assert r_replay.status_code == 401
                assert r_replay.json()["error"]["code"] == "attestation_challenge_invalid"

                # 4) Forged package rejected in strict mode (403)
                r_chg2 = await client.post("/v1/keys/challenge", headers=hdrs, json={"platform": "android", "device_id": dev_id})
                chg2 = r_chg2.json()
                r_bad, c_bad, s_bad = _make_android_attestation_fixture(b64url_decode(chg2["nonce"]), package_name="com.forged.app")
                app.state.gw.android_attestation_roots = [r_bad]
                r_forged = await client.post(
                    "/v1/keys/issue",
                    headers=hdrs,
                    json={
                        "device_id": dev_id,
                        "platform": "android",
                        "attestation": {
                            "type": "android_key_attestation",
                            "challenge_id": chg2["challenge_id"],
                            "nonce": chg2["nonce"],
                            "android": {"cert_chain": c_bad, "key_alias_sig": s_bad},
                        },
                    },
                )
                assert r_forged.status_code == 403
                assert r_forged.json()["error"]["code"] == "disallowed_package"

                # 5) Delete account permanently, then re-register same device -> claimed_grants blocks free grant (quota=0)
                r_del = await client.delete("/v1/me", headers={"Authorization": f"Bearer {d1['api_key']}"})
                assert r_del.status_code == 200 and r_del.json()["ok"] is True

                r_chg3 = await client.post("/v1/keys/challenge", headers=hdrs, json={"platform": "android", "device_id": dev_id})
                chg3 = r_chg3.json()
                r_ok3, c_ok3, s_ok3 = _make_android_attestation_fixture(b64url_decode(chg3["nonce"]))
                app.state.gw.android_attestation_roots = [r_ok3]
                r_rejoin = await client.post(
                    "/v1/keys/issue",
                    headers=hdrs,
                    json={
                        "device_id": dev_id,
                        "platform": "android",
                        "attestation": {
                            "type": "android_key_attestation",
                            "challenge_id": chg3["challenge_id"],
                            "nonce": chg3["nonce"],
                            "android": {"cert_chain": c_ok3, "key_alias_sig": s_ok3},
                        },
                    },
                )
                assert r_rejoin.status_code == 200, r_rejoin.text
                d2 = r_rejoin.json()
                created_accounts.append(d2["account_id"])
                assert d2["account_id"] != d1["account_id"]
                assert d2["is_new_account"] is True
                assert d2["quota_credits"] == 0
                assert d2["attestation_verified"] is True
        finally:
            async with app.state.gw.db.pool.acquire() as conn:
                for aid in created_accounts:
                    await conn.execute("DELETE FROM usage_ledger WHERE account_id = $1", aid)
                    await conn.execute("DELETE FROM accounts WHERE account_id = $1", aid)
                await conn.execute("DELETE FROM claimed_grants WHERE grant_key_hash = $1", f"device:{dev_hash}")
                await conn.execute("DELETE FROM workers WHERE worker_id = $1", cfg.default_worker_id)


@pytest.mark.skipif(not RUN_INTEGRATION, reason="Set EHG_RUN_INTEGRATION_TESTS=1 to run Redis/PostgreSQL tests")
@pytest.mark.asyncio
async def test_ios_app_attest_devicecheck_and_daily_ip_cap(tmp_path):
    # Generate temporary ES256 .p8 key for mock Apple DeviceCheck JWT signing
    dc_key = ec.generate_private_key(ec.SECP256R1())
    dc_key_file = tmp_path / "devicecheck.p8"
    dc_key_file.write_bytes(
        dc_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )

    cfg = _make_attestation_settings(tmp_path, daily_ip_limit=2, dc_key_path=str(dc_key_file))
    app = create_app(cfg)
    dc_calls: list[tuple[str, dict]] = []
    dc_bit0_state = {"claimed": False}

    async def mock_dc_handler(req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content.decode("utf-8"))
        dc_calls.append((req.url.path, body))
        if req.url.path.endswith("/v1/query_two_bits"):
            if dc_bit0_state["claimed"]:
                return httpx.Response(200, json={"bit0": True, "bit1": False, "last_update_time": "2026-12"})
            return httpx.Response(200, text="Failed to find bit state")
        if req.url.path.endswith("/v1/update_two_bits"):
            dc_bit0_state["claimed"] = bool(body.get("bit0"))
            return httpx.Response(200, text="")
        return httpx.Response(404)

    test_ip = f"203.0.113.{uuid.uuid4().int % 200 + 10}"
    dev1 = f"att-ios-1-{uuid.uuid4().hex[:10]}"
    dev2 = f"att-ios-2-{uuid.uuid4().hex[:10]}"
    dev3 = f"att-ios-3-{uuid.uuid4().hex[:10]}"
    dev_hashes = [hash_identity(TEST_PEPPER, "device", d) for d in (dev1, dev2, dev3)]
    created_accounts: list[str] = []

    async with app.router.lifespan_context(app):
        await app.state.gw.http_client.aclose()
        app.state.gw.http_client = httpx.AsyncClient(transport=httpx.MockTransport(mock_dc_handler))

        try:
            async with httpx.AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as client:
                hdrs = {"X-Real-IP": test_ip}

                async def _issue_ios(dev: str, dc_tok: str):
                    rc = await client.post("/v1/keys/challenge", headers=hdrs, json={"platform": "ios", "device_id": dev})
                    assert rc.status_code == 200
                    chg = rc.json()
                    root, kid_b64, obj_b64 = _make_ios_attestation_fixture(b64url_decode(chg["nonce"]))
                    app.state.gw.ios_attestation_roots = [root]
                    return await client.post(
                        "/v1/keys/issue",
                        headers=hdrs,
                        json={
                            "device_id": dev,
                            "platform": "ios",
                            "app_version": "1.3.151",
                            "attestation": {
                                "type": "ios_app_attest",
                                "challenge_id": chg["challenge_id"],
                                "nonce": chg["nonce"],
                                "ios": {
                                    "key_id": kid_b64,
                                    "attestation_object": obj_b64,
                                    "device_check_token": dc_tok,
                                },
                            },
                        },
                    )

                # 1) First brand-new iOS device: DeviceCheck bit0 unset -> receives free quota and sets bit0=True
                r1 = await _issue_ios(dev1, "mock-dc-token-1")
                assert r1.status_code == 200, r1.text
                j1 = r1.json()
                created_accounts.append(j1["account_id"])
                assert j1["attestation_verified"] is True
                assert j1["quota_credits"] > 0
                assert any(p.endswith("/v1/update_two_bits") and b.get("bit0") is True for p, b in dc_calls)

                # 2) Factory-reset device (new device_id, but Apple DeviceCheck bit0=True) -> quota_credits == 0
                r2 = await _issue_ios(dev2, "mock-dc-token-after-reset")
                assert r2.status_code == 200, r2.text
                j2 = r2.json()
                created_accounts.append(j2["account_id"])
                assert j2["attestation_verified"] is True
                assert j2["is_new_account"] is True
                assert j2["quota_credits"] == 0

                # 3) Third brand-new account from same IP exceeds daily_ip_limit=2 -> 429
                r3 = await _issue_ios(dev3, "mock-dc-token-3")
                assert r3.status_code == 429
                assert r3.json()["error"]["code"] == "daily_new_account_limit_exceeded"

                # 4) Existing device re-issuing a key is NOT blocked by daily new-account IP cap
                r1_re = await _issue_ios(dev1, "mock-dc-token-reissue")
                assert r1_re.status_code == 200
                assert r1_re.json()["account_id"] == j1["account_id"]
        finally:
            async with app.state.gw.db.pool.acquire() as conn:
                for aid in created_accounts:
                    await conn.execute("DELETE FROM usage_ledger WHERE account_id = $1", aid)
                    await conn.execute("DELETE FROM accounts WHERE account_id = $1", aid)
                for dh in dev_hashes:
                    await conn.execute("DELETE FROM claimed_grants WHERE grant_key_hash = $1", f"device:{dh}")
                await conn.execute("DELETE FROM workers WHERE worker_id = $1", cfg.default_worker_id)
