"""Self Service: downloading an EDR package (signed TMGS Agent RC8 installer + per-device profile).

Real routers, real in-memory database, a fake release directory and a throwaway CA; only token
decoding, user lookup and the audit writer are replaced (the harness of
``test_self_service_edr_packages.py``).

Pinned here:
- tenancy: another customer's package is a 404, the same answer as an unknown id, never audited;
- a revoked or expired package is a 410, audited as a failure;
- the profile is exactly what RC8's ``Build.ps1`` / ``Program.cs`` / ``launcher.py`` accept:
  ``TMGS1``, group, device name, one public CA certificate; never a password or a private key;
- the installer inside the ZIP is byte-identical to the release, and its SHA-256 is the one in
  ``RELEASES.json`` (and in ``DOC-TRUOC.txt``); a tampered or resized installer is never served;
- the Linux ZIP carries the detached ``.run.p7s``; the guide ships in every ZIP;
- with ``SELF_SERVICE_EDR_REAL_RELEASE_DIR`` set, the same check runs on the real RC8 files.

Run with: cd backend && python -m pytest tests/test_self_service_edr_download.py
"""

import hashlib
import io
import json
import os
import re
import zipfile
from datetime import datetime
from datetime import timedelta
from datetime import timezone
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from app.self_service.services import edr_packages as service
from app.self_service.services import edr_release
from tests.test_self_service_edr_packages import add_package
from tests.test_self_service_edr_packages import as_user
from tests.test_self_service_edr_packages import call

BASE = "/self_service/edr_packages"
EXE = "TMGS-Agent-EDR-RC8.exe"
RUN = "TMGS-Agent-EDR-RC8.run"
GUIDE = "TMGS-Agent-EDR-RC8-Huong-dan.txt"

# Windows/Build.ps1 of RC8, translated from .NET (\A ... \z) to Python.
BUILD_PS1_PROFILE = re.compile(
    rb"\ATMGS1\n[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\n[A-Za-z0-9][A-Za-z0-9_.-]{1,127}\n"
    rb"-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----\r?\n?\Z",
)


def _certificate(ca: bool = True, days: int = 365):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "TMGS Test Enrollment CA")])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    pem = cert.public_bytes(serialization.Encoding.PEM)
    pin = hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()
    key_pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    return pem, pin, key_pem


@pytest.fixture(scope="module")
def ca():
    return _certificate()


@pytest.fixture(autouse=True)
def _fresh_digests():
    edr_release.clear_digest_cache()
    yield
    edr_release.clear_digest_cache()


@pytest.fixture
def release(tmp_path, monkeypatch, ca):
    """A release directory shaped like RC8, with small random installers."""
    directory = tmp_path / "release"
    directory.mkdir()
    exe, run = os.urandom(300_000), os.urandom(200_000)
    (directory / EXE).write_bytes(exe)
    (directory / RUN).write_bytes(run)
    (directory / (RUN + ".p7s")).write_bytes(b"0\x82detached-cms-signature")
    (directory / GUIDE).write_bytes("﻿Hướng dẫn cài TMGS Agent EDR RC8\r\n".encode("utf-8"))
    index = {
        "linux": {"name": RUN, "sha256": hashlib.sha256(run).hexdigest(), "bytes": len(run)},
        "windows-x64": {"name": EXE, "sha256": hashlib.sha256(exe).hexdigest(), "bytes": len(exe)},
    }
    # PowerShell writes it with CRLF and may add a BOM.
    (directory / "RELEASES.json").write_bytes(b"\xef\xbb\xbf" + json.dumps(index, indent=4).replace("\n", "\r\n").encode())
    pem, pin, _ = ca
    (tmp_path / "ca.pem").write_bytes(pem)
    monkeypatch.setenv(edr_release.RELEASE_DIR_ENV, str(directory))
    monkeypatch.setenv(edr_release.CA_ENV, str(tmp_path / "ca.pem"))
    monkeypatch.setenv(edr_release.CA_PIN_ENV, pin)
    monkeypatch.setenv(edr_release.WORK_DIR_ENV, str(tmp_path))
    return directory, index


def download(client, package_id="PKG-TESTTEST", user="jane", **params):
    return client.get(f"{BASE}/{package_id}/download", params=params, headers=as_user(user))


def _zip(response) -> zipfile.ZipFile:
    return zipfile.ZipFile(io.BytesIO(response.content))


# ── profile format ────────────────────────────────────────────────────────────


def test_the_profile_is_what_rc8_accepts_and_holds_no_secret(ca):
    pem, pin, _ = ca
    parsed = edr_release.parse_ca(pem, pin)
    profile = edr_release.profile_bytes("KH_DEMO", "LAB-PC01", parsed)
    assert BUILD_PS1_PROFILE.match(profile)
    assert edr_release.PROFILE_RE.fullmatch(profile)
    assert profile.startswith(b"TMGS1\nKH_DEMO\nLAB-PC01\n-----BEGIN CERTIFICATE-----\n")
    assert profile.count(b"-----BEGIN CERTIFICATE-----") == 1
    profile.decode("ascii")
    for secret in (b"PRIVATE KEY", b"password", b"secret", b"mat khau"):
        assert secret.lower() not in profile.lower()
    assert len(profile) <= edr_release.MAX_PROFILE


@pytest.mark.parametrize(
    "group,device",
    [
        ("_servers", "LAB-PC01"),
        ("-x", "LAB-PC01"),
        ("a b", "LAB-PC01"),
        ("nhóm", "LAB-PC01"),
        ("g" * 65, "LAB-PC01"),
        ("KH", "x"),
        ("KH", "a b"),
        ("KH", ""),
    ],
)
def test_the_profile_refuses_what_the_installer_would_refuse(ca, group, device):
    parsed = edr_release.parse_ca(ca[0], ca[1])
    with pytest.raises(edr_release.ProfileError):
        edr_release.profile_bytes(group, device, parsed)


def test_the_ca_must_be_one_pinned_public_ca_certificate(ca):
    pem, pin, key_pem = ca
    assert edr_release.parse_ca(pem, pin.upper()).sha256 == pin
    with pytest.raises(edr_release.ReleaseError, match="does not match"):
        edr_release.parse_ca(pem, "0" * 64)
    with pytest.raises(edr_release.ReleaseError):
        edr_release.parse_ca(pem, "")
    with pytest.raises(edr_release.ReleaseError, match="exactly one"):
        edr_release.parse_ca(pem + key_pem, pin)
    with pytest.raises(edr_release.ReleaseError, match="exactly one"):
        edr_release.parse_ca(pem + pem, pin)
    leaf, leaf_pin, _ = _certificate(ca=False)
    with pytest.raises(edr_release.ReleaseError, match="not a CA"):
        edr_release.parse_ca(leaf, leaf_pin)
    with pytest.raises(edr_release.ReleaseError, match="validity"):
        edr_release.parse_ca(pem, pin, now=datetime.now(timezone.utc).timestamp() + 400 * 86400)


# ── the ZIP ───────────────────────────────────────────────────────────────────


def test_windows_zip_carries_the_unchanged_installer_profile_guide_and_hashes(release, ca):
    directory, index = release

    async def scenario(client, rec):
        await add_package(rec.db, platform="windows", arch="x64", group="servers")
        return rec, await download(client)

    rec, response = call(scenario)
    assert response.status_code == 200, response.text
    assert response.headers["content-type"] == "application/zip"
    assert response.headers["cache-control"] == "no-store"
    assert 'filename="TMGS-Agent-EDR-RC8-PKG-TESTTEST-PKG-TESTTEST.zip"' in response.headers["content-disposition"]
    assert int(response.headers["content-length"]) == len(response.content)
    archive = _zip(response)
    assert sorted(archive.namelist()) == sorted([EXE, "tmgs-profile.tmgs", GUIDE, "DOC-TRUOC.txt"])

    installer = archive.read(EXE)
    assert installer == (directory / EXE).read_bytes(), "the signed installer must not change by a single byte"
    assert hashlib.sha256(installer).hexdigest() == index["windows-x64"]["sha256"]
    assert archive.getinfo(EXE).compress_type == zipfile.ZIP_STORED

    profile = archive.read("tmgs-profile.tmgs")
    assert BUILD_PS1_PROFILE.match(profile)
    assert profile.startswith(b"TMGS1\nservers\nPKG-TESTTEST\n")
    assert archive.read(GUIDE) == (directory / GUIDE).read_bytes()

    readme = archive.read("DOC-TRUOC.txt").decode("utf-8-sig")
    assert f"{index['windows-x64']['sha256']}  {EXE}" in readme
    assert f"{hashlib.sha256(profile).hexdigest()}  tmgs-profile.tmgs" in readme
    assert ca[1] in readme
    assert "PKG-TESTTEST" in readme and "servers" in readme

    audit = rec.audit.await_args.kwargs
    assert audit["action"].value == "self_service.edr_package_download"
    assert audit["result"].value == "success"
    assert (audit["actor_username"], audit["customer_code"], audit["entity_id"]) == ("jane", "ACME", "PKG-TESTTEST")
    assert audit["new_value"]["sha256"][EXE] == index["windows-x64"]["sha256"]


@pytest.mark.parametrize("arch", ["x64", "arm64"])
def test_linux_zip_carries_the_run_and_its_detached_signature(release, arch):
    directory, index = release

    async def scenario(client, rec):
        await add_package(rec.db, platform="linux", arch=arch)
        return await download(client, device="web-01.acme")

    response = call(scenario)
    assert response.status_code == 200, response.text
    archive = _zip(response)
    assert sorted(archive.namelist()) == sorted([RUN, RUN + ".p7s", "tmgs-profile.tmgs", GUIDE, "DOC-TRUOC.txt"])
    assert hashlib.sha256(archive.read(RUN)).hexdigest() == index["linux"]["sha256"]
    assert archive.read(RUN + ".p7s") == (directory / (RUN + ".p7s")).read_bytes()
    assert (archive.getinfo(RUN).external_attr >> 16) & 0o777 == 0o755
    assert archive.read("tmgs-profile.tmgs").startswith(b"TMGS1\nACME\nweb-01.acme\n")
    readme = archive.read("DOC-TRUOC.txt").decode("utf-8-sig")
    assert f"{hashlib.sha256(archive.read(RUN + '.p7s')).hexdigest()}  {RUN}.p7s" in readme


def test_a_bad_device_name_is_a_422(release):
    async def scenario(client, rec):
        await add_package(rec.db, platform="windows", arch="x64")
        return [await download(client, device=bad) for bad in ("x", "a b", "-lead", "n" * 129)]

    assert [r.status_code for r in call(scenario)] == [422] * 4


# ── tenancy and package state ─────────────────────────────────────────────────


def test_another_customers_package_is_a_404_like_an_unknown_one(release):
    async def scenario(client, rec):
        await add_package(rec.db, id="PKG-GGGGGGGG", customer_code="GLOBEX", platform="windows", arch="x64")
        foreign = await download(client, "PKG-GGGGGGGG", user="jane")
        unknown = await download(client, "PKG-NOPENOPE", user="jane")
        own = await download(client, "PKG-GGGGGGGG", user="globex_jane")
        by_analyst = await download(client, "PKG-GGGGGGGG", user="ana")
        refused = await download(client, "PKG-GGGGGGGG", user="cron")
        return rec, foreign, unknown, own, by_analyst, refused

    rec, foreign, unknown, own, by_analyst, refused = call(scenario)
    assert foreign.status_code == 404 and unknown.status_code == 404
    assert foreign.json() == unknown.json()
    assert own.status_code == 200 and by_analyst.status_code == 200
    assert refused.status_code == 403
    # Only the two real downloads are audited; the 404s and the 403 leave no row.
    assert rec.audit.await_count == 2
    assert {c.kwargs["actor_username"] for c in rec.audit.await_args_list} == {"globex_jane", "ana"}


def test_a_revoked_or_expired_package_is_a_410_and_audited(release):
    async def scenario(client, rec):
        now = datetime.utcnow().replace(microsecond=0)
        await add_package(rec.db, id="PKG-REVOKEDD", platform="windows", arch="x64", revoked_at=now, revoked_by="ana")
        await add_package(rec.db, id="PKG-EXPIREDD", platform="windows", arch="x64", expires_at=now - timedelta(seconds=1))
        return rec, await download(client, "PKG-REVOKEDD"), await download(client, "PKG-EXPIREDD")

    rec, revoked, expired = call(scenario)
    assert revoked.status_code == 410 and expired.status_code == 410
    assert revoked.json() != expired.json()
    assert "application/zip" not in revoked.headers.get("content-type", "")
    assert [c.kwargs["result"].value for c in rec.audit.await_args_list] == ["failure", "failure"]
    assert [c.kwargs["details"] for c in rec.audit.await_args_list] == ["package revoked", "package expired"]


@pytest.mark.parametrize("platform,arch", [("macos", "arm64"), ("windows", "x86"), ("windows", "arm64")])
def test_a_platform_without_an_rc8_installer_is_a_409(release, platform, arch):
    async def scenario(client, rec):
        await add_package(rec.db, platform=platform, arch=arch)
        return await download(client)

    assert call(scenario).status_code == 409


def test_a_group_the_installer_refuses_is_a_409(release):
    async def scenario(client, rec):
        await add_package(rec.db, platform="windows", arch="x64", group="_servers")
        return rec, await download(client)

    rec, response = call(scenario)
    assert response.status_code == 409
    assert rec.audit.await_args.kwargs["result"].value == "failure"


# ── the release on the server ─────────────────────────────────────────────────


@pytest.mark.parametrize("tamper", ["flip", "resize", "missing", "symlink"])
def test_an_installer_that_does_not_match_releases_json_is_never_served(release, tamper):
    directory, _ = release
    exe = directory / EXE
    data = bytearray(exe.read_bytes())
    if tamper == "flip":
        data[1000] ^= 0xFF
        exe.write_bytes(bytes(data))
    elif tamper == "resize":
        exe.write_bytes(bytes(data) + b"\0")
    elif tamper == "missing":
        exe.unlink()
    else:
        real = directory / "real.exe"
        exe.rename(real)
        exe.symlink_to(real)

    async def scenario(client, rec):
        await add_package(rec.db, platform="windows", arch="x64")
        return rec, await download(client)

    rec, response = call(scenario)
    assert response.status_code == 503, response.text
    assert "application/zip" not in response.headers.get("content-type", "")
    assert rec.audit.await_args.kwargs["result"].value == "failure"


def test_a_cached_digest_does_not_outlive_a_change_to_the_file(release):
    directory, index = release
    entry = edr_release.load_index(directory)["windows-x64"]
    edr_release.open_installer(directory, entry).close()
    data = bytearray((directory / EXE).read_bytes())
    data[0] ^= 0xFF
    (directory / EXE).write_bytes(bytes(data))  # same size, new ctime
    with pytest.raises(edr_release.ReleaseError, match="SHA-256"):
        edr_release.open_installer(directory, entry)


@pytest.mark.parametrize("unset", [edr_release.RELEASE_DIR_ENV, edr_release.CA_ENV, edr_release.CA_PIN_ENV])
def test_missing_configuration_is_a_503(release, monkeypatch, unset):
    monkeypatch.delenv(unset)

    async def scenario(client, rec):
        await add_package(rec.db, platform="windows", arch="x64")
        return await download(client)

    response = call(scenario)
    assert response.status_code == 503
    # The caller learns nothing about the server's paths or hashes.
    assert "SELF_SERVICE" not in response.text and "/" not in response.json().get("detail", "")


@pytest.mark.parametrize(
    "index",
    [
        {"windows-x64": {"name": "../TMGS-Agent-EDR-RC8.exe", "sha256": "a" * 64, "bytes": 1}},
        {"windows-x64": {"name": EXE, "sha256": "not-a-hash", "bytes": 1}},
        {"windows-x64": {"name": EXE, "sha256": "a" * 64, "bytes": 0}},
        ["not", "an", "object"],
    ],
)
def test_a_malformed_releases_json_is_refused(release, index):
    directory, _ = release
    (directory / "RELEASES.json").write_text(json.dumps(index))
    with pytest.raises(edr_release.ReleaseError):
        edr_release.load_index(directory)


def test_downloads_are_capped_while_two_builds_run(release, monkeypatch):
    class Busy:
        def locked(self):
            return True

    monkeypatch.setattr(service, "_build_slots", Busy())

    async def scenario(client, rec):
        await add_package(rec.db, platform="windows", arch="x64")
        return await download(client)

    assert call(scenario).status_code == 429


# ── the real RC8 release ──────────────────────────────────────────────────────


@pytest.mark.skipif(
    not os.getenv("SELF_SERVICE_EDR_REAL_RELEASE_DIR"), reason="set SELF_SERVICE_EDR_REAL_RELEASE_DIR to the real RC8 release"
)
@pytest.mark.parametrize("platform_key", ["windows-x64", "linux"])
def test_the_real_rc8_installers_go_into_the_zip_unchanged(tmp_path, monkeypatch, ca, platform_key):
    real = Path(os.environ["SELF_SERVICE_EDR_REAL_RELEASE_DIR"])
    pem, pin, _ = ca
    (tmp_path / "ca.pem").write_bytes(pem)
    monkeypatch.setenv(edr_release.RELEASE_DIR_ENV, str(real))
    monkeypatch.setenv(edr_release.CA_ENV, str(tmp_path / "ca.pem"))
    monkeypatch.setenv(edr_release.CA_PIN_ENV, pin)
    monkeypatch.setenv(edr_release.WORK_DIR_ENV, str(tmp_path))
    index = json.loads((real / "RELEASES.json").read_bytes().decode("utf-8-sig"))
    bundle = edr_release.build_bundle(
        platform_key=platform_key,
        package_id="PKG-TESTTEST",
        customer_code="ACME",
        group="ACME",
        device_name="LAB-PC01",
        expires_at="2026-12-25T00:00:00+00:00",
    )
    with bundle.file, zipfile.ZipFile(bundle.file) as archive:
        name = index[platform_key]["name"]
        digest = hashlib.sha256()
        with archive.open(name) as member:
            for chunk in iter(lambda: member.read(1 << 20), b""):
                digest.update(chunk)
        assert digest.hexdigest() == index[platform_key]["sha256"]
        assert archive.getinfo(name).file_size == index[platform_key]["bytes"]
        assert f"{index[platform_key]['sha256']}  {name}" in archive.read("DOC-TRUOC.txt").decode("utf-8-sig")
        if name.endswith(".run"):
            assert archive.read(name + ".p7s") == (real / (name + ".p7s")).read_bytes()
