"""The signed TMGS Agent EDR release a Self Service package downloads (option A of the RC8 design).

One shared installer per platform, built and signed once (Authenticode for the .exe, a detached
CMS signature ``.run.p7s`` for the .run), plus a small per-device profile ``tmgs-profile.tmgs``
next to it in one ZIP. The backend never rebuilds or edits an installer: it copies the exact
bytes, so the signature and the published SHA-256 stay valid.

The release lives outside the repository, in ``SELF_SERVICE_EDR_RELEASE_DIR``:

    RELEASES.json                       {"windows-x64": {"name", "sha256", "bytes"}, "linux": {...}}
    TMGS-Agent-EDR-RC8.exe
    TMGS-Agent-EDR-RC8.run
    TMGS-Agent-EDR-RC8.run.p7s          detached signature of the .run, shipped with it
    TMGS-Agent-EDR-RC8-Huong-dan.txt    the installation guide, shipped in every ZIP

An installer is served only when its size and SHA-256 match ``RELEASES.json``. The public
enrollment CA comes from ``SELF_SERVICE_EDR_ENROLLMENT_CA`` (a PEM file) and is pinned by
``SELF_SERVICE_EDR_ENROLLMENT_CA_SHA256`` (SHA-256 of its DER). The profile holds the group, the
device name and that public certificate only: never a password, which TMGS hands out separately.

Profile format, as RC8 checks it (``windows/Build.ps1``, ``Program.cs``, ``build/launcher.py``)::

    TMGS1\\n<group>\\n<device name>\\n-----BEGIN CERTIFICATE-----\\n...\\n-----END CERTIFICATE-----\\n
"""

import base64
import hashlib
import hmac
import json
import os
import re
import ssl
import stat
import tempfile
import threading
import time
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO
from typing import Dict
from typing import Optional
from typing import Tuple

RELEASE_DIR_ENV = "SELF_SERVICE_EDR_RELEASE_DIR"
CA_ENV = "SELF_SERVICE_EDR_ENROLLMENT_CA"
CA_PIN_ENV = "SELF_SERVICE_EDR_ENROLLMENT_CA_SHA256"
WORK_DIR_ENV = "SELF_SERVICE_EDR_WORK_DIR"

INDEX_NAME = "RELEASES.json"
PROFILE_NAME = "tmgs-profile.tmgs"
README_NAME = "DOC-TRUOC.txt"
GUIDE_SUFFIX = "-Huong-dan.txt"
SIGNATURE_SUFFIX = ".p7s"

# What the installers accept (Build.ps1, Program.cs, launcher.py, tmgs-agent.sh).
PROFILE_GROUP_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
PROFILE_DEVICE_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{1,127}")
PROFILE_RE = re.compile(
    rb"TMGS1\n([A-Za-z0-9][A-Za-z0-9_.-]{0,63})\n([A-Za-z0-9][A-Za-z0-9_.-]{1,127})\n"
    rb"(-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----\r?\n?)",
)
MAX_PROFILE = 65756  # the installers refuse a larger profile
MAX_CA = 65536
MAX_INSTALLER = 1100 * 1024 * 1024
MAX_SMALL_FILE = 1024 * 1024
# A release file name: a plain name, never a path.
FILE_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
SHA256_RE = re.compile(r"[0-9a-f]{64}")
CHUNK = 1 << 20
# Fixed ZIP timestamps, so the same inputs give the same archive.
ZIP_TIME = (2026, 1, 1, 0, 0, 0)


class ReleaseError(Exception):
    """The release or the CA on the server is missing or does not match: never the caller's fault."""


class ProfileError(ValueError):
    """The package's group or the device name cannot go into a profile the installer accepts."""


@dataclass(frozen=True)
class ReleaseFile:
    name: str
    sha256: str
    size: int


@dataclass(frozen=True)
class EnrollmentCa:
    pem: bytes  # canonical PEM, LF line ends
    sha256: str  # SHA-256 of the DER, lower case


def release_key(platform: str, arch: str) -> Optional[str]:
    """The ``RELEASES.json`` entry for a package, or None when RC8 has no installer for it.

    RC8 ships one Windows x64 EXE and one Linux RUN that carries both the x86_64 and the
    aarch64 payloads. Windows x86 and arm64 and macOS have no installer yet.
    """
    if platform == "windows" and arch == "x64":
        return "windows-x64"
    if platform == "linux" and arch in ("x64", "arm64"):
        return "linux"
    return None


def release_dir() -> Path:
    raw = os.getenv(RELEASE_DIR_ENV, "").strip()
    if not raw:
        raise ReleaseError(f"{RELEASE_DIR_ENV} is not set")
    path = Path(raw)
    if not path.is_absolute() or not path.is_dir():
        raise ReleaseError(f"{RELEASE_DIR_ENV}={raw!r} is not an absolute directory")
    return path


def _open_regular(path: Path, maximum: int) -> Tuple[BinaryIO, os.stat_result]:
    """Open a regular file that is not a link, within ``maximum`` bytes."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    except OSError as exc:
        raise ReleaseError(f"cannot open {path.name}: {exc.strerror}") from exc
    handle = os.fdopen(fd, "rb")
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= maximum:
        handle.close()
        raise ReleaseError(f"{path.name} is not a regular file of an acceptable size")
    return handle, info


def _read_small(path: Path, maximum: int = MAX_SMALL_FILE) -> bytes:
    handle, info = _open_regular(path, maximum)
    with handle:
        data = handle.read(maximum + 1)
    if len(data) != info.st_size:
        raise ReleaseError(f"{path.name} changed while being read")
    return data


def load_index(directory: Path) -> Dict[str, ReleaseFile]:
    """``RELEASES.json``, checked: plain file names, 64-hex SHA-256, positive sizes."""
    try:
        raw = json.loads(_read_small(directory / INDEX_NAME).decode("utf-8-sig"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ReleaseError(f"{INDEX_NAME} is not valid JSON") from exc
    if not isinstance(raw, dict):
        raise ReleaseError(f"{INDEX_NAME} is not an object")
    index: Dict[str, ReleaseFile] = {}
    for key, entry in raw.items():
        if not isinstance(entry, dict):
            raise ReleaseError(f"{INDEX_NAME}[{key!r}] is not an object")
        name, digest, size = entry.get("name"), entry.get("sha256"), entry.get("bytes")
        if not (isinstance(name, str) and FILE_NAME_RE.fullmatch(name)):
            raise ReleaseError(f"{INDEX_NAME}[{key!r}] has an invalid name")
        if not (isinstance(digest, str) and SHA256_RE.fullmatch(digest.lower())):
            raise ReleaseError(f"{INDEX_NAME}[{key!r}] has an invalid sha256")
        if not (isinstance(size, int) and not isinstance(size, bool) and 0 < size <= MAX_INSTALLER):
            raise ReleaseError(f"{INDEX_NAME}[{key!r}] has an invalid size")
        index[key] = ReleaseFile(name=name, sha256=digest.lower(), size=size)
    return index


def guide_name(installer: str) -> str:
    """``TMGS-Agent-EDR-RC8.exe`` -> ``TMGS-Agent-EDR-RC8-Huong-dan.txt``."""
    return installer.rsplit(".", 1)[0] + GUIDE_SUFFIX


# SHA-256 of an installer, remembered while the file is unchanged. Hashing 360 MB on every
# download would cost a second or more; any write changes ctime, which drops the entry.
_digest_cache: Dict[Tuple[int, int, int, int, int], str] = {}
_digest_lock = threading.Lock()


def _file_key(info: os.stat_result) -> Tuple[int, int, int, int, int]:
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _sha256_of(handle: BinaryIO, info: os.stat_result) -> str:
    key = _file_key(info)
    with _digest_lock:
        cached = _digest_cache.get(key)
    if cached is not None:
        return cached
    digest = hashlib.sha256()
    handle.seek(0)
    for chunk in iter(lambda: handle.read(CHUNK), b""):
        digest.update(chunk)
    value = digest.hexdigest()
    with _digest_lock:
        _digest_cache[key] = value
    return value


def clear_digest_cache() -> None:
    with _digest_lock:
        _digest_cache.clear()


def open_installer(directory: Path, entry: ReleaseFile) -> BinaryIO:
    """The installer, open and verified against ``RELEASES.json`` (size and SHA-256).

    The returned handle is the one that was checked, so swapping the path afterwards cannot
    change what is served.
    """
    handle, info = _open_regular(directory / entry.name, MAX_INSTALLER)
    try:
        if info.st_size != entry.size:
            raise ReleaseError(f"{entry.name}: size {info.st_size} does not match {INDEX_NAME} ({entry.size})")
        actual = _sha256_of(handle, info)
        if not hmac.compare_digest(actual, entry.sha256):
            raise ReleaseError(f"{entry.name}: SHA-256 {actual} does not match {INDEX_NAME} ({entry.sha256})")
        handle.seek(0)
        return handle
    except BaseException:
        handle.close()
        raise


# ── enrollment CA and profile ─────────────────────────────────────────────────

_PEM_RE = re.compile(rb"[ \t\r\n]*-----BEGIN CERTIFICATE-----\r?\n([A-Za-z0-9+/=\r\n]+)-----END CERTIFICATE-----[ \t\r\n]*")


def parse_ca(pem: bytes, pin: str, now: Optional[float] = None) -> EnrollmentCa:
    """Exactly one public CA certificate, matching ``pin``, within its validity period.

    The same checks as ``integration/generate.py`` of RC8. Anything else in the file (a second
    certificate, a private key) is refused.
    """
    pin = (pin or "").strip().lower()
    if not SHA256_RE.fullmatch(pin):
        raise ReleaseError(f"{CA_PIN_ENV} must be the 64-hex SHA-256 of the CA certificate (DER)")
    if not 0 < len(pem) <= MAX_CA:
        raise ReleaseError("the enrollment CA file is empty or too large")
    match = _PEM_RE.fullmatch(pem)
    if not match:
        raise ReleaseError("the enrollment CA file must hold exactly one PEM certificate and nothing else")
    try:
        der = base64.b64decode(b"".join(match.group(1).split()), validate=True)
    except ValueError as exc:
        raise ReleaseError("the enrollment CA is not valid base64") from exc
    digest = hashlib.sha256(der).hexdigest()
    if not hmac.compare_digest(digest, pin):
        raise ReleaseError(f"the enrollment CA SHA-256 {digest} does not match {CA_PIN_ENV}")
    canonical = ssl.DER_cert_to_PEM_cert(der)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    try:
        context.load_verify_locations(cadata=canonical)
    except ssl.SSLError as exc:
        raise ReleaseError("the enrollment CA is not a valid certificate") from exc
    if context.get_ca_certs(binary_form=True) != [der]:
        raise ReleaseError("the enrollment certificate is not a CA")
    parsed = context.get_ca_certs()[0]
    moment = time.time() if now is None else now
    if not ssl.cert_time_to_seconds(parsed["notBefore"]) <= moment < ssl.cert_time_to_seconds(parsed["notAfter"]):
        raise ReleaseError("the enrollment CA is outside its validity period")
    return EnrollmentCa(pem=canonical.encode("ascii"), sha256=digest)


def load_ca() -> EnrollmentCa:
    raw = os.getenv(CA_ENV, "").strip()
    if not raw:
        raise ReleaseError(f"{CA_ENV} is not set")
    return parse_ca(_read_small(Path(raw), MAX_CA), os.getenv(CA_PIN_ENV, ""))


def profile_bytes(group: str, device_name: str, ca: EnrollmentCa) -> bytes:
    """``tmgs-profile.tmgs``: ``TMGS1``, the group, the device name, the public CA. No secret."""
    if not PROFILE_GROUP_RE.fullmatch(group or ""):
        raise ProfileError(f"group {group!r} is not accepted by the installer")
    if not PROFILE_DEVICE_RE.fullmatch(device_name or ""):
        raise ProfileError(f"device name {device_name!r} is not accepted by the installer")
    profile = ("TMGS1\n" + group + "\n" + device_name + "\n").encode("ascii") + ca.pem
    # Never hand out a profile the installer would refuse.
    if len(profile) > MAX_PROFILE or PROFILE_RE.fullmatch(profile) is None:
        raise ProfileError("the profile does not match the installer's format")
    return profile


# ── the ZIP ───────────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class Bundle:
    """A built ZIP in an anonymous temporary file, positioned at its start."""

    file: BinaryIO
    size: int
    filename: str
    members: Dict[str, str]  # name -> SHA-256 of every file in the ZIP but DOC-TRUOC.txt


def _readme(
    *,
    package_id: str,
    customer_code: str,
    group: str,
    device_name: str,
    expires_at: str,
    installer: str,
    digests: Dict[str, str],
    ca: EnrollmentCa,
) -> bytes:
    lines = [
        "TMGS Agent EDR | Self Service",
        "",
        f"Gói:          {package_id}",
        f"Khách hàng:   {customer_code}",
        f"Nhóm:         {group}",
        f"Tên thiết bị: {device_name}",
        f"Hết hạn tải:  {expires_at} (UTC)",
        "",
        f"Giữ {installer} và {PROFILE_NAME} trong cùng một thư mục, không đổi tên.",
        "Bộ cài là bản chung đã ký số của TMGS, không bị sửa khi tạo gói này.",
        "",
        "Đối chiếu SHA-256 trước khi chạy:",
    ]
    lines += [f"  {digest}  {name}" for name, digest in digests.items()]
    lines += [
        "",
        f"SHA-256 của CA đăng ký (DER): {ca.sha256}",
        "Đối chiếu dấu vân tay CA với TMGS qua một kênh độc lập trước khi đăng ký.",
        "",
        "Hồ sơ chỉ chứa nhóm, tên thiết bị và CA công khai. Không chứa mật khẩu:",
        "mật khẩu đăng ký do TMGS cấp riêng. Xem mục 7 của hướng dẫn kèm theo.",
        "",
    ]
    # UTF-8 with BOM and CRLF, so Notepad on any Windows shows the Vietnamese text.
    return "﻿".encode("utf-8") + "\r\n".join(lines).encode("utf-8")


def _copy_member(archive: zipfile.ZipFile, source: BinaryIO, name: str, *, executable: bool = False) -> str:
    """Copy ``source`` into the ZIP byte for byte (stored, not compressed); return its SHA-256."""
    info = zipfile.ZipInfo(name, date_time=ZIP_TIME)
    info.compress_type = zipfile.ZIP_STORED
    info.external_attr = ((0o755 if executable else 0o644) | stat.S_IFREG) << 16
    digest = hashlib.sha256()
    source.seek(0)
    with archive.open(info, "w", force_zip64=True) as out:
        for chunk in iter(lambda: source.read(CHUNK), b""):
            digest.update(chunk)
            out.write(chunk)
    return digest.hexdigest()


def _write_text(archive: zipfile.ZipFile, name: str, data: bytes) -> str:
    info = zipfile.ZipInfo(name, date_time=ZIP_TIME)
    info.compress_type = zipfile.ZIP_DEFLATED
    info.external_attr = (0o644 | stat.S_IFREG) << 16
    archive.writestr(info, data)
    return hashlib.sha256(data).hexdigest()


def work_dir() -> Optional[str]:
    raw = os.getenv(WORK_DIR_ENV, "").strip()
    return raw or None


def build_bundle(
    *,
    platform_key: str,
    package_id: str,
    customer_code: str,
    group: str,
    device_name: str,
    expires_at: str,
) -> Bundle:
    """Build the ZIP for one device: installer (+ its .p7s), profile, guide and DOC-TRUOC.txt.

    Blocking (reads and writes hundreds of MB): run it in a worker thread. Raises
    ``ReleaseError`` when the server's release or CA is wrong, ``ProfileError`` when the
    package's group or the device name cannot go into a profile, ``KeyError`` when the release
    has no installer for ``platform_key``.
    """
    directory = release_dir()
    index = load_index(directory)
    entry = index[platform_key]
    ca = load_ca()
    profile = profile_bytes(group, device_name, ca)
    guide = _read_small(directory / guide_name(entry.name))

    installer = open_installer(directory, entry)
    signature: Optional[BinaryIO] = None
    out = tempfile.TemporaryFile(dir=work_dir())  # unlinked at once: nothing is left behind
    try:
        if entry.name.endswith(".run"):
            signature, _ = _open_regular(directory / (entry.name + SIGNATURE_SUFFIX), MAX_SMALL_FILE)
        digests: Dict[str, str] = {}
        with zipfile.ZipFile(out, "w", allowZip64=True) as archive:
            digests[entry.name] = _copy_member(archive, installer, entry.name, executable=entry.name.endswith(".run"))
            if not hmac.compare_digest(digests[entry.name], entry.sha256):
                raise ReleaseError(f"{entry.name} changed while being packaged")
            if signature is not None:
                digests[entry.name + SIGNATURE_SUFFIX] = _copy_member(archive, signature, entry.name + SIGNATURE_SUFFIX)
            digests[PROFILE_NAME] = _write_text(archive, PROFILE_NAME, profile)
            digests[guide_name(entry.name)] = _write_text(archive, guide_name(entry.name), guide)
            readme = _readme(
                package_id=package_id,
                customer_code=customer_code,
                group=group,
                device_name=device_name,
                expires_at=expires_at,
                installer=entry.name,
                digests=digests,
                ca=ca,
            )
            _write_text(archive, README_NAME, readme)
        size = out.tell()
        out.seek(0)
    except BaseException:
        out.close()
        raise
    finally:
        installer.close()
        if signature is not None:
            signature.close()
    stem = entry.name.rsplit(".", 1)[0]
    return Bundle(file=out, size=size, filename=f"{stem}-{package_id}-{device_name}.zip", members=digests)
