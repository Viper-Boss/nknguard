#!/usr/bin/env python3
"""Prepare locally by default. Only explicit separate commands touch GitHub."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_private_key

REPO = "Viper-Boss/nknguard"
APK_CERT = "c3edab763599112cca13c9aa9ba0a5a380cdc0139030c19dab93af22df601d23"
KEY = bytes.fromhex("f9e46b45a2cd1a249468fda1529fa52d13179c4d9effac54f8b0d0b91a782649")
UNSIGNED = "UNSIGNED-NKNGuard-Android-preview.apk"
ROOT = Path(__file__).resolve().parent


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def inventory(version):
    return [
        ("nknguard-linux-amd64", "linux", "amd64"),
        ("nknguard-linux-arm64", "linux", "arm64"),
        (f"NKNGuard-fnOS-amd64-{version}.fpk", "fnos", "amd64"),
        (f"NKNGuard-fnOS-arm64-{version}.fpk", "fnos", "arm64"),
        (f"NKNGuard-Setup-{version}.exe", "windows-installer", "amd64"),
        ("NKNGuard-Windows-x86_64-preview.zip", "windows-portable", "amd64"),
        (f"NKNGuard-Android-{version}.apk", "android", "all"),
    ]


def check_apk(a, path):
    tool = ["java", "-jar", a.apksigner] if a.apksigner.endswith(".jar") else [a.apksigner]
    text = subprocess.check_output(tool + ["verify", "--verbose", "--print-certs", str(path)], text=True)
    digests = re.findall(r"^Signer #\d+ certificate SHA-256 digest: (\w+)", text, re.M)
    require(digests == [APK_CERT] and "Verified using v2 scheme (APK Signature Scheme v2): true" in text,
            "unexpected Android signer or signing scheme")
    data = subprocess.check_output([a.aapt, "dump", "badging", str(path)]).decode("utf8", "replace")
    found = re.search(r"^package: name='([^']+)' versionCode='(\d+)' versionName='([^']+)'", data, re.M)
    require(found and found[1] == "io.github.viperboss.nknguard.debug", "unexpected Android package")
    return int(found[2]), found[3]


def apk_content(path):
    result = {}
    with zipfile.ZipFile(path) as z:
        for name in z.namelist():
            if re.fullmatch(r"META-INF/(MANIFEST\.MF|[^/]+\.(SF|RSA|DSA|EC))", name):
                continue
            require(name not in result, "duplicate APK entry")
            with z.open(name) as f:
                result[name] = hashlib.file_digest(f, "sha256").digest()
    require(all(f"lib/{abi}/libnkgcore.so" in result for abi in ("arm64-v8a", "armeabi-v7a", "x86_64")),
            "missing Android core")
    return result


def check_binary(path, kind, arch, version):
    if kind == "fnos":
        subprocess.run([sys.executable, "-I", ROOT / "fnos/verify-package.py", path, arch, version], check=True)
    if kind == "linux":
        with path.open("rb") as f:
            elf = f.read(20)
        require(elf[:6] == b"\x7fELF\x02\x01" and int.from_bytes(elf[18:20], "little") ==
                {"amd64": 62, "arm64": 183}[arch], "wrong Linux CPU")
    if kind == "windows-portable":
        with zipfile.ZipFile(path) as z:
            msi = "deps/wireguard-amd64-1.1.1.msi"
            names = z.namelist()
            require(sorted(n for n in names if n != "deps/") ==
                    sorted(["NKNGuard-Windows.exe", "LICENSE", "NOTICE", msi]), "unexpected portable files")
            require(hashlib.sha256(z.read(msi)).hexdigest() ==
                    "7bfed60ad61b785c914b38b61555a975488e1d3ec472dbfb2fcdf498fca75242", "wrong WireGuard MSI")
            with z.open("NKNGuard-Windows.exe") as exe:
                check_pe(exe, 0x8664)
    if kind == "windows-installer":
        with path.open("rb") as exe:
            check_pe(exe, None)


def check_pe(f, machine):
    h = f.read(64)
    require(h[:2] == b"MZ" and len(h) == 64, "invalid Windows executable")
    f.seek(int.from_bytes(h[60:], "little"))
    p = f.read(6)
    require(p[:4] == b"PE\x00\x00" and (machine is None or int.from_bytes(p[4:], "little") == machine),
            "wrong Windows executable")


def records(directory, version):
    result = []
    for name, kind, arch in inventory(version):
        file = directory / name
        require(not file.is_symlink() and file.is_file() and 0 < file.stat().st_size <= 160 << 20, name)
        check_binary(file, kind, arch, version)
        result.append(dict(name=name, kind=kind, arch=arch, size=file.stat().st_size, sha256=sha(file)))
    return dict(version="v" + version, assets=result)


def bundles(manifest):
    for a in manifest["assets"]:
        if a["kind"] in ("linux", "fnos"):
            yield (f"NKNGuard-NAS-Update-{a['kind']}-{a['arch']}-{manifest['version'][1:]}.zip",
                   ["release.json", "release.json.sig", a["name"]])


def sums(folder, manifest):
    names = [a["name"] for a in manifest["assets"]] + ["release.json", "release.json.sig"]
    names.extend(name for name, _ in bundles(manifest))
    return "".join(f"{sha(folder / n)}  {n}\n" for n in names).encode("ascii")


def verify(a):
    directory = a.work
    raw = (directory / "release.json").read_bytes()
    Ed25519PublicKey.from_public_bytes(KEY).verify((directory / "release.json.sig").read_bytes(), raw)
    manifest = records(directory, a.version)
    require(json.loads(raw) == manifest, "signed catalogue mismatch")
    apk = directory / inventory(a.version)[-1][0]
    old, _ = check_apk(a, a.previous_apk)
    code, version = check_apk(a, apk)
    require(code > old and version == a.version + "-debug", "Android version name/code mismatch")
    for name, expected in bundles(manifest):
        with zipfile.ZipFile(directory / name) as z:
            require(sorted(z.namelist()) == sorted(expected), "invalid bundle members")
            for member in expected:
                target = directory / member
                require(z.getinfo(member).file_size == target.stat().st_size, "invalid size")
                with z.open(member) as f:
                    require(hashlib.file_digest(f, "sha256").hexdigest() == sha(target), "bundle mismatch")
    require((directory / "SHA256SUMS").read_bytes() == sums(directory, manifest), "bad checksums")
    names = {a["name"] for a in manifest["assets"]} | {n for n, _ in bundles(manifest)}
    names.update(["release.json", "release.json.sig", "SHA256SUMS"])
    require({f.name for f in directory.iterdir()} == names and not any(f.is_symlink() for f in directory.iterdir()),
            "unexpected files in output")
    return {name: sha(directory / name) for name in names}


def prepare(a):
    require(a.source and a.key and bool(a.apk_signer) != bool(a.signed_apk),
            "provide --source --key and either --apk-signer or --signed-apk")
    dest = a.work
    require(not dest.exists(), "output already exists; use a fresh folder")
    dest.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=dest.parent) as tmp:
        folder = Path(tmp) / "output"
        folder.mkdir(mode=0o700)
        for name, _, _ in inventory(a.version)[:-1]:
            shutil.copyfile(a.source / name, folder / name)
        apk = folder / inventory(a.version)[-1][0]
        unsigned = a.source / UNSIGNED
        if a.signed_apk:
            shutil.copyfile(a.signed_apk, apk)
        else:
            subprocess.run(["sh", a.apk_signer, unsigned, apk], check=True)
        require(apk_content(apk) == apk_content(unsigned), "APK payload changed")
        code, version = check_apk(a, apk)
        require(code > check_apk(a, a.previous_apk)[0] and version == a.version + "-debug", "wrong APK version")
        manifest = records(folder, a.version)
        raw = json.dumps(manifest, separators=(",", ":")).encode()
        key = load_pem_private_key(a.key.read_bytes(), password=None)
        require(key.public_key().public_bytes_raw() == KEY, "unexpected catalogue key")
        (folder / "release.json").write_bytes(raw)
        (folder / "release.json.sig").write_bytes(key.sign(raw))
        for name, files in bundles(manifest):
            with zipfile.ZipFile(folder / name, "w", zipfile.ZIP_DEFLATED) as z:
                for file in files:
                    z.write(folder / file, file)
        (folder / "SHA256SUMS").write_bytes(sums(folder, manifest))
        verify(argparse.Namespace(**{**vars(a), "work": folder}))
        folder.rename(dest)


def remote(a, digests):
    def gh(action, *flags):
        return subprocess.check_output([a.gh, "release", action, a.tag, "--repo", REPO, *flags])

    def metadata():
        m = json.loads(gh("view", "--json", "tagName,isDraft,assets"))
        require(m["tagName"] == a.tag and m["isDraft"], "only the named draft may be changed")
        return {item["name"] for item in m["assets"]}

    if a.action == "publish":
        require(a.confirm_tag == a.tag, "explicit matching --confirm-tag required")
    existing = metadata()
    if a.action == "upload-draft":
        require(existing <= set(digests) | {UNSIGNED}, "unexpected draft files")
        gh("upload", *[str(a.work / name) for name in sorted(digests)], "--clobber")
        if UNSIGNED in metadata():
            gh("delete-asset", UNSIGNED, "--yes")
    require(metadata() == set(digests), "draft missing files or carrying unapproved extras")
    with tempfile.TemporaryDirectory() as tmp:
        gh("download", "--dir", tmp)
        require({p.name: sha(p) for p in Path(tmp).iterdir()} == digests, "remote SHA-256 mismatch")
    if a.action == "publish":
        require(metadata() == set(digests), "draft asset list changed")
        gh("edit", "--draft=false", "--prerelease=" + ("true" if "-" in a.version else "false"))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("tag")
    p.add_argument("--action", choices=["prepare", "verify", "upload-draft", "verify-draft", "publish"], default="prepare")
    p.add_argument("--work", type=Path, required=True)
    p.add_argument("--previous-apk", type=Path, required=True)
    p.add_argument("--source", type=Path)
    p.add_argument("--key", type=Path)
    p.add_argument("--apk-signer")
    p.add_argument("--signed-apk", type=Path)
    p.add_argument("--apksigner", default="apksigner")
    p.add_argument("--aapt", default="aapt")
    p.add_argument("--gh", default="gh")
    p.add_argument("--confirm-tag")
    a = p.parse_args()
    require(re.fullmatch(r"v(?:0|[1-9]\d*)(?:\.(?:0|[1-9]\d*)){2}(?:-(?:preview|rc|beta|alpha)\.[1-9]\d*)?", a.tag),
            "invalid release tag")
    a.version = a.tag[1:]
    if a.action == "prepare":
        prepare(a)
    else:
        digests = verify(a)
        if a.action != "verify":
            remote(a, digests)
    print(a.action, a.tag, "verified")


if __name__ == "__main__":
    main()
