# SPDX-License-Identifier: Apache-2.0
"""Builds the signed archives of testdata/signature.

    python tools/signature/packages.py [<file>...]

With the Android SDK's apksigner (the newest build-tools of ANDROID_HOME,
ANDROID_SDK_ROOT, or the usual places) and a JDK (JAVA_HOME, or the one
beside Android Studio). The keys are made anew each time, so the files'
certificates and signatures change with a rebuild; with files named, only
those are rebuilt.

- two-signers.jar: signed by jarsigner twice, by an RSA key, then by an ECDSA
  one; a file's name is long enough, and not ASCII, for its manifest's line to
  be cut within a character.
- pss.jar: signed by jarsigner with RSASSA-PSS.
- dsa.jar: signed by jarsigner three times, by DSA keys of 1,024 bits (with
  SHA-1), 2,048 (with SHA-224: a q of 224 bits), and 3,072 (with SHA-256).
- p521.jar: signed by jarsigner three times by one ECDSA P-521 key: with
  SHA-512, and with SHA-256 and SHA-1, much shorter than the curve.
- dsa.apk: signed by apksigner by a DSA key, with the first two schemes.
- p521.apk: signed by apksigner by an ECDSA P-521 key.
- v1.apk: signed by apksigner with every scheme, the first too.
- v1-only.apk: signed by apksigner with the first scheme alone, which Android 11
  and later don't take of a package made for them: apksigner says so.
- verity.apk: signed by apksigner with a digest of a tree of digests, too.
- rotated.apk: signed by apksigner with a new key that takes an older one's
  place: scheme v3.1 for newer systems, and v3 and v2 by the old key.
- *.apk.txt: what apksigner says of them.
"""

import glob
import os
import shutil
import subprocess
import sys
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.environ.get("FIXTURES_ROOT") or os.path.dirname(os.path.dirname(HERE))
OUT = os.path.join(ROOT, "testdata", "signature")
WORK = os.path.join(ROOT, "target", "fixtures", "signature")
WHEN = (2026, 1, 1, 0, 0, 0)
PASSWORD = "fixture"
ONLY = sys.argv[1:]


def newest(pattern):
    def version(path):
        name = os.path.basename(path)
        return [int(n) for n in "".join(c if c.isdigit() else " " for c in name).split()]

    found = sorted(glob.glob(pattern), key=version)
    return found[-1] if found else None


def apksigner():
    places = [os.environ.get("ANDROID_HOME"), os.environ.get("ANDROID_SDK_ROOT"),
              os.path.join(os.environ.get("LOCALAPPDATA", ""), "Android", "Sdk"),
              os.path.join(os.environ.get("ProgramFiles(x86)", ""), "Android", "android-sdk")]
    for place in places:
        tools = place and newest(os.path.join(place, "build-tools", "*"))
        if tools:
            return os.path.join(tools, "lib", "apksigner.jar")
    sys.exit("no Android SDK: set ANDROID_HOME")


APKSIGNER = apksigner()
JAVA = os.environ.get("JAVA_HOME") or newest(
    os.path.join(os.environ.get("ProgramFiles", ""), "Android", "openjdk", "jdk-*"))
if not JAVA:
    sys.exit("no JDK: set JAVA_HOME")


def run(tool, *arguments, fails=False):
    """What a tool writes; `fails`: it is to fail, and say why."""
    command = [os.path.join(JAVA, "bin", tool), *map(str, arguments)]
    done = subprocess.run(command, cwd=WORK, capture_output=True)
    if fails and done.returncode == 1:
        return done.stdout + done.stderr
    if done.returncode != 0 or fails:
        sys.stderr.write((done.stdout + done.stderr).decode("utf-8", "replace"))
        sys.exit(f"failed: {' '.join(command)}")
    return done.stdout


def key(name, algorithm, *size):
    run("keytool", "-genkeypair", "-alias", "fixture", "-keyalg", algorithm, *size,
        "-dname", f"CN=fixture {name}", "-validity", "36500", "-keystore", f"{name}.p12",
        "-storetype", "PKCS12", "-storepass", PASSWORD, "-keypass", PASSWORD)


def pack(name, files):
    with zipfile.ZipFile(os.path.join(WORK, name), "w") as z:
        for path, data in files:
            entry = zipfile.ZipInfo(path, WHEN)
            entry.external_attr = 0o644 << 16
            z.writestr(entry, data, zipfile.ZIP_DEFLATED)


def jar(name, *signers):
    if ONLY and name not in ONLY:
        return
    long = "docs/" + "ünïcödé-" * 8 + ".txt"
    pack(name, [("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\r\nCreated-By: fixture\r\n\r\n"),
                ("docs/", b""), ("docs/notes.txt", b"Notes.\n" * 9), (long, b"Its name is long.\n"),
                ("META-INF/services/fixture.Shape", b"fixture.Circle\n")])
    for alias, options in signers:
        run("jarsigner", "-keystore", f"{alias}.p12", "-storepass", PASSWORD, "-sigfile", alias.upper(),
            *options, name, "fixture")
    shutil.copy(os.path.join(WORK, name), OUT)


def signer(name):
    return ["--ks", f"{name}.p12", "--ks-pass", f"pass:{PASSWORD}", "--ks-key-alias", "fixture"]


def apk(name, *options):
    if ONLY and name not in ONLY:
        return
    with zipfile.ZipFile(os.path.join(ROOT, "testdata", "android", "release.apk")) as z:
        manifest = z.read("AndroidManifest.xml")
    pack(name, [("AndroidManifest.xml", manifest), ("assets/notes.txt", b"Notes.\n" * 9)])
    run("java", "-jar", APKSIGNER, "sign", "--v4-signing-enabled", "false", *options, name)
    shutil.copy(os.path.join(WORK, name), OUT)
    text = run("java", "-jar", APKSIGNER, "verify", "-v", "--print-certs", "--min-sdk-version", "21", name,
               fails=name == "v1-only.apk")
    with open(os.path.join(OUT, f"{name}.txt"), "wb") as f:
        f.write(text.replace(b"\r\n", b"\n"))


def main():
    shutil.rmtree(WORK, ignore_errors=True)
    os.makedirs(WORK)
    os.makedirs(OUT, exist_ok=True)
    key("rsa", "RSA", "-keysize", "2048")
    key("ec", "EC", "-groupname", "secp384r1")
    key("old", "EC", "-groupname", "secp256r1")
    key("new", "EC", "-groupname", "secp256r1")
    key("dsa1024", "DSA", "-keysize", "1024", "-sigalg", "SHA1withDSA")
    key("dsa2048", "DSA", "-keysize", "2048", "-sigalg", "SHA224withDSA")
    key("dsa3072", "DSA", "-keysize", "3072", "-sigalg", "SHA256withDSA")
    key("p521", "EC", "-groupname", "secp521r1")
    jar("two-signers.jar", ("rsa", ["-sigalg", "SHA256withRSA"]), ("ec", []))
    jar("pss.jar", ("rsa", ["-sigalg", "RSASSA-PSS"]))
    jar("dsa.jar", *((f"dsa{n}", ["-sigalg", f"SHA{h}withDSA"]) for n, h in ((1024, 1), (2048, 224), (3072, 256))))
    jar("p521.jar", *(("p521", ["-sigalg", f"SHA{h}withECDSA", "-sigfile", f"P521-{h}"]) for h in (512, 256, 1)))
    apk("dsa.apk", "--min-sdk-version", "21", "--v3-signing-enabled", "false", *signer("dsa1024"))
    apk("p521.apk", "--min-sdk-version", "28", *signer("p521"))
    apk("v1.apk", "--min-sdk-version", "21", *signer("rsa"))
    apk("v1-only.apk", "--min-sdk-version", "21", "--v2-signing-enabled", "false", "--v3-signing-enabled", "false",
        *signer("rsa"))
    apk("verity.apk", "--min-sdk-version", "28", "--verity-enabled", *signer("rsa"))
    run("java", "-jar", APKSIGNER, "rotate", "--out", "lineage", "--old-signer", *signer("old"),
        "--new-signer", *signer("new"))
    apk("rotated.apk", "--min-sdk-version", "28", "--rotation-min-sdk-version", "33", *signer("old"),
        "--next-signer", *signer("new"), "--lineage", "lineage")


if __name__ == "__main__":
    main()
