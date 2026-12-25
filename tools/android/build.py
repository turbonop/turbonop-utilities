# SPDX-License-Identifier: Apache-2.0
"""Builds the Android and nested-archive fixtures (testdata/android).

    python tools/android/build.py

With the Android SDK's aapt2, d8, zipalign, and apksigner (the newest
build-tools and platform of ANDROID_HOME, ANDROID_SDK_ROOT, or the usual
places), a JDK (JAVA_HOME, or the one beside Android Studio), and clang and
lld (LLVM_BIN). What each file is, and what its tools say of it (the text
the tests compare with), is in testdata/android/README.md.

The archives are written here, a fixed order and time for every entry, but
for the signatures: the key is made anew each time, so the signed files'
certificates (and so the signatures) change with a rebuild.
"""

import glob
import os
import shutil
import struct
import subprocess
import sys
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
OUT = os.path.join(ROOT, "testdata", "android")
WORK = os.path.join(ROOT, "target", "fixtures", "android")
WHEN = (2026, 1, 1, 0, 0, 0)


def newest(pattern):
    found = sorted(glob.glob(pattern), key=lambda p: [int(n) for n in "".join(c if c.isdigit() else " " for c in os.path.basename(p)).split()])
    return found[-1] if found else None


def sdk():
    places = [os.environ.get("ANDROID_HOME"), os.environ.get("ANDROID_SDK_ROOT"),
              os.path.join(os.environ.get("LOCALAPPDATA", ""), "Android", "Sdk"),
              os.path.join(os.environ.get("ProgramFiles(x86)", ""), "Android", "android-sdk")]
    for place in places:
        if place and os.path.isdir(os.path.join(place, "build-tools")):
            return place
    sys.exit("no Android SDK: set ANDROID_HOME")


SDK = sdk()
TOOLS = newest(os.path.join(SDK, "build-tools", "*"))
PLATFORM = os.path.join(newest(os.path.join(SDK, "platforms", "android-*")), "android.jar")
JAVA = os.environ.get("JAVA_HOME") or newest(os.path.join(os.environ.get("ProgramFiles", ""), "Android", "openjdk", "jdk-*"))
JAVA_BIN = os.path.join(JAVA, "bin") if JAVA else sys.exit("no JDK: set JAVA_HOME")
LLVM = os.environ.get("LLVM_BIN")


def run(*command, **more):
    done = subprocess.run([str(c) for c in command], cwd=WORK, capture_output=True, **more)
    if done.returncode != 0:
        sys.stderr.write(done.stdout.decode("utf-8", "replace") + done.stderr.decode("utf-8", "replace"))
        sys.exit(f"failed: {' '.join(map(str, command))}")
    return done.stdout


def java(name):
    return os.path.join(JAVA_BIN, name + ".exe" if os.name == "nt" else name)


def android(name):
    return os.path.join(TOOLS, name + ".exe" if os.name == "nt" else name)


def javac(out, sources, *options):
    run(java("javac"), "-encoding", "UTF-8", "--release", "11", "-Xlint:-options", "-d", out, *options, *sources)


def under(directory):
    """Every file under `directory`: its path in it, and its contents."""
    base = os.path.join(WORK, directory)
    for where, folders, files in os.walk(base):
        folders.sort()
        for name in sorted(files):
            path = os.path.join(where, name)
            yield os.path.relpath(path, base).replace("\\", "/"), read(path)


def read(path):
    with open(os.path.join(WORK, path), "rb") as f:
        return f.read()


def pack(path, entries, stored=lambda name: False):
    with zipfile.ZipFile(os.path.join(WORK, path), "w") as z:
        for name, data in entries:
            info = zipfile.ZipInfo(name, WHEN)
            info.create_system = 0
            info.compress_type = zipfile.ZIP_STORED if stored(name) else zipfile.ZIP_DEFLATED
            z.writestr(info, data, compresslevel=9)


def native():
    """The native library: for each ABI, as built, and stripped."""
    if not LLVM:
        sys.exit("set LLVM_BIN to the directory of clang and lld")
    clang = os.path.join(LLVM, "clang")
    for abi, target, page in [("arm64-v8a", "aarch64-linux-android24", 4096),
                              ("x86_64", "x86_64-linux-android24", 16384),
                              ("armeabi-v7a", "armv7a-linux-androideabi24", 4096)]:
        for kind, options in [("debug", ["-g"]), ("release", ["-s"])]:
            os.makedirs(os.path.join(WORK, kind, "lib", abi), exist_ok=True)
            run(clang, f"--target={target}", "-O1", "-fPIC", "-shared", "-nostdlib", "-fuse-ld=lld", *options,
                f"-ffile-prefix-map={HERE}=/sample", "-fdebug-compilation-dir=/sample", "-no-canonical-prefixes",
                "-fvisibility=hidden", f"-Wl,-z,max-page-size={page}", "-Wl,--build-id=sha1",
                "-Wl,-soname,libsample.so", os.path.join(HERE, "native", "sample.c"),
                "-o", f"{kind}/lib/{abi}/libsample.so")


def dex(out, mode, classes):
    os.makedirs(os.path.join(WORK, out), exist_ok=True)
    run(java("java"), "-cp", os.path.join(TOOLS, "lib", "d8.jar"), "com.android.tools.r8.D8", mode,
        "--min-api", "24", "--lib", PLATFORM, "--output", out, *classes)
    return read(f"{out}/classes.dex")


def key(algorithm, *size):
    run(java("keytool"), "-genkeypair", "-alias", "fixture", "-keyalg", algorithm, *size, "-dname", "CN=fixture",
        "-validity", "36500", "-keystore", f"{algorithm}.p12", "-storetype", "PKCS12", "-storepass", "fixture",
        "-keypass", "fixture")


def sign(path, algorithm, *schemes):
    run(java("java"), "-jar", os.path.join(TOOLS, "lib", "apksigner.jar"), "sign", "--ks", f"{algorithm}.p12",
        "--ks-pass", "pass:fixture", "--v4-signing-enabled", "false", *schemes, path)


def dump(name, *command):
    text = run(*command).replace(b"\r\n", b"\n")
    with open(os.path.join(OUT, name), "wb") as f:
        f.write(text)


def packages(manifest):
    """The two APKs: a debug one and a release one."""
    run(android("aapt2"), "compile", "--dir", os.path.join(HERE, "res"), "-o", "res.zip")
    link = [android("aapt2"), "link", "-I", PLATFORM, "--auto-add-overlay", "res.zip"]
    run(*link, "--manifest", manifest, "--java", "gen", "-o", "base.apk")
    sources = [*glob.glob(os.path.join(HERE, "src", "org", "turbonop", "sample", "*.java")),
               os.path.join(WORK, "gen", "org", "turbonop", "sample", "R.java")]
    javac("app", sources, "-g", "-cp", os.pathsep.join([PLATFORM, "shared"]))
    app = sorted(glob.glob(os.path.join(WORK, "app", "**", "*.class"), recursive=True))
    shared = [os.path.join(WORK, "shared", "org", "turbonop", "shared", "Shared.class")]
    # (Shared is in both DEX files of the debug one, as a careless build has
    # it.)
    debug = [("classes.dex", dex("dex1", "--debug", app + shared)), ("classes2.dex", dex("dex2", "--debug", shared))]
    release = [("classes.dex", dex("dex3", "--release", app + shared))]
    with zipfile.ZipFile(os.path.join(WORK, "base.apk")) as z:
        base = [(i.filename, z.read(i)) for i in z.infolist()]
    notes = [("assets/notes.txt", b"Notes that the sample application carries.\n" * 40)]

    def libraries(kind):
        return [(name, data) for name, data in under(kind) if name.startswith("lib/")]

    stored = ("resources.arsc", ".so", ".png")
    pack("debug-unaligned.apk", base + debug + notes + libraries("debug"), lambda n: n.endswith(stored))
    # The release one's libraries are compressed, so its manifest has them
    # extracted.
    extracted = os.path.join(WORK, "ExtractedManifest.xml")
    with open(manifest, encoding="utf-8") as f:
        text = f.read()
    text = text.replace('extractNativeLibs="false"', 'extractNativeLibs="true"').replace('android:debuggable="true"', "")
    with open(extracted, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    run(*link, "--manifest", extracted, "-o", "base-release.apk")
    with zipfile.ZipFile(os.path.join(WORK, "base-release.apk")) as z:
        base = [(i.filename, z.read(i)) for i in z.infolist()]
    pack("release-unaligned.apk", base + release + notes + libraries("release"), lambda n: n == "resources.arsc")
    v1, v2, v3 = (f"--v{n}-signing-enabled" for n in (1, 2, 3))
    for name, built, algorithm, schemes in [
            ("debug", "debug", "EC", [v1, "true", v2, "true", v3, "true"]),
            ("release", "release", "EC", [v1, "false", v2, "true", v3, "false"]),
            ("rsa", "release", "RSA", [v1, "true", v2, "true", v3, "true"])]:
        run(android("zipalign"), "-f", "-p", "4", f"{built}-unaligned.apk", f"{name}.apk")
        sign(f"{name}.apk", algorithm, *schemes)
        shutil.copy(os.path.join(WORK, f"{name}.apk"), OUT)
        path = os.path.join(OUT, f"{name}.apk")
        dump(f"{name}.apk.badging.txt", android("aapt2"), "dump", "badging", path)
        dump(f"{name}.apk.signatures.txt", java("java"), "-jar", os.path.join(TOOLS, "lib", "apksigner.jar"), "verify", "-v", "--print-certs", path)
    path = os.path.join(OUT, "debug.apk")
    dump("debug.apk.resources.txt", android("aapt2"), "dump", "resources", path)
    for file in ["AndroidManifest.xml", "res/layout/main.xml", "res/xml/settings.xml", "res/drawable/icon.xml"]:
        dump(f"debug.apk.{os.path.basename(file)}.txt", android("aapt2"), "dump", "xmltree", "--file", file, path)
    # The bundle: the same, its manifest and resources as protocol buffers.
    run(*link, "--manifest", manifest, "--proto-format", "-o", "proto.apk")
    dump("app.aab.AndroidManifest.xml.txt", android("aapt2"), "dump", "xmltree", "--file", "AndroidManifest.xml", "proto.apk")
    with zipfile.ZipFile(os.path.join(WORK, "proto.apk")) as z:
        proto = {i.filename: z.read(i) for i in z.infolist()}
    bundle = [("BundleConfig.pb", b"\x0a\x08\x12\x061.18.1"),
              ("base/manifest/AndroidManifest.xml", proto.pop("AndroidManifest.xml"))]
    bundle += [("base/dex/" + name, data) for name, data in release]
    bundle += [("base/" + name, data) for name, data in sorted(proto.items())]
    bundle += [("base/" + name, data) for name, data in notes + libraries("release")]
    pack("app.aab", bundle)
    shutil.copy(os.path.join(WORK, "app.aab"), OUT)


# A string's value for every kind of qualifier.
QUALIFIERS = """
mcc310 mcc310-mnc04 mcc310-mnc00 de pt-rBR fil b+sr+Latn b+en+001 b+es+419 b+de+DE+1901 feminine masculine neuter ldltr ldrtl sw600dp
w720dp h1024dp small normal large xlarge long notlong round notround widecg nowidecg highdr lowdr port land square car desk
television appliance watch vrheadset night notnight ldpi mdpi tvdpi hdpi xhdpi xxhdpi xxxhdpi nodpi anydpi 440dpi
notouch stylus finger keysexposed keyshidden keyssoft nokeys qwerty 12key navexposed navhidden nonav dpad trackball
wheel 1920x1080 v31 de-sw600dp-land-night-xhdpi-v31
""".split()


def tables():
    """APKs of nothing but resources: every qualifier; and a table whose
    entries are sparse, and one whose are compact."""
    def values(directory, names):
        path = os.path.join(WORK, directory)
        os.makedirs(path)
        with open(os.path.join(path, "values.xml"), "w") as f:
            f.write("<resources>" + "".join(f'<string name="{n}">{v}</string>' for n, v in names) + "</resources>")

    values("res-q/values", [("text", "every device")])
    for q in QUALIFIERS:
        values(f"res-q/values-{q}", [("text", q)])
    values("res-s/values", [(f"text{i}", f"value {i}") for i in range(40)])
    values("res-s/values-de", [("text7", "Wert 7"), ("text31", "Wert 31")])
    for name, res, sdk_level, options in [("qualifiers", "res-q", 24, []),
                                          ("sparse", "res-s", 36, ["--enable-sparse-encoding"]),
                                          ("compact", "res-s", 36, ["--enable-compact-entries"])]:
        manifest = f"{name}.xml"
        with open(os.path.join(WORK, manifest), "w") as f:
            f.write('<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="org.turbonop.table">'
                    f'<uses-sdk android:minSdkVersion="{sdk_level}" /></manifest>')
        run(android("aapt2"), "compile", "--dir", os.path.join(WORK, res), "-o", f"{name}.zip")
        run(android("aapt2"), "link", "-I", PLATFORM, "--manifest", manifest, *options, "-o", f"{name}.raw.apk", f"{name}.zip")
        with zipfile.ZipFile(os.path.join(WORK, f"{name}.raw.apk")) as z:
            pack(f"{name}.apk", [(i.filename, z.read(i)) for i in z.infolist()])
        shutil.copy(os.path.join(WORK, f"{name}.apk"), OUT)
        dump(f"{name}.apk.resources.txt", android("aapt2"), "dump", "resources", os.path.join(OUT, f"{name}.apk"))
    # The qualifiers' table as an app bundle has it.
    run(android("aapt2"), "convert", "--output-format", "proto", "-o", "qualifiers.proto.apk", "qualifiers.apk")
    with zipfile.ZipFile(os.path.join(WORK, "qualifiers.proto.apk")) as z:
        with open(os.path.join(OUT, "qualifiers.pb"), "wb") as f:
            f.write(z.read("resources.pb"))


def nested():
    """Archives in archives: a library, a web and an enterprise
    application, a module."""
    shared = [("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\r\nImplementation-Title: shared\r\n\r\n"), *under("shared")]
    pack("shared.jar", shared)
    pack("classes.jar", under("shared"))
    library = b'<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="org.turbonop.shared">\n    <uses-sdk android:minSdkVersion="24" />\n</manifest>\n'
    pack("library.aar", [("AndroidManifest.xml", library), ("classes.jar", read("classes.jar")), ("R.txt", b""),
                         *(("jni/" + n.removeprefix("lib/"), d) for n, d in under("release") if n.startswith("lib/"))])
    javac("web", glob.glob(os.path.join(HERE, "web", "src", "**", "*.java"), recursive=True), "-g", "-cp", "shared")
    page = [("WEB-INF/web.xml", b"<web-app/>\n"), ("index.html", b"<!doctype html><title>Sample</title>\n"),
            *(("WEB-INF/classes/" + n, d) for n, d in under("web"))]
    pack("web.war", [*page, ("WEB-INF/lib/shared.jar", read("shared.jar"))])
    # (The inner archives as they are, which most tools do, and compressed.)
    pack("suite.ear", [("META-INF/application.xml", b"<application/>\n"), ("web.war", read("web.war")), ("lib/shared.jar", read("shared.jar"))],
         lambda n: n == "web.war")
    module = os.path.join(WORK, "module")
    os.makedirs(module)
    with open(os.path.join(module, "module-info.java"), "w") as f:
        f.write("module org.turbonop.shared { exports org.turbonop.shared; }\n")
    javac("moduleclasses", [os.path.join(module, "module-info.java"), os.path.join(HERE, "library", "src", "org", "turbonop", "shared", "Shared.java")], "-g")
    os.makedirs(os.path.join(WORK, "legal"))
    with open(os.path.join(WORK, "legal", "LICENSE"), "w") as f:
        f.write("Apache-2.0\n")
    run(java("jmod"), "create", "--class-path", "moduleclasses", "--legal-notices", "legal", "--module-version", "1.2",
        "--date", "2026-01-01T00:00:00Z", "shared.jmod")
    for name in ["library.aar", "web.war", "suite.ear", "shared.jmod"]:
        shutil.copy(os.path.join(WORK, name), OUT)


def main():
    shutil.rmtree(WORK, ignore_errors=True)
    os.makedirs(WORK)
    os.makedirs(OUT, exist_ok=True)
    javac("shared", glob.glob(os.path.join(HERE, "library", "src", "**", "*.java"), recursive=True), "-g")
    key("EC", "-groupname", "secp256r1")
    key("RSA", "-keysize", "2048")
    native()
    packages(os.path.join(HERE, "AndroidManifest.xml"))
    tables()
    nested()


if __name__ == "__main__":
    main()
