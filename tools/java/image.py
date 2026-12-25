# SPDX-License-Identifier: Apache-2.0
"""Builds the run-time images of testdata/java: image-plain, image-zip, and
image-compact (`lib/modules` as jlink writes it), and what
`jimage list --verbose` says of each (`.txt`).

    python tools/java/image.py

With a JDK 21 (JAVA_HOME, or the one beside Android Studio). The modules are
our own (tools/java/image), java.base too: a few classes, for jlink will have
no image without a module of that name.
"""

import glob
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
OUT = os.environ.get("FIXTURES_OUT") or os.path.join(ROOT, "testdata", "java")
WORK = os.environ.get("FIXTURES_WORK") or os.path.join(ROOT, "target", "fixtures", "java-image")
JAVA = os.environ.get("JAVA_HOME") or max(
    glob.glob(os.path.join(os.environ.get("ProgramFiles", ""), "Android", "openjdk", "jdk-21*")), default=None)
if not JAVA:
    sys.exit("no JDK: set JAVA_HOME")

# Each image, and how its resources are compressed.
IMAGES = {
    "image-plain": [],
    "image-zip": ["--compress=zip-6"],
    "image-compact": ["--compress=1"],
}


def run(tool, *arguments):
    done = subprocess.run([os.path.join(JAVA, "bin", tool), *arguments], cwd=WORK, capture_output=True)
    if done.returncode != 0:
        sys.stderr.write((done.stdout + done.stderr).decode("utf-8", "replace"))
        sys.exit(f"{tool} failed")
    return done.stdout


def main():
    shutil.rmtree(WORK, ignore_errors=True)
    os.makedirs(os.path.join(WORK, "jmods"))
    for module, options in [("java.base", ["--target-platform", "windows-amd64", "--module-version", "21.0.8"]),
                            ("fixture.shapes", [])]:
        source = os.path.join(HERE, "image", module)
        files = sorted(glob.glob(os.path.join(source, "**", "*.java"), recursive=True))
        version = ["--module-version", "21.0.8"] if options else ["--module-path", "classes"]
        run("javac", "--system=none", *version, "-d", f"classes/{module}", *files)
        for path in glob.glob(os.path.join(source, "**", "*.txt"), recursive=True):
            shutil.copy(path, os.path.join(WORK, "classes", module, os.path.relpath(path, source)))
        run("jmod", "create", "--class-path", f"classes/{module}", *options, f"jmods/{module}.jmod")
    for name, options in IMAGES.items():
        # (What jlink adds of its own would be the JDK's.)
        run("jlink", "--module-path", "jmods", "--add-modules", "fixture.shapes", "--disable-plugin",
            "system-modules", "--disable-plugin", "generate-jli-classes", *options, "--output", name)
        shutil.copy(os.path.join(WORK, name, "lib", "modules"), os.path.join(OUT, name))
        text = run("jimage", "list", "--verbose", os.path.join(OUT, name)).replace(b"\r\n", b"\n")
        with open(os.path.join(OUT, f"{name}.txt"), "wb") as f:
            # (Its first line is the file's path.)
            f.write(text.split(b"\n", 2)[2])


if __name__ == "__main__":
    main()
