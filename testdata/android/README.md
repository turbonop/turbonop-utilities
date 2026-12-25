# Android packages, and archives in archives

`tools/android/build.py` builds these with the Android SDK's `aapt2`, `d8`,
`zipalign`, and `apksigner` (build-tools 37), a JDK (21), and clang and lld,
from the sources there:

- `debug.apk`: a debug build: `classes.dex` and `classes2.dex` (which both
  have the class `Shared`, as a careless build does), native libraries for
  three ABIs, stored and with their debug information, two of them aligned
  to pages of 4 KB only; signed by schemes v1, v2, and v3 (ECDSA).
- `release.apk`: the same without debug information, its native libraries
  stripped, and compressed (`extractNativeLibs`); signed by v2 only.
- `rsa.apk`: that, signed by v1, v2, and v3 with an RSA key.
- `app.aab`: an app bundle of the same: its manifest and resources are
  protocol buffers. (`BundleConfig.pb` is written by hand: there is no
  bundletool here.)
- `qualifiers.apk`, `sparse.apk`, `compact.apk`: nothing but a resource
  table: a value for every qualifier; and entries in the two encodings that
  `aapt2` has beside the ordinary one.
- `qualifiers.pb`: the table of `qualifiers.apk` as an app bundle has it, by
  `aapt2 convert`.
- `library.aar`: an Android library: `classes.jar`, and native libraries.
- `web.war`, `suite.ear`: a web application, with a JAR in it; and an
  enterprise application, with that (stored) and a JAR (compressed).
- `shared.jmod`: a module, by the JDK's `jmod`.
- `*.txt`: what the tools say of them, which the tests compare with:
  `aapt2 dump badging`, `resources`, and `xmltree`, and `apksigner verify -v
  --print-certs`. (`app.aab.AndroidManifest.xml.txt` is of the APK that
  `aapt2 link --proto-format` writes, whose manifest the bundle's is.)

The signing keys are made anew by each build, so the signed files change
with it.
