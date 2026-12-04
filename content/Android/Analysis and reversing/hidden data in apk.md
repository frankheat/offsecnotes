---
title: "Hidden data in APK files"
description: "Why bytes after the declared end of a file inside an APK are ignored by Android but readable by the app, how this is used to hide payloads, and how to look for it."
---

## The idea

Many of the files that Android parses inside an APK have a **declared end**: a size written in a header, or an end marker. For several of them, Android reads only up to that point and ignores whatever comes after.

Those extra bytes are still part of the APK. They are signed with everything else, and the app can read them, because an app can always open its own APK (`getApplicationInfo().sourceDir`).

So there is a gap between **what Android parses** and **what the file actually contains**. That gap can hold anything: a configuration, a key, an encrypted DEX that gets loaded at runtime.

Two ingredients are enough:

1. A parser that trusts a declared end.
2. An app that reads its own APK.

---

## Example: AndroidManifest.xml

Inside the APK, `AndroidManifest.xml` is binary XML (AXML). Its header stores the size of the whole document at offset 4. Android parses exactly that many bytes.

```
AndroidManifest.xml (entry inside the APK)
┌──────────────────────────────┬──────────────────┐
│ AXML document                │ payload          │
└──────────────────────────────┴──────────────────┘
^ header: declared size        ^ ignored by Android,
                                 read by the app
```

1. Append the payload to the manifest, without changing the declared size.
2. Rebuild, zipalign and sign the APK as usual. The signature covers the modified manifest, so it is valid.
3. At runtime the app reads the manifest entry from its own APK and takes the bytes after the declared size:

```java
try (ZipFile apk = new ZipFile(getApplicationInfo().sourceDir)) {
    // readAll(): helper that reads an InputStream into a byte[]
    byte[] manifest = readAll(apk.getInputStream(apk.getEntry("AndroidManifest.xml")));
    int declared = ByteBuffer.wrap(manifest, 4, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
    byte[] payload = Arrays.copyOfRange(manifest, declared, manifest.length);
    // e.g. new InMemoryDexClassLoader(ByteBuffer.wrap(payload), getClassLoader())
}
```

The app installs and runs normally. Original write-up \[[↗](https://blog.azzahid.com/posts/android-manifest-hide-payload/)].

```sh
# Check: declared size vs real size
unzip -p target.apk AndroidManifest.xml | python3 -c '
import sys, struct
d = sys.stdin.buffer.read()
print("declared:", struct.unpack_from("<I", d, 4)[0], "actual:", len(d))'
```

---

## It is not about the manifest

The manifest is just one instance. The same reasoning applies to any file whose parser stops at a declared end, but it has to be checked case by case. On Android 12 and 15 emulators it also worked for:

* a layout (`res/layout/*.xml`, same binary XML format) and `resources.arsc`
* a PNG, after its `IEND` chunk
* a native library (`.so`), extracted at install time
* `classes.dex`, after its declared `file_size`, on Android 15 only. On Android 12 the runtime checks that size and the app fails to start.

One detail matters: the extra data must be **ignored cleanly**. In the manifest, random bytes placed *between* two chunks broke parsing and the install failed. The same bytes wrapped in a well-formed chunk of an unknown type were skipped.

---

## Why analysis tools miss it

Tools such as jadx and apktool also trust the declared end. So they show you **what Android sees**: a normal manifest, a normal layout, a normal resource table. With data appended to these files, neither tool gave any hint in its output.

The data is not hidden by encryption. It is hidden by the **structure of the file**.

It gets worse when parsers disagree. If Android accepts a file that an analysis tool reads differently, the attacker can hide content *from the tool* (a **parser differential**). For example, an AXML manifest with an unknown chunk right after its string pool installs fine, but jadx 1.5.6 shows an empty manifest. Real malware abuses this, for example SoumniBot \[[↗](https://securelist.com/soumnibot-android-banker-obfuscates-app-manifest/112334/)].

---

## How to look for it

The hidden bytes do not show up in the usual tools, but two things can still be found: the **gap** between the declared end and the real size of a file, and the **code** that reads it. Three questions follow from that.

### Is there a gap? (structure)

**Measure it.** For every file with a declared end, compare the declared end with the real size. Bytes past the declared end are an anomaly worth investigating. The check from the example works for every binary XML file and for `resources.arsc`, which store their size at the same offset:

```sh
unzip -p target.apk resources.arsc | python3 -c '
import sys, struct
d = sys.stdin.buffer.read()
print("declared:", struct.unpack_from("<I", d, 4)[0], "actual:", len(d))'
```

**Compare parsers.** Different tools parse the same file with different code. If one tool complains and another does not, or two tools show different content, something in the file is unusual. It can be a tool bug, but it deserves a closer look. Read the warnings, don't skip them:

```sh
aapt2 dump badging target.apk   # warnings while parsing the manifest and resources.arsc
apktool d target.apk            # "W:" lines while decoding resources
jadx -d out target.apk          # compare the decoded files with apktool's
```

> **Limit**: you find only what you measure. Each check covers only the formats it knows.

### Who reads it? (code)

To use the hidden bytes, the app has to open its own APK, and at least the first piece of that code must be in the app's normal code. If the payload is code, the app also needs to load it at runtime.

```sh
jadx -d out target.apk
grep -rnE "sourceDir|getPackageCodePath" out/sources                # reads its own APK
grep -rnE "InMemoryDexClassLoader|DexClassLoader" out/sources       # loads code at runtime
```

> **Limit**: obfuscation, reflection and native code can hide this code from a simple search.

### What does it do with it? (runtime)

At runtime you do not need to know where the payload is hidden or how the code is obfuscated: watch the app while it uses it.

**The app reads its own APK.** This works whatever the payload is, code or data, and the stack trace points to the code that reads it. The hook covers `ZipFile` (and `JarFile`, which extends it). Other ways to read the file, such as `RandomAccessFile` or `FileInputStream`, need similar hooks.

```js
Java.perform(() => {
  const ZipFile = Java.use('java.util.zip.ZipFile');
  const ActivityThread = Java.use('android.app.ActivityThread');
  const Log = Java.use('android.util.Log');
  const Exception = Java.use('java.lang.Exception');
  ZipFile.$init.overloads.forEach((overload) => {
    overload.implementation = function (...args) {
      const app = ActivityThread.currentApplication();
      const path = args[0].toString();
      if (app !== null && path === app.getApplicationInfo().sourceDir.value) {
        console.log('[*] App opened its own APK: ' + path);
        console.log(Log.getStackTraceString(Exception.$new()));
      }
      return overload.call(this, ...args);
    };
  });
});
```

> **Note**: One opening can be printed more than once, because the `ZipFile` constructors call each other. Reading its own APK is not malicious by itself: anti-tampering checks, for example, may do it too. The stack trace tells you which code to analyze.

**The app loads code.** If the payload is code, catch it when it is loaded:

```js
Java.perform(() => {
  const IMDCL = Java.use('dalvik.system.InMemoryDexClassLoader');
  IMDCL.$init.overload('java.nio.ByteBuffer', 'java.lang.ClassLoader').implementation = function (buf, parent) {
    console.log('[*] InMemoryDexClassLoader: ' + buf.remaining() + ' bytes');
    return this.$init(buf, parent);
  };
});
```

> **Note**: This hooks only one constructor. Other constructors and loaders (`DexClassLoader`, `PathClassLoader`) need their own hooks.

> **Limit**: you see only the code paths that actually run. These hooks are on Java APIs: native code that opens the APK directly bypasses them.

### What existing tools cover

**apkInspector** \[[↗](https://github.com/erev0s/apkInspector)] is built for this kind of problem. It parses the ZIP and the manifest strictly, without trusting the declared sizes, and reports tampering indicators. In tests (version 1.3.7) it flagged data appended to the manifest and unknown chunks in it. It missed an unknown chunk right after the string pool, and it does not check files other than the manifest.

```sh
pip install apkInspector
apkInspector -apk target.apk -a
```

Tools based on signatures or rules, such as binwalk or APKiD, do not see this. The payload may have no known signature (binwalk 2.3.3 has no DEX signature) or be encrypted, and the anomaly is in the structure of the file, not in its content.

None of the tested tools flagged all the locations listed in *It is not about the manifest*.
