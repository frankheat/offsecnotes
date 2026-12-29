---
title: "Security misconfiguration"
description: "Learn about common Android security misconfigurations like adb backup, debuggable flags, and WebView debugging."
---

## Exploiting exported activities

If an activity involving sensitive information is exported, it could potentially bypass authentication mechanisms, allowing unauthorized access.

Example:

```xml
<activity android:name="com.example.demo.HiddenActivity" android:exported="true">
</activity>
```

Test with adb:

```sh
adb shell am start -n com.example.demo/com.example.demo.MainActivity
```

Test with a custom android application:

```java
Intent intent = new Intent();
intent.setClassName("com.example.myapplication", "com.example.myapplication.SecondActivity");
startActivity(intent);
```

---

## Backup

### adb backup

`adb backup` allows you to create a backup of an Android device's data. It can back up app data, system setting, etc.

**Testing**

**Requirements** (`AndroidManifest.xml`):

- App with `targetSdkVersion` 30 or lower, or device with Android 11 or lower: `android:allowBackup="true"` (default value if the attribute is missing).
- App with `targetSdkVersion` 31 or higher on Android 12+: [`android:debuggable="true"`, regardless of `allowBackup`](https://cs.android.com/android/platform/superproject/+/android-16.0.0_r1:frameworks/base/services/backup/java/com/android/server/backup/utils/BackupEligibilityRules.java;l=220-259).

If the app does not meet the requirements, the command does not return an error but the backup is empty.

```sh
# Backup one application with its apk
adb backup -apk <package_name> -f <backup_name>.ab

# Restore backup
adb restore <backup_name>.ab
```

```sh
# Alternative way
adb shell
bu backup <package_name>

# Restore
adb shell
bu restore backup.ab
```

### Auto Backup

[Auto Backup](https://developer.android.com/identity/data/autobackup) saves the app data to the user's Google Drive. It depends on `android:allowBackup="true"`, **even on Android 12+**. Check whether sensitive files are excluded with `dataExtractionRules` (Android 12+) or `fullBackupContent` (Android 11 and lower).

**Testing**

To see which files are included, use the local transport on a rooted test device:

```sh
adb root
# Select the local transport first, so nothing is sent to Google Drive
adb shell bmgr transport com.android.localtransport/.LocalTransport
adb shell bmgr enable true
adb shell bmgr backupnow <package_name>

# Get the backup and list its files
adb pull /data/data/com.android.localtransport/files/1/_full/<package_name>
tar -tf <package_name>
```

---


## Debuggable

The `android:debuggable` attribute indicates if the application is debuggable and it is set to `false` by default \[[↗](https://developer.android.com/privacy-and-security/risks/android-debuggable)]. Check `android:debuggable="true"` in the `AndroidManifest.xml`.

> **Note**: You cannot release a debuggable app on Google Play Store \[[↗](https://developer.android.com/studio/publish/preparing.html#turn-off-debugging)] \[[↗](https://stackoverflow.com/questions/53030583/uploaded-a-debuggable-apk-to-google-play)].

**Impact**

1. Debug an application. See [Debug application code](/Android/Analysis%20and%20reversing/debug%20application%20code.html)
2. You can use `run-as` command to read and extract, **without root privileges**, all files inside the app internal storage. \[[↗](https://android.googlesource.com/platform/system/core.git/+/android-4.2.2_r1/run-as/run-as.c)].

    ```sh
    adb shell
    run-as com.package id
    ```

    **Extract data from internal storage**
    ```sh
    adb exec-out run-as <package_name> tar c . > output.tar
    ```

---

## WebView - Debug

**Requirements:**

* `setWebContentsDebuggingEnabled` is set to true
* OR `android:debuggable="true"`  (`setWebContentsDebuggingEnabled` is enabled automatically if the app is declared). More info: [setWebContentsDebuggingEnabled](https://developer.android.com/reference/android/webkit/WebView#setWebContentsDebuggingEnabled\(boolean\)).

**Testing**

1. Open the application on your phone
2. Open chrome on your machine `chrome://inspect/#devices`
3. In the “Remote Target” section, you will find the device and the app. Click on `inspect`.
4. Now you can look for Application Storage, Network traffic, etc.
