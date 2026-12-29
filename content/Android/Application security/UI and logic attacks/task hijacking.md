---
title: "Task hijacking"
weight: 6
description: "Explore the Task Hijacking vulnerability in Android applications. Learn how misconfigured AndroidManifest.xml settings can allow malicious apps to take over legitimate ones, potentially leading to information theft."
---

## Introduction

Task hijacking is a vulnerability that affects Android applications due to the configuration of Task Control features in the `AndroidManifest.xml` file. This flaw can allow an attacker or a malicious app to take over legitimate apps, potentially leading to information theft.

**Scenario**

> Based on "Android Task hijacking" by Evgeny Blashko & Yury Shabalin — Positive Hack Days PHDays VII

**Security implication (this scenario)**

When the back button is pressed on `Bank-Main-Activity`, the user will go to the `Mal-Activity 2`.

> **Note**:
>
> * There are many other scenarios, in this case we focus only on this one. For more details on other scenarios, refer to \[[↗](https://www.youtube.com/watch?v=lLBeoufO_Bc)]. Slides \[[↗](https://www.slideshare.net/slideshow/android-task-hijacking/76515201)].
> * The remediation is to update to [`android:minSdkVersion="30"`](https://developer.android.com/privacy-and-security/risks/strandhogg): from Android 11, [the system adds the app UID to the task affinity](https://cs.android.com/android/platform/superproject/+/android-11.0.0_r1:frameworks/base/services/core/java/com/android/server/wm/ActivityRecord.java;l=1656-1670), so two different apps cannot share it. If older versions must be supported, `android:taskAffinity=""` on the activities is a partial mitigation.

**Requirements:**

* The app can be installed on **Android SDK version < 30 (Android 11)**. Check `android:minSdkVersion` is < 30 in `AndroidManifest.xml`
  * This vulnerability is patched from **Android SDK version 30**. \[[↗](https://developer.android.com/privacy-and-security/risks/strandhogg)]
* `android:launchMode="singleTask"` in `AndroidManifest.xml` (necessary for this scenario)
  * Without it, the app is still vulnerable: tapping its icon can open the malicious activity directly.

---

## Testing

You can use [malware apk](https://github.com/ivan-sincek/malware-apk) by ivan sincek.

To hijack a task, modify the task affinity in `AndroidManifest.xml` of `malware.apk` under `MainActivity`. Set it to `PackageNameVictim` and rebuild the APK.

Example:

```xml
<! -- AndroidManifest.xml victim.apk -->
<manifest ... package="com.victim.bank" ...>

<! -- AndroidManifest.xml malware.apk -->
<activity android:name="com.kira.malware.activities.MainActivity" android:exported="true" android:taskAffinity="com.victim.bank" ...>
```
