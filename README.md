# apk-security-auditor

Lightweight, zero-dependency static security scanner for **Android source repositories**, **decoded JADX / Apktool resources**, and **`.apk` release archives**.

Built in pure Python 3 standard library for fast CI/CD gating and white-box security code reviews.

---

## Security Checks (`AND-001` – `AND-011`)

| Rule ID | Severity | Check Description |
| :--- | :--- | :--- |
| `AND-001` | **HIGH** | `android:debuggable="true"` left enabled in manifest (`JDWP` attach risk). |
| `AND-002` | **MEDIUM** | `android:allowBackup="true"` permitting local `adb backup` data extraction. |
| `AND-003` | **HIGH** | `android:usesCleartextTraffic="true"` allowing unencrypted HTTP traffic. |
| `AND-004` | **HIGH** | Exported `ContentProvider` lacking signature/read/write permissions. |
| `AND-005` | **MEDIUM** | Unprotected exported `Activity`, `Service`, or `BroadcastReceiver` (excluding `MAIN/LAUNCHER` and protected AOSP system-only broadcasts). |
| `AND-006` | **HIGH** | `FileProvider` exposing `<root-path>` across the device filesystem. |
| `AND-007` | **MEDIUM** | `FileProvider` sharing storage roots (`path="."` or `path="/"`) instead of dedicated subdirectories. |
| `AND-008` | **HIGH** | `cleartextTrafficPermitted="true"` inside `network_security_config.xml`. |
| `AND-009` | **MEDIUM** | User-installed CA trust (`<certificates src="user" />`) outside `<debug-overrides>`. |
| `AND-010` | **HIGH** | `.apk` signed with JAR `v1` only without `APK Signature Scheme v2/v3` block (`CVE-2017-13156` Janus class). |
| `AND-011` | **HIGH** | Unsigned `.apk` archive lacking both `META-INF` and `APK Sig Block 42`. |

---

## Usage

Scan an Android Studio project directory, a decoded manifest/XML file, or a built `.apk`:

```bash
# Scan an Android source repository
python apk_auditor.py /path/to/android-project

# Emit JSON report and fail CI pipeline if HIGH findings exist
python apk_auditor.py app-release.apk --json --fail-on high
```

## Running Unit Tests

```bash
python -m unittest discover -s tests -v
```

## License

Released under the [MIT License](LICENSE).
