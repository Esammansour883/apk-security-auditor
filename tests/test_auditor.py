import io
import struct
import tempfile
import unittest
import zipfile
from pathlib import Path

from apk_auditor import (
    APK_SIG_BLOCK_MAGIC,
    APK_SIG_SCHEME_V2_ID,
    APK_SIG_SCHEME_V3_ID,
    inspect_apk_signing_schemes,
    scan_apk_archive,
    scan_file_paths_xml,
    scan_manifest_xml,
    scan_network_security_xml,
)


def _build_synthetic_apk(include_v1: bool, scheme_ids: list[int]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("classes.dex", b"dex\n035\x00")
        if include_v1:
            zf.writestr("META-INF/CERT.RSA", b"\x30\x82\x01\x00")
    raw_zip = buf.getvalue()
    if not scheme_ids:
        return raw_zip

    eocd_pos = raw_zip.rfind(b"PK\x05\x06")
    cd_offset = struct.unpack_from("<I", raw_zip, eocd_pos + 16)[0]

    pairs = b""
    for sid in scheme_ids:
        payload = struct.pack("<I", sid) + b"mock-signature-payload"
        pairs += struct.pack("<Q", len(payload)) + payload

    size_of_block = len(pairs) + 8 + 16
    sig_block = (
        struct.pack("<Q", size_of_block)
        + pairs
        + struct.pack("<Q", size_of_block)
        + APK_SIG_BLOCK_MAGIC
    )

    new_cd_offset = cd_offset + len(sig_block)
    updated_eocd = (
        raw_zip[eocd_pos : eocd_pos + 16]
        + struct.pack("<I", new_cd_offset)
        + raw_zip[eocd_pos + 20 :]
    )
    return raw_zip[:cd_offset] + sig_block + raw_zip[cd_offset:eocd_pos] + updated_eocd


class ApkSecurityAuditorTests(unittest.TestCase):
    def test_manifest_detects_debuggable_backup_cleartext_and_unprotected_exports(self) -> None:
        manifest = """<?xml version="1.0" encoding="utf-8"?>
        <manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.app">
            <application
                android:debuggable="true"
                android:allowBackup="true"
                android:usesCleartextTraffic="true">
                <activity android:name=".MainActivity" android:exported="true">
                    <intent-filter>
                        <action android:name="android.intent.action.MAIN" />
                        <category android:name="android.intent.category.LAUNCHER" />
                    </intent-filter>
                </activity>
                <activity android:name=".DeepLauncherActivity" android:exported="true" />
                <provider
                    android:name=".OpenProvider"
                    android:authorities="com.example.app.open"
                    android:exported="true" />
                <receiver android:name=".BootReceiver" android:exported="true">
                    <intent-filter>
                        <action android:name="android.intent.action.BOOT_COMPLETED" />
                    </intent-filter>
                </receiver>
            </application>
        </manifest>"""
        findings = scan_manifest_xml(manifest)
        rule_ids = {f.rule_id for f in findings}
        self.assertEqual(rule_ids, {"AND-001", "AND-002", "AND-003", "AND-004", "AND-005"})

    def test_file_paths_detects_root_and_dot_wildcards(self) -> None:
        bad_paths = """<?xml version="1.0" encoding="utf-8"?>
        <paths>
            <root-path name="all" path="" />
            <cache-path name="root_cache" path="." />
            <cache-path name="scoped" path="exports/" />
        </paths>"""
        findings = scan_file_paths_xml(bad_paths)
        self.assertEqual([f.rule_id for f in findings], ["AND-006", "AND-007"])

    def test_network_security_config_detects_user_ca_and_cleartext(self) -> None:
        nsc = """<?xml version="1.0" encoding="utf-8"?>
        <network-security-config>
            <base-config cleartextTrafficPermitted="true">
                <trust-anchors>
                    <certificates src="system" />
                    <certificates src="user" />
                </trust-anchors>
            </base-config>
        </network-security-config>"""
        findings = scan_network_security_xml(nsc)
        self.assertEqual({f.rule_id for f in findings}, {"AND-008", "AND-009"})

    def test_apk_signing_block_detects_v1_only_vs_v2_v3(self) -> None:
        v2_v3_apk = _build_synthetic_apk(include_v1=True, scheme_ids=[APK_SIG_SCHEME_V2_ID, APK_SIG_SCHEME_V3_ID])
        self.assertEqual(inspect_apk_signing_schemes(v2_v3_apk), {"v2", "v3"})

        with tempfile.TemporaryDirectory() as td:
            p_v1 = Path(td) / "legacy_v1_only.apk"
            p_v1.write_bytes(_build_synthetic_apk(include_v1=True, scheme_ids=[]))
            f_v1 = scan_apk_archive(p_v1)
            self.assertEqual([f.rule_id for f in f_v1], ["AND-010"])

            p_v3 = Path(td) / "modern_v2_v3.apk"
            p_v3.write_bytes(v2_v3_apk)
            self.assertEqual(scan_apk_archive(p_v3), [])


if __name__ == "__main__":
    unittest.main()
