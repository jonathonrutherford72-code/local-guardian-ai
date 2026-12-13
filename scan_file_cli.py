"""
Local Guardian AI — File Explorer Right-Click Scanner CLI & Context Menu Installer.

Usage:
  python scan_file_cli.py "<path-to-file>"      # Scan a single file (invoked by Explorer right-click)
  python scan_file_cli.py --install-menu        # Add "Scan with Local Guardian AI" to Explorer (HKCU, no Admin)
  python scan_file_cli.py --uninstall-menu      # Remove Explorer context menu entry
"""

import json
import os
import sys
import winreg
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(BASE_DIR))

from ai_engine import LocalAIEngine
from security_scanner import SecurityScanner
from threat_intel import ThreatIntelDB

MENU_KEY_PATH = r"Software\Classes\*\shell\ScanWithLocalGuardian"
MENU_CMD_PATH = MENU_KEY_PATH + r"\command"


def load_config() -> dict:
    cfg_path = BASE_DIR / "config.json"
    if not cfg_path.exists():
        cfg_path = BASE_DIR / "config.example.json"
    return json.loads(cfg_path.read_text(encoding="utf-8"))


def is_context_menu_installed() -> bool:
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, MENU_KEY_PATH):
            return True
    except OSError:
        return False


def install_context_menu() -> dict:
    python_exe = sys.executable
    script_path = str(BASE_DIR / "scan_file_cli.py")
    cmd = f'"{python_exe}" "{script_path}" "%1"'
    ico_path = BASE_DIR / "static" / "favicon.ico"
    icon_val = str(ico_path) if ico_path.exists() else r"C:\Windows\System32\imageres.dll,102"
    try:
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, MENU_KEY_PATH) as k:
            winreg.SetValueEx(k, "", 0, winreg.REG_SZ, "Scan with Local Guardian AI")
            winreg.SetValueEx(k, "Icon", 0, winreg.REG_SZ, icon_val)
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, MENU_CMD_PATH) as ck:
            winreg.SetValueEx(ck, "", 0, winreg.REG_SZ, cmd)
        return {"ok": True, "installed": True, "command": cmd, "icon": icon_val}
    except Exception as exc:
        return {"ok": False, "installed": False, "error": str(exc)}


def uninstall_context_menu() -> dict:
    try:
        try:
            winreg.DeleteKey(winreg.HKEY_CURRENT_USER, MENU_CMD_PATH)
        except OSError:
            pass
        try:
            winreg.DeleteKey(winreg.HKEY_CURRENT_USER, MENU_KEY_PATH)
        except OSError:
            pass
        return {"ok": True, "installed": False}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def run_interactive_scan(target_file: str) -> None:
    os.system("title Local Guardian AI - File Scanner")
    print("=" * 72)
    print("  LOCAL GUARDIAN AI — ON-DEMAND FILE SHIELD SCAN")
    print("=" * 72)
    print(f"Target File : {target_file}")
    print("-" * 72)

    cfg = load_config()
    ai = LocalAIEngine(cfg)
    intel = ThreatIntelDB(cfg)
    scanner = SecurityScanner(cfg, ai, threat_intel=intel)

    def log(msg: str) -> None:
        print(f"  [*] {msg}")

    result = scanner.scan_single_file(
        target_file,
        auto_update_policies=True,
        use_ai=True,
        run_defender=True,
        log_cb=log,
    )

    print("-" * 72)
    if not result.get("ok"):
        print(f"ERROR: {result.get('error')}")
        input("\nPress Enter to close...")
        return

    if result.get("verdict_clean") and "finding" not in result:
        print(f"RESULT      : CLEAN / TRUSTED ({result.get('verdict')})")
        print(f"SHA-256     : {result.get('sha256')}")
        print(f"Explanation : {result.get('explanation')}")
        input("\nPress Enter to close...")
        return

    f = result["finding"]
    risk = f.get("risk_level", "Benign")
    print(f"RISK LEVEL  : {risk.upper()}")
    print(f"VERDICT     : {f.get('verdict')}")
    print(f"RECOMMENDED : {f.get('recommended_action')}")
    print(f"SHA-256     : {f.get('sha256')}")
    if f.get("signature_status"):
        print(f"SIGNATURE   : {f.get('signature_status')} {f.get('signer', '')}".strip())
    if f.get("indicators"):
        print("INDICATORS  :")
        for ind in f["indicators"]:
            print(f"  - {ind}")
    print(f"EXPLANATION : {f.get('explanation')}")
    ps = result.get("policy_summary", {})
    print(
        f"\nPolicies    : {ps.get('sha256_count', 0)} malware hashes | "
        f"{ps.get('ip_count', 0)} C2 IPs | {ps.get('host_count', 0)} malware hosts | "
        f"Updated {ps.get('last_updated', 'Never')}"
    )
    print("=" * 72)

    choice = input("\nAction: [Q] Quarantine file  |  [A] Trust / Allowlist  |  [Enter] Close > ").strip().lower()
    if choice == "q":
        qres = scanner.quarantine_file(target_file, reason=f.get("verdict", "Explorer right-click quarantine"))
        if qres.get("ok"):
            print(f"\n[OK] File safely neutralized & quarantined! (Restore anytime in Local Guardian AI Dashboard)")
        else:
            print(f"\n[FAILED] {qres.get('error')}")
        input("\nPress Enter to close...")
    elif choice == "a":
        ares = intel.add_allowlist(f.get("sha256") or target_file, kind="sha256" if f.get("sha256") else "path", note=f"Trusted via Explorer scan: {f.get('name')}")
        print(f"\n[OK] Added to Local Guardian Allowlist: {ares}")
        input("\nPress Enter to close...")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python scan_file_cli.py <file_path> | --install-menu | --uninstall-menu")
        sys.exit(1)
    arg = sys.argv[1]
    if arg == "--install-menu":
        print(json.dumps(install_context_menu(), indent=2))
    elif arg == "--uninstall-menu":
        print(json.dumps(uninstall_context_menu(), indent=2))
    else:
        run_interactive_scan(arg)
