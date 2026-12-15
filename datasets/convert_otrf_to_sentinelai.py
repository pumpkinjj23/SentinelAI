"""
Converts raw OTRF Security-Datasets (Mordor) Winlogbeat/NXLog NDJSON archives or files
into SentinelAI-ready JSON records while preserving all original raw event fields and
source provenance metadata.
"""
import argparse
import json
from pathlib import Path
from typing import Any, Dict, List
import zipfile

CURATED_SPECS = [
    # Attack-stage telemetry captured verbatim from OTRF Security-Datasets
    ("otrf_mshta.zip", 0, "otrf-001", True, "T1070.001", "Audit Log Cleared (Event ID 1102)"),
    ("otrf_mshta.zip", 3, "otrf-002", True, "T1218.005", "Mshta VBScript->PowerShell Process Create (Security 4688)"),
    ("otrf_mshta.zip", 274, "otrf-003", True, "T1218.005", "Sysmon Event ID 1: mshta.exe spawning PowerShell"),
    ("otrf_mshta.zip", 397, "otrf-004", True, "T1059.001", "Sysmon Event ID 1: PowerShell spawned by mshta.exe"),
    ("otrf_smb_lateral.zip", 60, "otrf-005", True, "T1021.002", "Security Event ID 5145: SMB C$ Share Access (GruntHTTP.exe)"),
    ("otrf_smb_lateral.zip", 211, "otrf-006", True, "T1105", "Sysmon Event ID 11: Remote binary GruntHTTP.exe written to ProgramData"),
    ("otrf_dcsync.zip", 119, "otrf-007", True, "T1003.006", "Security Event ID 4662: Active Directory DCSync Replication GUID"),
    ("otrf_dcsync.zip", 125, "otrf-008", True, "T1003.001", "Sysmon Event ID 10: Process Access involving lsass.exe and GruntHTTP.exe"),
    ("otrf_dcsync.zip", 135, "otrf-009", True, "T1105", "Sysmon Event ID 3: Covenant GruntHTTP.exe C2 Network Connection"),
    ("otrf_promptcreds.zip", 64, "otrf-010", True, "T1056.002", "Sysmon Event ID 7: PowerShell loaded credui.dll (Credential Prompt GUI Capture)"),
    # Benign OS background events captured verbatim from the exact same OTRF datasets
    ("otrf_mshta.zip", 2, "otrf-011", False, None, "Benign Windows Filtering Platform permit (AzureGuestAgent)"),
    ("otrf_mshta.zip", 233, "otrf-012", False, None, "Benign Sysmon Event ID 10 by svchost.exe"),
    ("otrf_smb_lateral.zip", 3, "otrf-013", False, None, "Benign WFP permitted connection on WORKSTATION5"),
    ("otrf_smb_lateral.zip", 8, "otrf-014", False, None, "Benign Sysmon Event ID 5 svchost.exe process terminated"),
    ("otrf_smb_lateral.zip", 18, "otrf-015", False, None, "Benign TrustedInstaller.exe servicing activity"),
    ("otrf_dcsync.zip", 0, "otrf-016", False, None, "Benign WFP permitted connection by svchost.exe"),
    ("otrf_dcsync.zip", 4, "otrf-017", False, None, "Benign Sysmon Event ID 7 DLL load by svchost.exe"),
    ("otrf_promptcreds.zip", 20, "otrf-018", False, None, "Benign Explorer.EXE process access to conhost.exe"),
]

SOURCE_REPO_MAP = {
    "otrf_mshta.zip": "https://github.com/OTRF/Security-Datasets/blob/master/datasets/atomic/windows/defense_evasion/host/cmd_mshta_vbscript_execute_psh.zip",
    "otrf_promptcreds.zip": "https://github.com/OTRF/Security-Datasets/blob/master/datasets/atomic/windows/credential_access/host/psh_input_capture_promptforcreds.zip",
    "otrf_smb_lateral.zip": "https://github.com/OTRF/Security-Datasets/blob/master/datasets/atomic/windows/lateral_movement/host/covenant_copy_smb_CreateRequest.zip",
    "otrf_dcsync.zip": "https://github.com/OTRF/Security-Datasets/blob/master/datasets/atomic/windows/credential_access/host/covenant_dcsync_dcerpc_drsuapi_DsGetNCChanges.zip",
}


def load_events_from_zip(zip_path: Path) -> List[Dict[str, Any]]:
    with zipfile.ZipFile(zip_path, "r") as zf:
        member = zf.namelist()[0]
        with zf.open(member) as f:
            return [json.loads(line) for line in f if line.strip()]


def build_curated_otrf_dataset(datasets_dir: Path) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    cache: Dict[str, List[Dict[str, Any]]] = {}
    samples: List[Dict[str, Any]] = []
    ground_truth: List[Dict[str, Any]] = []

    for zip_name, idx, ext_id, is_mal, mitre_id, label in CURATED_SPECS:
        zip_path = datasets_dir / zip_name
        if not zip_path.exists():
            raise FileNotFoundError(f"Missing OTRF archive: {zip_path}")
        if zip_name not in cache:
            cache[zip_name] = load_events_from_zip(zip_path)
        raw_event = dict(cache[zip_name][idx])
        raw_event["id"] = ext_id
        raw_event["_otrf_provenance"] = {
            "source_archive": zip_name,
            "source_event_index": idx,
            "source_url": SOURCE_REPO_MAP.get(zip_name, ""),
            "label_note": label,
        }
        samples.append(raw_event)
        ground_truth.append(
            {
                "external_id": ext_id,
                "expected_is_malicious": is_mal,
                "expected_mitre_ids": [mitre_id] if mitre_id else [],
                "source_archive": zip_name,
                "label_note": label,
            }
        )
    return samples, ground_truth


def main() -> None:
    parser = argparse.ArgumentParser(description="Build SentinelAI public OTRF benchmark JSON from local OTRF zips.")
    parser.add_argument("--datasets-dir", default=str(Path(__file__).resolve().parent))
    args = parser.parse_args()
    datasets_dir = Path(args.datasets_dir)
    samples, gt = build_curated_otrf_dataset(datasets_dir)
    (datasets_dir / "public_otrf_sample.json").write_text(
        json.dumps(samples, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    (datasets_dir / "public_otrf_ground_truth.json").write_text(
        json.dumps(gt, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    print(f"Wrote {len(samples)} authentic OTRF events to public_otrf_sample.json")


if __name__ == "__main__":
    main()
