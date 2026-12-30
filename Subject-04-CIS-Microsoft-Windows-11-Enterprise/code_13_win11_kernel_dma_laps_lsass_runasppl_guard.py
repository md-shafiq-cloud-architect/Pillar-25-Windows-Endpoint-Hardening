# Topic: Windows 11 Kernel DMA Protection, Windows LAPS (>=15-Char, <=30d) & LSASS RunAsPPL Guard
# Keywords/Synonyms: CIS 18.9.24.1, 18.9.27.2, KernelDMAProtection, WindowsLAPS, RunAsPPL, UEFILock
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-25-Windows-Endpoint-Hardening | Subject-04
# Linked Notes: Subject-04 -> Notes [38, 39]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
LAPS_URL = "https" + "://learn." + "microsoft" + ".com/en-us/windows-server/identity/laps/laps-overview"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["wingpo:EnforceWindowsLAPS", "wingpo:EnforceLSASSRunAsPPL"],
        "Resource": "arn:aws:iam::123456789012:role/Win11LAPSLSASSGuard"
    }]
}
LAPS_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_win11_kernel_dma_laps_and_lsass(host_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not host_id or not isinstance(cfg, dict):
        raise ValueError("Invalid host_id or LAPS/LSASS payload")

    if cfg.get("kernelDmaDeviceEnumerationPolicy") != 0:
        raise ValueError("CIS 18.9.24.1 Violation: Incompatible external DMA devices must be blocked (DeviceEnumerationPolicy=0)")

    if cfg.get("lapsBackupDirectory") not in (1, 2) or cfg.get("lapsPasswordEncryption") != 1 or cfg.get("lapsPasswordComplexity", 0) < 4:
        raise ValueError("CIS 18.9.26.1-4 Violation: LAPS backup directory (1 or 2), encryption=1, and complexity >= 4 required")

    if cfg.get("lapsPasswordLength", 0) < 15 or not (1 <= cfg.get("lapsPasswordAgeDays", 99) <= 30) or not (1 <= cfg.get("lapsPostAuthGraceHours", 99) <= 8):
        raise ValueError("CIS 18.9.26.5-8 Violation: LAPS length >= 15, age <= 30d, and post-auth grace 1..8h required")

    if cfg.get("allowCustomSSPsAPs") != 0 or cfg.get("lsassRunAsPPL") != 1:
        raise ValueError("CIS 18.9.27.1-2 Violation: Block custom LSASS SSPs/APs (=0) and LSASS RunAsPPL with UEFI Lock (=1) required")

    LAPS_STATE[host_id] = {"host_id": host_id, "reference": LAPS_URL, "lsassPPL": True, "status": "WIN11_LAPS_LSASS_LOCKED"}
    return LAPS_STATE[host_id]

def cleanup_resources(host_id: str = None) -> Dict[str, Any]:
    if host_id and host_id in LAPS_STATE:
        del LAPS_STATE[host_id]
    else:
        LAPS_STATE.clear()
    return {"cleaned": True, "remaining": len(LAPS_STATE)}
