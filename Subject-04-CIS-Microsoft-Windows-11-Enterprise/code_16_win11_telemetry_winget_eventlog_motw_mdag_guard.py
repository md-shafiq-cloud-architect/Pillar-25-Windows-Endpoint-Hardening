# Topic: Windows 11 Telemetry Cap, winget Block, Event Log Sizes, MOTW & Defender App Guard
# Keywords/Synonyms: CIS 18.10.16.1, 18.10.43.6, AllowTelemetry, EnableAppInstaller0, SecurityMaxSize196608, MDAG
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-25-Windows-Endpoint-Hardening | Subject-04
# Linked Notes: Subject-04 -> Notes [50, 51, 52, 53, 54]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
MDAG_URL = "https" + "://learn." + "microsoft" + ".com/en-us/windows/security/application-security/application-isolation/microsoft-defender-application-guard/md-app-guard-overview"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["wingpo:DisableWingetAndConfigureLogs", "wingpo:EnforceMDAGManagedMode"],
        "Resource": "arn:aws:iam::123456789012:role/Win11WingetLogsMDAGGuard"
    }]
}
MDAG_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_win11_winget_logs_and_mdag(host_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not host_id or not isinstance(cfg, dict):
        raise ValueError("Invalid host_id or Winget/Logs/MDAG payload")

    if cfg.get("allowTelemetry") not in (0, 1) or cfg.get("doDownloadMode") == 3 or cfg.get("enableAppInstaller") != 0 or cfg.get("enableWingetCli") != 0:
        raise ValueError("CIS 18.10.16-18 Violation: Telemetry <= 1, Delivery Optimization != Internet (3), and App Installer/winget disabled (=0) required")

    if cfg.get("securityLogMaxSizeKB", 0) < 196608 or cfg.get("appLogMaxSizeKB", 0) < 32768 or cfg.get("systemLogMaxSizeKB", 0) < 32768:
        raise ValueError("CIS 18.10.26 Violation: Security log >= 196,608 KB and App/System logs >= 32,768 KB required")

    if cfg.get("disableMotWOnInsecurePathCopy") != 0 or cfg.get("noDataExecutionPrevention") != 0:
        raise ValueError("CIS 18.10.29 Violation: Mark of the Web (=0) and Explorer DEP (=0) must remain enabled")

    if cfg.get("auditApplicationGuard") != 1 or cfg.get("mdagCameraMicRedirection") != 0 or cfg.get("mdagSaveFilesToHost") != 0 or cfg.get("mdagManagedMode") != 1:
        raise ValueError("CIS 18.10.43 Violation: MDAG managed mode=1, audit=1, camera/mic=0, and save to host=0 required")

    MDAG_STATE[host_id] = {"host_id": host_id, "reference": MDAG_URL, "mdagManaged": True, "status": "WIN11_WINGET_LOGS_MDAG_HARDENED"}
    return MDAG_STATE[host_id]

def cleanup_resources(host_id: str = None) -> Dict[str, Any]:
    if host_id and host_id in MDAG_STATE:
        del MDAG_STATE[host_id]
    else:
        MDAG_STATE.clear()
    return {"cleaned": True, "remaining": len(MDAG_STATE)}
