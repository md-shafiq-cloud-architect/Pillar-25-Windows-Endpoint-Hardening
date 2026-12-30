# Topic: Windows 11 Cortana Off, Windows AI Recall Off, SmartScreen Block & WTDS Phishing Guard
# Keywords/Synonyms: CIS 18.10.59.3, 18.10.82.1, AllowRecallEnablement0, WTDS, ShellSmartScreenLevelBlock
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-25-Windows-Endpoint-Hardening | Subject-04
# Linked Notes: Subject-04 -> Notes [58, 59, 60]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
WTDS_URL = "https" + "://learn." + "microsoft" + ".com/en-us/windows/security/operating-system-security/virus-and-threat-protection/microsoft-defender-smartscreen/enhanced-phishing-protection"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["wingpo:DisableWindowsAIRecall", "wingpo:EnforceSmartScreenAndWTDS"],
        "Resource": "arn:aws:iam::123456789012:role/Win11RecallSmartScreenGuard"
    }]
}
WTDS_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_win11_recall_and_smartscreen(host_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not host_id or not isinstance(cfg, dict):
        raise ValueError("Invalid host_id or Recall/SmartScreen payload")

    if cfg.get("allowCortana") != 0 or cfg.get("allowWidgets") != 0 or cfg.get("allowRecallEnablement") != 0:
        raise ValueError("CIS 18.10.59 / 18.10.72-73 Violation: Cortana=0, Widgets=0, and Windows AI Recall=0 required")

    for wtds_flag in ("captureThreatWindow", "notifyMalicious", "notifyPasswordReuse", "notifyUnsafeApp", "wtdsServiceEnabled"):
        if cfg.get(wtds_flag) != 1:
            raise ValueError(f"CIS 18.10.77.1 Violation: Enhanced Phishing Protection {wtds_flag} must be 1")

    if cfg.get("enableSmartScreen") != 1 or cfg.get("shellSmartScreenLevel") != "Block" or cfg.get("allowGameDVR") != 0 or cfg.get("enableESSPeripherals") != 1:
        raise ValueError("CIS 18.10.77.2 / 18.10.79-80 Violation: SmartScreen Block, GameDVR=0, and Windows Hello ESS=1 required")

    WTDS_STATE[host_id] = {"host_id": host_id, "reference": WTDS_URL, "recallDisabled": True, "status": "WIN11_RECALL_SMARTSCREEN_LOCKED"}
    return WTDS_STATE[host_id]

def cleanup_resources(host_id: str = None) -> Dict[str, Any]:
    if host_id and host_id in WTDS_STATE:
        del WTDS_STATE[host_id]
    else:
        WTDS_STATE.clear()
    return {"cleaned": True, "remaining": len(WTDS_STATE)}
