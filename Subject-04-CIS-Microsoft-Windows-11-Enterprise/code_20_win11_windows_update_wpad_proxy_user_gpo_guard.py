# Topic: Windows 11 Update 0-Day Quality Patches, CIS.admx WPAD/Proxy Block & User Templates Guard
# Keywords/Synonyms: CIS 18.10.93.2.1, 19.7.46.2.1, DeferQualityUpdates0, DisableWpad, SaveZoneInformation2, PreventCodecDownload
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-25-Windows-Endpoint-Hardening | Subject-04
# Linked Notes: Subject-04 -> Notes [63, 64, 65, 66]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
WU_URL = "https" + "://learn." + "microsoft" + ".com/en-us/windows/deployment/update/waas-manage-updates-wufb"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["wingpo:EnforceWindowsUpdateAndWPAD", "wingpo:EnforceUserSecurityTemplates"],
        "Resource": "arn:aws:iam::123456789012:role/Win11UpdateWPADUserGuard"
    }]
}
WU_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_win11_update_wpad_and_user_gpo(host_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not host_id or not isinstance(cfg, dict):
        raise ValueError("Invalid host_id or Update/WPAD/User GPO payload")

    if cfg.get("disallowExploitProtectionOverride") != 1 or cfg.get("noAutoUpdate") != 0 or cfg.get("disablePauseUXAccess") != 1 or cfg.get("deferQualityUpdatesDays") != 0:
        raise ValueError("CIS 18.10.93-94 Violation: Exploit protection locked=1, AutoUpdate=0, Pause disabled=1, and 0-day Quality Updates required")

    if cfg.get("disableWpad") != 1 or cfg.get("disableProxyAuthSchemes") not in (256, 287):
        raise ValueError("CIS 18.11.1-2 Violation: CIS.admx DisableWpad=1 and DisableProxyAuthenticationSchemes (256 or 287) required")

    if cfg.get("saveZoneInformation") != 2 or cfg.get("scanWithAntiVirus") != 3 or cfg.get("noInplaceSharing") != 1 or cfg.get("preventCodecDownload") != 1:
        raise ValueError("CIS 19.7 Violation: User Attachment Zone Info=2, AV scan=3, NoInplaceSharing=1, and PreventCodecDownload=1 required")

    WU_STATE[host_id] = {"host_id": host_id, "reference": WU_URL, "wpadDisabled": True, "status": "WIN11_UPDATE_WPAD_USER_HARDENED"}
    return WU_STATE[host_id]

def cleanup_resources(host_id: str = None) -> Dict[str, Any]:
    if host_id and host_id in WU_STATE:
        del WU_STATE[host_id]
    else:
        WU_STATE.clear()
    return {"cleaned": True, "remaining": len(WU_STATE)}
