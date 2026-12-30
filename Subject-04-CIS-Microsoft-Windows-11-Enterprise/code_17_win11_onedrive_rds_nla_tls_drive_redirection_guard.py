# Topic: Windows 11 OneDrive Storage Block & RDS NLA, TLS Security Layer & Drive Redirection Guard
# Keywords/Synonyms: CIS 18.10.50.1, 18.10.57.3.11.1, DisableFileSyncNGSC, fDisableCdm, SecurityLayer2, UserAuthentication1
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-25-Windows-Endpoint-Hardening | Subject-04
# Linked Notes: Subject-04 -> Notes [55, 56, 57]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
RDS_URL = "https" + "://learn." + "microsoft" + ".com/en-us/windows-server/remote/remote-desktop-services/rds-security"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["wingpo:EnforceRDSSecurityAndNLA", "wingpo:DisableDriveAndClipboardRedirection"],
        "Resource": "arn:aws:iam::123456789012:role/Win11RDSSecurityGuard"
    }]
}
RDS_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_win11_onedrive_and_rds_security(host_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not host_id or not isinstance(cfg, dict):
        raise ValueError("Invalid host_id or OneDrive/RDS payload")

    if cfg.get("disableOneDriveSync") != 1 or cfg.get("disablePasswordSaving") != 1 or cfg.get("fDenyTSConnections") != 1:
        raise ValueError("CIS 18.10.50 / 18.10.57.2-3 Violation: OneDrive sync disabled=1, RDS password saving disabled=1, and inbound RDP denied=1 required")

    if cfg.get("fDisableCdm") != 1 or cfg.get("fDisableWebAuthn") != 1 or cfg.get("rdClipLevel") != 0:
        raise ValueError("CIS 18.10.57.3.3 Violation: Drive redirection disabled=1, WebAuthn redirection disabled=1, and clipboard transfer disabled=0 required")

    if cfg.get("fPromptForPassword") != 1 or cfg.get("fEncryptRPCTraffic") != 1 or cfg.get("rdpSecurityLayer") != 2 or cfg.get("rdpUserAuthNLA") != 1 or cfg.get("rdpMinEncryptionLevel") != 3:
        raise ValueError("CIS 18.10.57.3.9 Violation: Prompt password=1, secure RPC=1, TLS layer=2, NLA=1, and High encryption=3 required")

    RDS_STATE[host_id] = {"host_id": host_id, "reference": RDS_URL, "nlaEnforced": True, "status": "WIN11_ONEDRIVE_RDS_LOCKED"}
    return RDS_STATE[host_id]

def cleanup_resources(host_id: str = None) -> Dict[str, Any]:
    if host_id and host_id in RDS_STATE:
        del RDS_STATE[host_id]
    else:
        RDS_STATE.clear()
    return {"cleaned": True, "remaining": len(RDS_STATE)}
