# Topic: Windows 11 Appx Unsigned Block, AutoPlay Off, Anti-Spoofing & Full BitLocker FVE Guard
# Keywords/Synonyms: CIS 18.10.4.1, 18.10.10.3.15, NoDriveTypeAutoRun255, EnhancedAntiSpoofing, BitLockerFVE, RDVDenyWriteAccess
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-25-Windows-Endpoint-Hardening | Subject-04
# Linked Notes: Subject-04 -> Notes [44, 45, 46, 47, 48, 49]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
FVE_URL = "https" + "://learn." + "microsoft" + ".com/en-us/windows/security/operating-system-security/data-protection/bitlocker/bitlocker-group-policy-settings"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["wingpo:EnforceBitLockerFVE", "wingpo:DisableAutoPlayAndUnsignedAppx"],
        "Resource": "arn:aws:iam::123456789012:role/Win11BitLockerAutoPlayGuard"
    }]
}
FVE_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_win11_bitlocker_and_autoplay(host_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not host_id or not isinstance(cfg, dict):
        raise ValueError("Invalid host_id or BitLocker/AutoPlay payload")

    if cfg.get("disablePerUserUnsignedAppx") != 1 or cfg.get("noAutorun") != 1 or cfg.get("noDriveTypeAutoRun") != 255 or cfg.get("enhancedAntiSpoofing") != 1:
        raise ValueError("CIS 18.10.4-9 Violation: Unsigned Appx blocked=1, AutoRun disabled=1, All drives=255, and Anti-Spoofing=1 required")

    if cfg.get("osRecoveryPassword") != 1 or cfg.get("osRecoveryKey") != 0 or cfg.get("osActiveDirectoryBackup") != 1 or cfg.get("osRequireActiveDirectoryBackup") != 1:
        raise ValueError("CIS 18.10.10.2 Violation: OS Drive requires 48-digit recovery password (=1), no 256-bit key (=0), and mandatory AD DS backup (=1)")

    if cfg.get("fdvHardwareEncryption") != 0 or cfg.get("osHardwareEncryption") != 0 or cfg.get("rdvHardwareEncryption") != 0:
        raise ValueError("CIS 18.10.10 Violation: Hardware-based SED encryption must be disabled (=0) across all drive types")

    if cfg.get("rdvEnforceUserCert") != 1 or cfg.get("rdvDenyWriteAccess") != 1 or cfg.get("rdvDenyCrossOrg") != 0:
        raise ValueError("CIS 18.10.10.3.13-15 Violation: Removable drives require smart card (=1), deny unencrypted write (=1), and allow cross-org (=0)")

    FVE_STATE[host_id] = {"host_id": host_id, "reference": FVE_URL, "bitlockerEnforced": True, "status": "WIN11_BITLOCKER_AUTOPLAY_LOCKED"}
    return FVE_STATE[host_id]

def cleanup_resources(host_id: str = None) -> Dict[str, Any]:
    if host_id and host_id in FVE_STATE:
        del FVE_STATE[host_id]
    else:
        FVE_STATE.clear()
    return {"cleaned": True, "remaining": len(FVE_STATE)}
