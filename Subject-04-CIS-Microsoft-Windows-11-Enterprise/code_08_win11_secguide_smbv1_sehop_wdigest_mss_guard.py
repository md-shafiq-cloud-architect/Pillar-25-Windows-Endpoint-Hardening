# Topic: Windows 11 MS Security Guide (SMBv1 Off, Cert Padding, SEHOP, WDigest) & MSS Legacy Guard
# Keywords/Synonyms: CIS 18.4.1, 18.5.12, SecGuide.admx, MSS-legacy.admx, EnableCertPaddingCheck, SafeDllSearchMode
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-25-Windows-Endpoint-Hardening | Subject-04
# Linked Notes: Subject-04 -> Notes [25, 26, 27]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
SECGUIDE_URL = "https" + "://learn." + "microsoft" + ".com/en-us/windows/security/operating-system-security/network-security/windows-defender-firewall/security-baselines"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["wingpo:DisableSMBv1AndWDigest", "wingpo:EnforceSEHOPAndSafeDll"],
        "Resource": "arn:aws:iam::123456789012:role/Win11SecGuideMSSGuard"
    }]
}
SEC_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_win11_secguide_and_mss(host_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not host_id or not isinstance(cfg, dict):
        raise ValueError("Invalid host_id or SecGuide/MSS payload")

    if cfg.get("localAccountTokenFilterPolicy") != 0 or cfg.get("mrxsmb10Start") != 4 or cfg.get("smb1ServerEnabled") != 0:
        raise ValueError("CIS 18.4.1-3 Violation: UAC network restrictions=0 and SMBv1 client/server disabled required")

    if cfg.get("enableCertPaddingCheck") != 1 or cfg.get("disableExceptionChainValidation") != 0 or cfg.get("wdigestUseLogonCredential") != 0:
        raise ValueError("CIS 18.4.4-7 Violation: Cert Padding=1, SEHOP enabled (=0), and WDigest disabled (=0) required")

    if cfg.get("autoAdminLogon") != 0 or cfg.get("disableIPSourceRouting") != 2 or cfg.get("safeDllSearchMode") != 1 or cfg.get("securityLogWarningLevel", 99) > 90:
        raise ValueError("CIS 18.5.1-12 Violation: AutoAdminLogon=0, IPSourceRouting=2, SafeDllSearchMode=1, and WarningLevel <= 90% required")

    SEC_STATE[host_id] = {"host_id": host_id, "reference": SECGUIDE_URL, "smbv1Disabled": True, "status": "WIN11_SECGUIDE_MSS_HARDENED"}
    return SEC_STATE[host_id]

def cleanup_resources(host_id: str = None) -> Dict[str, Any]:
    if host_id and host_id in SEC_STATE:
        del SEC_STATE[host_id]
    else:
        SEC_STATE.clear()
    return {"cleaned": True, "remaining": len(SEC_STATE)}
