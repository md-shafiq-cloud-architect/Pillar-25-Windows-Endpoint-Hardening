# Topic: Windows 11 Security Options (Guest Off, Secure Channel, CAD, <=900s Inactivity & Legal Notice) Guard
# Keywords/Synonyms: CIS 2.3.1.1, 2.3.7.8, LimitBlankPasswordUse, SealSecureChannel, InactivityTimeoutSecs900
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-25-Windows-Endpoint-Hardening | Subject-04
# Linked Notes: Subject-04 -> Notes [8, 9, 10]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
SEC_OPT_URL = "https" + "://learn." + "microsoft" + ".com/en-us/windows/security/threat-protection/security-policy-settings/security-options"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["wingpo:EnforceInteractiveLogonOptions", "wingpo:EnforceSecureChannel"],
        "Resource": "arn:aws:iam::123456789012:role/Win11LogonSecureChannelGuard"
    }]
}
LOGON_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_win11_accounts_and_interactive_logon(host_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not host_id or not isinstance(cfg, dict):
        raise ValueError("Invalid host_id or Security Options payload")

    if cfg.get("guestAccountDisabled") is not True or cfg.get("limitBlankPasswordUse") != 1 or cfg.get("adminRenamed") is not True:
        raise ValueError("CIS 2.3.1.1-4 Violation: Guest disabled, blank passwords console-only, and default accounts renamed required")

    if cfg.get("sealSecureChannel") != 1 or cfg.get("signSecureChannel") != 1 or not (1 <= cfg.get("maxMachinePasswordAgeDays", 99) <= 30) or cfg.get("requireStrongKey") != 1:
        raise ValueError("CIS 2.3.6.1-6 Violation: Secure channel seal/sign=1, machine password age <= 30d, and strong key=1 required")

    if cfg.get("disableCAD") != 0 or cfg.get("dontDisplayLastUserName") != 1 or not (1 <= cfg.get("inactivityTimeoutSecs", 9999) <= 900):
        raise ValueError("CIS 2.3.7.1-3 Violation: Require CTRL+ALT+DEL, hide last username, and inactivity timeout <= 900s required")

    if not str(cfg.get("legalNoticeText", "")).strip() or not str(cfg.get("legalNoticeCaption", "")).strip() or cfg.get("cachedLogonsCount", 99) > 4:
        raise ValueError("CIS 2.3.7.4-6 Violation: Legal notice text/caption and cached logons <= 4 required")

    LOGON_STATE[host_id] = {"host_id": host_id, "reference": SEC_OPT_URL, "inactivitySecs": cfg["inactivityTimeoutSecs"], "status": "WIN11_INTERACTIVE_LOGON_LOCKED"}
    return LOGON_STATE[host_id]

def cleanup_resources(host_id: str = None) -> Dict[str, Any]:
    if host_id and host_id in LOGON_STATE:
        del LOGON_STATE[host_id]
    else:
        LOGON_STATE.clear()
    return {"cleaned": True, "remaining": len(LOGON_STATE)}
