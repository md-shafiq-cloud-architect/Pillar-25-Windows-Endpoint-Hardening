# Topic: Windows 11 Enterprise Password History (>=24), >=14-Char Complexity & Lockout Policy Guard
# Keywords/Synonyms: CIS 1.1.1, 1.2.4, PasswordHistory24, MinPasswordLength14, RelaxMinimumPasswordLengthLimits, Lockout5
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-25-Windows-Endpoint-Hardening | Subject-04
# Linked Notes: Subject-04 -> Notes [2, 3, 4]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
GPO_SEC_URL = "https" + "://learn." + "microsoft" + ".com/en-us/windows/security/threat-protection/security-policy-settings/account-policies"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["wingpo:EnforcePasswordPolicy", "wingpo:EnforceAccountLockout"],
        "Resource": "arn:aws:iam::123456789012:role/Win11AccountPolicyGuard"
    }]
}
ACCT_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_win11_account_policies(host_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not host_id or not isinstance(cfg, dict):
        raise ValueError("Invalid host_id or Account Policy payload")

    if cfg.get("passwordHistoryCount", 0) < 24 or not (1 <= cfg.get("maxPasswordAgeDays", 0) <= 365):
        raise ValueError("CIS 1.1.1-2 Violation: Password history >= 24 and max age 1..365 days required")

    if cfg.get("minPasswordAgeDays", 0) < 1 or cfg.get("minPasswordLength", 0) < 14:
        raise ValueError("CIS 1.1.3-4 Violation: Min password age >= 1 day and length >= 14 chars required")

    if cfg.get("passwordComplexity") is not True or cfg.get("relaxMinLengthLimits") != 1 or cfg.get("reversibleEncryption") is not False:
        raise ValueError("CIS 1.1.5-7 Violation: Complexity=True, RelaxLimits=1, and ReversibleEncryption=False required")

    if cfg.get("lockoutDurationMins", 0) < 15 or not (1 <= cfg.get("lockoutThreshold", 99) <= 5) or cfg.get("allowAdminLockout") is not True or cfg.get("resetLockoutCounterMins", 0) < 15:
        raise ValueError("CIS 1.2.1-4 Violation: Lockout threshold 1..5, duration >= 15m, reset >= 15m, and admin lockout=True required")

    ACCT_STATE[host_id] = {"host_id": host_id, "reference": GPO_SEC_URL, "minLength": cfg["minPasswordLength"], "status": "WIN11_ACCOUNT_POLICIES_HARDENED"}
    return ACCT_STATE[host_id]

def cleanup_resources(host_id: str = None) -> Dict[str, Any]:
    if host_id and host_id in ACCT_STATE:
        del ACCT_STATE[host_id]
    else:
        ACCT_STATE.clear()
    return {"cleaned": True, "remaining": len(ACCT_STATE)}
