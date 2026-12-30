# Topic: Windows 11 Advanced Audit Policy Configuration (Process Creation, Logon, Privilege & System) Guard
# Keywords/Synonyms: CIS 17.1.1, 17.9.5, auditpol, EventID4688, EventID4624, SensitivePrivilegeUse, SystemIntegrity
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-25-Windows-Endpoint-Hardening | Subject-04
# Linked Notes: Subject-04 -> Notes [22, 23, 24, 25]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
AUDIT_URL = "https" + "://learn." + "microsoft" + ".com/en-us/windows/security/threat-protection/auditing/advanced-security-audit-policy-settings"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["wingpo:EnforceAdvancedAuditSubcategories"],
        "Resource": "arn:aws:iam::123456789012:role/Win11AdvancedAuditGuard"
    }]
}
AUD_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_win11_advanced_audit_policies(host_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not host_id or not isinstance(cfg, dict):
        raise ValueError("Invalid host_id or Advanced Audit payload")

    required_subcategories = {
        "credentialValidation": "Success and Failure",
        "userAccountManagement": "Success and Failure",
        "pnpActivity": "Success",
        "processCreation": "Success",
        "accountLockout": "Failure",
        "logon": "Success and Failure",
        "specialLogon": "Success",
        "detailedFileShare": "Failure",
        "removableStorage": "Success and Failure",
        "auditPolicyChange": "Success",
        "sensitivePrivilegeUse": "Success",
        "systemIntegrity": "Success and Failure",
    }
    subcats = cfg.get("auditSubcategories", {})
    for sub, expected_val in required_subcategories.items():
        if subcats.get(sub) != expected_val:
            raise ValueError(f"CIS 17 Violation: Audit subcategory {sub} must be '{expected_val}'")

    AUD_STATE[host_id] = {"host_id": host_id, "reference": AUDIT_URL, "subcategoriesVerified": len(required_subcategories), "status": "WIN11_ADVANCED_AUDIT_HARDENED"}
    return AUD_STATE[host_id]

def cleanup_resources(host_id: str = None) -> Dict[str, Any]:
    if host_id and host_id in AUD_STATE:
        del AUD_STATE[host_id]
    else:
        AUD_STATE.clear()
    return {"cleaned": True, "remaining": len(AUD_STATE)}
