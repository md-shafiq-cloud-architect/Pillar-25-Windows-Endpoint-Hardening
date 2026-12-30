# Topic: Windows 11 Enterprise User Rights Assignment (SeTcbPrivilege No One & Guest Deny) Guard
# Keywords/Synonyms: CIS 2.2.1, 2.2.38, SeTcbPrivilege, SeDebugPrivilege, SeTakeOwnershipPrivilege, DenyNetworkLogon
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-25-Windows-Endpoint-Hardening | Subject-04
# Linked Notes: Subject-04 -> Notes [4, 5, 6, 7]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
URA_URL = "https" + "://learn." + "microsoft" + ".com/en-us/windows/security/threat-protection/security-policy-settings/user-rights-assignment"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["wingpo:EnforceUserRightsAssignment", "wingpo:LockSeTcbAndDebugPrivileges"],
        "Resource": "arn:aws:iam::123456789012:role/Win11UserRightsGuard"
    }]
}
URA_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_win11_user_rights_assignment(host_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not host_id or not isinstance(cfg, dict):
        raise ValueError("Invalid host_id or User Rights payload")

    for no_one_right in ("trustedCallerCredMan", "actAsOS", "createTokenObject", "createPermanentSharedObjects", "trustedForDelegation", "lockPagesInMemory", "modifyObjectLabel"):
        if cfg.get(no_one_right) != []:
            raise ValueError(f"CIS 2.2 Violation: {no_one_right} must be assigned to No One ([])")

    if cfg.get("debugPrograms") != ["Administrators"] or cfg.get("takeOwnership") != ["Administrators"] or cfg.get("loadDeviceDrivers") != ["Administrators"]:
        raise ValueError("CIS 2.2.14/2.2.25/2.2.38 Violation: Debug, Load Drivers, and Take Ownership must be Administrators only")

    if not {"Guests", "Local account"}.issubset(set(cfg.get("denyAccessFromNetwork", []))) or "Guests" not in cfg.get("denyLogonLocally", []):
        raise ValueError("CIS 2.2.15-19 Violation: Guests and Local account must be denied network/RDP/local logons")

    URA_STATE[host_id] = {"host_id": host_id, "reference": URA_URL, "seTcbPrivilege": "No One", "status": "WIN11_USER_RIGHTS_LOCKED"}
    return URA_STATE[host_id]

def cleanup_resources(host_id: str = None) -> Dict[str, Any]:
    if host_id and host_id in URA_STATE:
        del URA_STATE[host_id]
    else:
        URA_STATE.clear()
    return {"cleaned": True, "remaining": len(URA_STATE)}
