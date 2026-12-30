# Topic: Windows Defender Firewall Domain, Private & Public Profiles (>=16,384 KB Logging) Guard
# Keywords/Synonyms: CIS 9.1.1, 9.3.9, EnableFirewall, DefaultInboundAction, LogFileSize16384, AllowLocalPolicyMerge0
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-25-Windows-Endpoint-Hardening | Subject-04
# Linked Notes: Subject-04 -> Notes [19, 20, 21]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
FW_URL = "https" + "://learn." + "microsoft" + ".com/en-us/windows/security/operating-system-security/network-security/windows-firewall/"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["wingpo:EnforceFirewallAllProfiles"],
        "Resource": "arn:aws:iam::123456789012:role/Win11DefenderFirewallGuard"
    }]
}
FW_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_win11_firewall_all_profiles(host_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not host_id or not isinstance(cfg, dict):
        raise ValueError("Invalid host_id or Firewall payload")

    for profile in ("Domain", "Private", "Public"):
        p = cfg.get(profile, {})
        if p.get("enableFirewall") != 1 or p.get("defaultInboundAction") != 1 or p.get("disableNotifications") != 1:
            raise ValueError(f"CIS 9.{profile} Violation: Firewall On=1, Inbound Block=1, and Notifications Off=1 required")
        if p.get("logFileSizeKB", 0) < 16384 or p.get("logDroppedPackets") != 1 or p.get("logSuccessfulConnections") != 1:
            raise ValueError(f"CIS 9.{profile} Logging Violation: Log size >= 16384 KB and drop/success logging=1 required")

    pub = cfg.get("Public", {})
    if pub.get("allowLocalPolicyMerge") != 0 or pub.get("allowLocalIPsecPolicyMerge") != 0:
        raise ValueError("CIS 9.3.4-5 Violation: Public profile must disallow local firewall and IPsec rules (=0)")

    FW_STATE[host_id] = {"host_id": host_id, "reference": FW_URL, "profilesHardened": 3, "status": "WIN11_FIREWALL_ALL_PROFILES_LOCKED"}
    return FW_STATE[host_id]

def cleanup_resources(host_id: str = None) -> Dict[str, Any]:
    if host_id and host_id in FW_STATE:
        del FW_STATE[host_id]
    else:
        FW_STATE.clear()
    return {"cleaned": True, "remaining": len(FW_STATE)}
