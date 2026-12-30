# Topic: Windows 11 Convenience PIN Off, S1-S3 Sleep Off (Hibernate), RPC Auth, NTP & sudo Disable Guard
# Keywords/Synonyms: CIS 18.9.29.1, 18.9.54, AllowDomainPINLogon, DisableS3Sleep, RestrictRemoteClients, DisableSudo
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-25-Windows-Endpoint-Hardening | Subject-04
# Linked Notes: Subject-04 -> Notes [40, 41, 42, 43]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
SYS_URL = "https" + "://learn." + "microsoft" + ".com/en-us/windows/sudo/"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["wingpo:DisableS3SleepAndPIN", "wingpo:DisableSudoAndRestrictRPC"],
        "Resource": "arn:aws:iam::123456789012:role/Win11LogonSleepSudoGuard"
    }]
}
SYS_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_win11_logon_sleep_and_sudo(host_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not host_id or not isinstance(cfg, dict):
        raise ValueError("Invalid host_id or Logon/Sleep/Sudo payload")

    if cfg.get("blockAccountDetailsOnSignin") != 1 or cfg.get("blockDomainPicturePassword") != 1 or cfg.get("allowDomainPINLogon") != 0 or cfg.get("blockNetbiosDiscovery") != 1:
        raise ValueError("CIS 18.9.29 / 18.9.31 Violation: Hide sign-in details, disable picture password & convenience PIN, and block NetBIOS DC discovery required")

    if cfg.get("standbyS3Battery") != 0 or cfg.get("standbyS3PluggedIn") != 0 or cfg.get("wakePasswordBattery") != 1 or cfg.get("wakePasswordPluggedIn") != 1:
        raise ValueError("CIS 18.9.35.6 Violation: Disable S1-S3 standby states (=0) and require password on wake (=1) required")

    if cfg.get("enableAuthEpResolution") != 1 or cfg.get("restrictRemoteClients") != 1 or cfg.get("ntpClientEnabled") != 1 or cfg.get("ntpServerEnabled") != 0 or cfg.get("sudoEnabled") != 0:
        raise ValueError("CIS 18.9.38 / 18.9.53-54 Violation: Authenticated RPC=1, NTP Client=1/Server=0, and sudo command disabled (=0) required")

    SYS_STATE[host_id] = {"host_id": host_id, "reference": SYS_URL, "sudoDisabled": True, "status": "WIN11_LOGON_SLEEP_SUDO_LOCKED"}
    return SYS_STATE[host_id]

def cleanup_resources(host_id: str = None) -> Dict[str, Any]:
    if host_id and host_id in SYS_STATE:
        del SYS_STATE[host_id]
    else:
        SYS_STATE.clear()
    return {"cleaned": True, "remaining": len(SYS_STATE)}
