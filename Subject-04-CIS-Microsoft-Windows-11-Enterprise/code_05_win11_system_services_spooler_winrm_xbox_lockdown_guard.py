# Topic: Windows 11 Hardened System Services (Bluetooth, Spooler, RemoteRegistry, WinRM, Xbox Off) Guard
# Keywords/Synonyms: CIS 5.1, 5.44, PrintNightmare, Spooler, RemoteRegistry, WinRM, XboxLiveServices
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-25-Windows-Endpoint-Hardening | Subject-04
# Linked Notes: Subject-04 -> Notes [15, 16, 17, 18, 19]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
SVC_URL = "https" + "://learn." + "microsoft" + ".com/en-us/windows-server/security/windows-services/security-guidelines-for-disabling-system-services-in-windows-server"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["wingpo:DisableHardenedServices"],
        "Resource": "arn:aws:iam::123456789012:role/Win11SystemServicesGuard"
    }]
}
SVC_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_win11_system_services_lockdown(host_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not host_id or not isinstance(cfg, dict):
        raise ValueError("Invalid host_id or System Services payload")

    disabled_services = [
        "BTAGService", "bthserv", "Browser", "MapsBroker", "GameInputSvc", "lfsvc", "IISADMIN",
        "FTPSVC", "sshd", "Spooler", "TermService", "RemoteRegistry", "RemoteAccess", "LanmanServer",
        "SSDPSRV", "upnphost", "icssvc", "WinRM", "W3SVC", "XboxGipSvc", "XblAuthManager", "XblGameSave", "XboxNetApiSvc",
    ]
    service_map = cfg.get("servicesStartType", {})
    for svc in disabled_services:
        if service_map.get(svc) != 4:
            raise ValueError(f"CIS 5.1-5.44 Violation: System service {svc} must be Disabled (Start=4)")

    SVC_STATE[host_id] = {"host_id": host_id, "reference": SVC_URL, "disabledServicesCount": len(disabled_services), "status": "WIN11_SERVICES_LOCKED"}
    return SVC_STATE[host_id]

def cleanup_resources(host_id: str = None) -> Dict[str, Any]:
    if host_id and host_id in SVC_STATE:
        del SVC_STATE[host_id]
    else:
        SVC_STATE.clear()
    return {"cleaned": True, "remaining": len(SVC_STATE)}
