# Subject-03: CIS Microsoft Windows 11 Stand-alone Benchmark (v5.0.1)

## Part I: Compact Architect X-Ray (Security Design & Trade-Offs)

### 01. `code_01_password_and_account_lockout_policy.py` (CIS 1.1.1–1.1.7 & 1.2.1–1.2.4 | Notes [2, 3])
Enforces 24-password history, 1–365 day max age, >=14-char length, disabled reversible encryption, and >=15m account lockout after <=5 failed attempts including Administrator; trade-off is stricter user password rotation. Async Q&A: (1) Minimum password length: 14. (2) Lockout threshold: <=5 (never 0).

### 02. `code_02_user_rights_access_and_deny_guests.py` (CIS 2.2.1–2.2.20 | Notes [4, 5])
Restricts Act As Part Of OS, Create Token, and Credential Manager to 'No One', limits Debug Programs to Administrators, and enforces 5-layer logon denial for Guests; trade-off is legacy services using custom tokens fail. Async Q&A: (1) Never add which group to Deny logon: Everyone. (2) Act as part of OS: No One.

### 03. `code_03_user_rights_system_and_volume_locks.py` (CIS 2.2.21–2.2.38 | Notes [6, 7])
Sets Lock Pages In Memory and Modify Object Label to 'No One' while restricting Manage Auditing, Firmware Modification, Volume Maintenance, and Take Ownership to Administrators; trade-off is SQL Server requires volume maintenance exceptions. Async Q&A: (1) Lock pages in memory: No One. (2) Take ownership: Administrators.

### 04. `code_04_security_options_accounts_logon_and_smb.py` (CIS 2.3.1.1–2.3.9.4 | Notes [7, 8, 9, 10])
Disables Guest account, restricts blank passwords to console only, enforces <=900s inactivity lock, requires CTRL+ALT+DEL and always-on SMB signing, and validates SMB SPN targets; trade-off is unsigned legacy SMB clients fail. Async Q&A: (1) Max inactivity limit: 900 seconds. (2) SMB signing registry: RequireSecuritySignature=1.

### 05. `code_05_network_access_kerberos_and_ntlm_hardening.py` (CIS 2.3.10.1–2.3.14.1 | Notes [10, 11, 12])
Blocks anonymous SID/SAM/Share enumeration, enforces Classic local sharing, restricts Kerberos to AES128/AES256, mandates NTLMv2-only with 128-bit session security, and enables LDAP signing/sealing; trade-off is RC4/NTLMv1 devices cannot authenticate. Async Q&A: (1) LmCompatibilityLevel: 5. (2) Kerberos AES mask: 2147483640.

### 06. `code_06_system_objects_and_uac_elevation_lock.py` (CIS 2.3.15.1–2.3.15.2 & 2.3.17.1–2.3.17.8 | Notes [13, 14])
Enforces case insensitivity and stronger symbolic link permissions on internal objects while locking UAC Admin Approval Mode on Secure Desktop and auto-denying standard user elevation; trade-off is standard users cannot self-elevate installers. Async Q&A: (1) ConsentPromptBehaviorUser: 0. (2) EnableLUA: 1.

### 07. `code_07_system_services_attack_surface_lock.py` (CIS 5.1–5.44 | Notes [14, 15, 16, 17])
Disables 44 unnecessary system services (Bluetooth, Computer Browser, PNRP, Print Spooler, RDP, Remote Registry, SMB Server, Hotspot, WinRM, Xbox) by setting Start=4; trade-off is local printing and Bluetooth audio stop when L2 services are disabled. Async Q&A: (1) Disabled service Start DWORD: 4. (2) PNRP/HomeGroup services profile: Level 2.

### 08. `code_08_windows_firewall_advanced_security_profiles.py` (CIS 9.1.1–9.3.7 | Notes [18, 19, 20])
Enforces Windows Defender Firewall across Domain, Private, and Public profiles with default inbound Block, separate >=16,384 KB log files, and disabled local rule merging on Public networks; trade-off is local firewall rules are ignored on public Wi-Fi. Async Q&A: (1) Minimum firewall log size: 16,384 KB. (2) Public AllowLocalPolicyMerge: 0.

### 09. `code_09_section17_advanced_audit_policy.py` (CIS 17.1.1–17.9.5 | Notes [20, 21, 22, 23])
Configures all Section 17 Advanced Audit Policy subcategories including Credential Validation, Account Management, Process Creation, Removable Storage, Firewall rules, and System Integrity; trade-off is increased local Security event log churn. Async Q&A: (1) CLI verification tool: auditpol.exe. (2) Removable storage audit: Success and Failure.

### 10. `code_10_control_panel_smbv1_cert_padding_and_sehop.py` (CIS 18.1.1.1–18.4.6 | Notes [23, 24])
Blocks lock screen camera/slideshow and online speech recognition, disables SMBv1 driver/server, enables PE Certificate Padding validation, enforces SEHOP, and disables WDigest plaintext credentials; trade-off is legacy SMBv1 shares become unreachable. Async Q&A: (1) EnableCertPaddingCheck: 1. (2) mrxsmb10 Start value: 4.

### 11. `code_11_mss_legacy_mdns_ipv6_and_smb311.py` (CIS 18.5.1–18.5.12 & 18.6.4.1–18.6.23.2.1 | Notes [24, 25, 26, 27, 28, 29])
Enforces MSS IP source routing/ICMP/SafeDllSearchMode locks, disables mDNS (UDP 5353) and IPv6 (DisabledComponents=255), mandates SMB 3.1.1 (785) and >=2000ms Auth Rate Limiter, and hardens UNC paths; trade-off is IPv6-only endpoints require an exception. Async Q&A: (1) Disable IPv6 DisabledComponents: 255. (2) SMB 3.1.1 value: 785.

### 12. `code_12_printers_protected_print_and_ipps_tls.py` (CIS 18.7.1–18.7.18 & 18.8.1.1–18.8.2 | Notes [29, 30, 31])
Mitigates PrintNightmare with remote Spooler block, Redirection Guard, RPC packet privacy, Windows Protected Print (Mopria-only), and strict IPPS TLS certificate validation; trade-off is non-Mopria legacy printers stop working under Protected Print. Async Q&A: (1) RpcAuthnLevelPrivacyEnabled: 1. (2) RequireIpps: 1.

### 13. `code_13_device_guard_vbs_hvci_shadow_stacks.py` (CIS 18.9.3.1–18.9.5.7 | Notes [31, 32, 33])
Logs process creation command lines, enforces CredSSP Force Updated Clients, and locks VBS, HVCI (UEFI lock), Credential Guard (UEFI lock), Secure Launch, and Kernel-mode Hardware-enforced Stack Protection; trade-off is incompatible kernel drivers are blocked at boot. Async Q&A: (1) Shadow stacks registry: ConfigureKernelShadowStacksLaunch=1. (2) HVCI UEFI lock: 1.
### 14. `code_14_dma_clfs_internet_comm_and_lsass_ppl.py` (CIS 18.9.7.1.1–18.9.28.1 | Notes [33, 34, 35, 36])
Blocks IEEE 1394 DMA devices (BL), enforces ELAM boot checks and CLFS logfile cryptographic authentication, blocks incompatible DMA peripherals, and locks LSASS as Protected Process Light (RunAsPPL=1 with UEFI lock); trade-off is unsigned LSA plugins cannot load. Async Q&A: (1) ClfsAuthenticationChecking: 1. (2) RunAsPPL UEFI lock: 1.

### 15. `code_15_system_logon_sleep_rpc_and_sudo_block.py` (CIS 18.9.29.1–18.9.54 | Notes [36, 37, 38, 39])
Hides sign-in account details and network UI, disables Convenience PIN, blocks network connectivity during connected-standby and S1-S3 sleep states (BL), enforces RPC authentication, and disables Windows 11 sudo.exe; trade-off is S3 sleep wake is disabled for BitLocker key safety. Async Q&A: (1) Sudo Enabled registry: 0. (2) Connected standby network: 0.

### 16. `code_16_app_deployment_autoplay_and_biometrics.py` (CIS 18.10.3.1–18.10.9.1.1 | Notes [39, 40])
Blocks API sampling/install tracing, prohibits unsigned per-user AppX packages and non-admin packaged installs, denies voice activation above lock, disables AutoPlay on all drives, and enables facial anti-spoofing; trade-off is standard users cannot sideload unsigned AppX packages. Async Q&A: (1) NoDriveTypeAutoRun: 255. (2) EnhancedAntiSpoofing: 1.

### 17. `code_17_bitlocker_fixed_and_os_drives_gpo.py` (CIS 18.10.10.1.1–18.10.10.2.8 | Notes [40, 41, 42])
Disables weak hardware-based SED encryption on fixed/OS drives, requires smart cards for fixed drives, enables Enhanced startup PINs and Secure Boot integrity validation, and enforces 48-digit OS recovery passwords without 256-bit USB keys; trade-off is smart cards are mandatory for fixed data volumes. Async Q&A: (1) UseEnhancedPin: 1. (2) OSRecoveryKey: 0.

### 18. `code_18_bitlocker_removable_camera_and_telemetry.py` (CIS 18.10.10.3.2–18.10.17.1 | Notes [42, 43, 44, 45])
Blocks write access to non-BitLocker removable drives while allowing cross-org BitLocker drives, disables camera (L2), hides password reveal buttons, blocks local security questions, and restricts telemetry and Delivery Optimization; trade-off is unencrypted USB drives become read-only. Async Q&A: (1) RDVDenyWriteAccess: 1. (2) RDVDenyCrossOrg: 0.

### 19. `code_19_winget_eventlogs_and_file_explorer_motw.py` (CIS 18.10.18.1–18.10.29.6 | Notes [46, 47, 48])
Disables App Installer (winget) and hash/malware overrides, sizes Security event logs to >=196,608 KB and Application/Setup/System to >=32,768 KB, and enforces File Explorer DEP and Mark of the Web (MotW) tags; trade-off is CLI winget installs are blocked. Async Q&A: (1) Security log minimum KB: 196,608. (2) DisableMotWOnInsecurePathCopy: 0.

### 20. `code_20_application_guard_and_onedrive_isolation.py` (CIS 18.10.36.1–18.10.50.1 | Notes [48, 49])
Disables location sensors and consumer MSA auth, enables Microsoft Defender Application Guard in Managed Mode with auditing and blocked camera/mic/host downloads, and disables OneDrive sync (L2); trade-off is untrusted Edge sites cannot save files directly to host. Async Q&A: (1) AllowAppHVSI_ProviderSet: 1. (2) SaveFilesToHost: 0.

### 21. `code_21_rdp_session_host_redirection_and_ssl.py` (CIS 18.10.56.1–18.10.57.3.11.1 | Notes [50, 51, 52])
Disables Push To Install and incoming RDP connections, blocks drive/COM/LPT/PnP/location/WebAuthn/clipboard redirection, mandates SSL + NLA + High encryption, and enforces <=15m idle timeouts; trade-off is WebAuthn security keys do not redirect over RDP. Async Q&A: (1) fDisableWebAuthn: 1. (2) MinEncryptionLevel: 3 (High).

### 22. `code_22_search_store_widgets_and_windows_recall_ai.py` (CIS 18.10.58.1–18.10.73.1 | Notes [52, 53, 54])
Blocks RSS enclosures, Cloud Search, Cortana, encrypted file indexing, KMS online validation, Store app UI (L2), taskbar Widgets (L2), and Windows Recall AI screenshot snapshots (AllowRecallEnablement=0); trade-off is AI Recall timeline history is disabled. Async Q&A: (1) AllowRecallEnablement: 0. (2) Encrypted store indexing: 0.

### 23. `code_23_enhanced_phishing_hello_and_msi_guard.py` (CIS 18.10.77.1.1–18.10.82.3 | Notes [54, 55])
Enables all 5 SmartScreen Enhanced Phishing Protection checks plus non-bypassable Explorer SmartScreen, disables Game DVR, enforces Windows Hello ESS biometric isolation, and disables MSI AlwaysInstallElevated; trade-off is standard users cannot elevate MSI packages. Async Q&A: (1) AlwaysInstallElevated: 0. (2) CaptureThreatWindow: 1.

### 24. `code_24_powershell_winrm_sandbox_and_exploit_guard.py` (CIS 18.10.83.1–18.10.93.2.1 | Notes [56, 57])
Disables Automatic Restart Sign-On (ARSO), enables PowerShell Script Block Logging and Transcription, disables WinRM Basic/unencrypted/RunAs/Remote Shell, isolates Windows Sandbox clipboard/folders/network, and locks Exploit Protection overrides; trade-off is Sandbox has no host folder mapping. Async Q&A: (1) AllowWriteToMappedFolders: 0. (2) DisallowExploitProtectionOverride: 1.

### 25. `code_25_windows_update_wpad_proxy_and_user_gpo.py` (CIS 18.10.94.1.1–18.11.2 & 19.5.1.1–19.7.46.2.1 | Notes [58, 59, 60, 61])
Enforces daily automatic updates with 0-day Quality Update deferral, blocks Pause Updates and preview builds, disables WPAD and loopback proxy auth, and locks User HKU lock-screen toasts, Spotlight, MotW zone preservation, and profile sharing; trade-off is users cannot pause Windows Updates. Async Q&A: (1) DisableWpad: 1. (2) User SaveZoneInformation: 2.
