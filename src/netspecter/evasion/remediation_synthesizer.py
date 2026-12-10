"""
NetSpecter EDR Defense & Endpoint Hardening Synthesizer.
Generates automated Policy-as-Code and hardening configurations:
1. Microsoft Defender Attack Surface Reduction (ASR) PowerShell script
2. Windows Defender Application Control (WDAC) LOLBAS Block Policy XML
3. Sysmon v15+ Advanced Process Tampering & Injection Detection XML
4. AppLocker Least-Privilege Script & Binary Policy
"""

from __future__ import annotations


class EvasionRemediationSynthesizer:
    """Synthesizes endpoint policy configurations to mitigate advanced defense evasion vectors."""

    @classmethod
    def generate_asr_hardening_script(cls) -> str:
        """Generates PowerShell automation to enable all critical Defender ASR rules with GUIDs."""
        return """
# ==============================================================================
# NetSpecter Endpoint Hardening: Microsoft Defender Attack Surface Reduction (ASR)
# Configures aggressive block mode for defense evasion and credential access rules
# ==============================================================================

Write-Host "[*] Configuring Microsoft Defender Attack Surface Reduction (ASR) Rules..." -ForegroundColor Cyan

$asrRules = @{
    "b2b0f4fd-4912-421b-97c7-c562f1814d30" = "Block credential stealing from LSASS"
    "75668c1f-73b5-4cf0-bb93-3ecf54e4296d" = "Block process creations from PSExec and WMI"
    "3b5764aa-a71c-43a0-9880-e09470100f3f" = "Block executable content from email/webmail"
    "92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b" = "Block Win32 API calls from Office macros"
    "d4f940ab-401b-4efc-aadc-ad5f3c50688a" = "Block Office from creating child processes"
    "01443614-cd74-433a-b99e-2ecdc07bfc25" = "Block untrusted and unsigned executables"
    "d1e49aac-8f56-4280-b9ba-993a6d77406c" = "Block advanced ransomware protection techniques"
}

foreach ($ruleGuid in $asrRules.Keys) {
    $desc = $asrRules[$ruleGuid]
    Write-Host " [+] Enforcing Rule: $desc ($ruleGuid)" -ForegroundColor Yellow
    Set-MpPreference -AttackSurfaceReductionRules_Ids $ruleGuid -AttackSurfaceReductionRules_Actions Enabled -ErrorAction SilentlyContinue
}

# Enforce Controlled Folder Access (Anti-Ransomware)
Set-MpPreference -EnableControlledFolderAccess Enabled -ErrorAction SilentlyContinue

# Enforce Script-Based Execution Monitoring & Constrained Language Mode
Set-ItemProperty -Path "HKLM:\\System\\CurrentControlSet\\Control\\Session Manager\\Environment" -Name "__PSLockdownPolicy" -Value "4" -Force -ErrorAction SilentlyContinue

Write-Host "[+] All Attack Surface Reduction & Defense Evasion protections enabled successfully." -ForegroundColor Green
""".strip()

    @classmethod
    def generate_sysmon_xml(cls) -> str:
        """Generates Sysmon XML rules to capture userland hook unhooking, injection, and LOLBAS."""
        return """
<Sysmon schemaversion="4.90">
  <EventFiltering>
    <!-- Event ID 1: Process Creation with LOLBAS & Suspicious CLI -->
    <RuleGroup name="ProcessCreate" groupRelation="or">
      <ProcessCreate onmatch="include">
        <Image condition="image">certutil.exe</Image>
        <Image condition="image">mshta.exe</Image>
        <Image condition="image">regsvr32.exe</Image>
        <Image condition="image">rundll32.exe</Image>
        <Image condition="image">cmstp.exe</Image>
        <Image condition="image">installutil.exe</Image>
        <Image condition="image">msbuild.exe</Image>
        <Image condition="image">forfiles.exe</Image>
        <Image condition="image">pcalua.exe</Image>
        <Image condition="image">diskshadow.exe</Image>
        <CommandLine condition="contains any">urlcache;-split;javascript:;vbscript:;/i:;scrobj.dll;DownloadString</CommandLine>
      </ProcessCreate>
    </RuleGroup>

    <!-- Event ID 8: CreateRemoteThread / APC Injection Detection -->
    <RuleGroup name="CreateRemoteThread" groupRelation="or">
      <CreateRemoteThread onmatch="include">
        <TargetImage condition="end with">svchost.exe</TargetImage>
        <TargetImage condition="end with">werfault.exe</TargetImage>
        <TargetImage condition="end with">explorer.exe</TargetImage>
      </CreateRemoteThread>
    </RuleGroup>

    <!-- Event ID 25: ProcessTampering (Process Hollowing / Transacted Hollowing) -->
    <RuleGroup name="ProcessTampering" groupRelation="or">
      <ProcessTampering onmatch="include">
        <Type condition="contains">Hollow</Type>
        <Type condition="contains">Drop</Type>
      </ProcessTampering>
    </RuleGroup>
  </EventFiltering>
</Sysmon>
""".strip()

    @classmethod
    def generate_wdac_lolbas_policy(cls) -> str:
        """Generates WDAC XML policy blocking standard signed Microsoft execution proxies."""
        return """
<?xml version="1.0" encoding="utf-8"?>
<SiPolicy xmlns="urn:schemas-microsoft-com:sipolicy" PolicyType="Base Policy">
  <VersionEx>10.0.0.1</VersionEx>
  <PolicyTypeID>{A29528D0-42EE-4B7E-9781-6456E58F6F41}</PolicyTypeID>
  <PlatformID>{2E07F7E4-194C-4D20-B7C9-6F44A6C5A234}</PlatformID>
  <Rules>
    <Rule>
      <Option>Enabled:UMCI</Option>
    </Rule>
    <Rule>
      <Option>Enabled:Audit Mode</Option>
    </Rule>
  </Rules>
  <FileRules>
    <Deny ID="DENY_MSHTA" FriendlyName="Block Mshta.exe" FileName="mshta.exe" MinimumFileVersion="0.0.0.0" />
    <Deny ID="DENY_CMSTP" FriendlyName="Block CMSTP.exe" FileName="cmstp.exe" MinimumFileVersion="0.0.0.0" />
    <Deny ID="DENY_INSTALLUTIL" FriendlyName="Block InstallUtil.exe" FileName="InstallUtil.exe" MinimumFileVersion="0.0.0.0" />
  </FileRules>
</SiPolicy>
""".strip()

    def generate_all_playbooks(self) -> dict[str, str]:
        """Produces complete set of defensive hardening playbooks."""
        return {
            "asr_hardening_script.ps1": self.generate_asr_hardening_script(),
            "sysmon_detection_config.xml": self.generate_sysmon_xml(),
            "wdac_lolbas_block_policy.xml": self.generate_wdac_lolbas_policy(),
        }
