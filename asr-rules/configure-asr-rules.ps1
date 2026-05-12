# Attack Surface Reduction Rules Configuration
# Microsoft Defender for Endpoint
# MITRE ATT&CK mapped

# Block PowerShell from making network connections (T1059.001)
Set-MpPreference -AttackSurfaceReductionRules_Ids 75668C1F-73B5-4CF0-BB93-3ECF5CB7CC84 `
                 -AttackSurfaceReductionRules_Actions Enabled

# Block credential stealing from LSASS (T1003.001)
Set-MpPreference -AttackSurfaceReductionRules_Ids 9E6C4E1F-7D60-472F-BA1A-A39EF669E4B2 `
                 -AttackSurfaceReductionRules_Actions Enabled

# Block Office apps from creating executable content (T1566.001)
Set-MpPreference -AttackSurfaceReductionRules_Ids 3B576869-A4EC-4529-8536-B80A7769E899 `
                 -AttackSurfaceReductionRules_Actions Enabled

# Block untrusted processes from USB (T1091)
Set-MpPreference -AttackSurfaceReductionRules_Ids B2B3F03D-6A65-4F7B-A9C7-1C7EF74A9BA4 `
                 -AttackSurfaceReductionRules_Actions Enabled

# Block persistence through WMI (T1546.003)
Set-MpPreference -AttackSurfaceReductionRules_Ids E6DB77E5-3DF2-4CF1-B95A-636979351E5B `
                 -AttackSurfaceReductionRules_Actions Enabled

# Verify rules applied
Write-Host "ASR Rules configured:"
Get-MpPreference | Select-Object -ExpandProperty AttackSurfaceReductionRules_Ids
Get-MpPreference | Select-Object -ExpandProperty AttackSurfaceReductionRules_Actions
