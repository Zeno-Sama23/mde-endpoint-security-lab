# Microsoft Defender for Endpoint — Endpoint Security Lab

Lab Microsoft Defender for Endpoint combinant une experience enterprise reelle (onboarding, ASR rules, investigation d'incidents) et une demonstration pratique avec detection d'alerte en temps reel.

Theme de memoire de Master : Analyse et suivi des anomalies lors du deploiement de Microsoft Defender for Endpoint pour la securisation des postes de travail.

---

## Experience Entreprise

En contexte professionnel (Safran) :
- Onboarding d'endpoints Windows via Group Policy (GPO)
- Configuration et deploiement des Attack Surface Reduction rules
- Investigation d'incidents : device timeline, process tree, network connections
- Analyse des anomalies lors du deploiement MDE sur le parc informatique

---

## Lab Demonstration

### Architecture

```
Windows 11 Host
└── Microsoft Defender for Endpoint (MDE P1)
    ├── Tenant: Zencorp018.onmicrosoft.com
    ├── Device onboarde via script local
    ├── ASR Rules configurees via PowerShell
    └── Alerte generee : Suspicious PowerShell (T1059.001)
```

### Onboarding

Onboarding du endpoint via script local fourni par le portail MDE :

```cmd
WindowsDefenderATPLocalOnboardingScript.cmd
```

Resultat : `Successfully onboarded machine to Microsoft Defender for Endpoint`

---

## Attack Surface Reduction Rules

5 regles ASR configurees en mode Block via PowerShell :

| Regle | MITRE | Description |
|-------|-------|-------------|
| Block PowerShell network connections | T1059.001 | Bloque PowerShell malveillant |
| Block credential stealing from LSASS | T1003.001 | Bloque Mimikatz et credential dumping |
| Block Office apps creating executables | T1566.001 | Bloque macros malveillantes |
| Block untrusted processes from USB | T1091 | Bloque BadUSB et malware USB |
| Block persistence through WMI | T1546.003 | Bloque persistance WMI |

Script de configuration : `asr-rules/configure-asr-rules.ps1`

---

## Detection — Test Alert

Simulation d'un comportement malveillant PowerShell pour valider la detection MDE :

```powershell
# Script de test officiel Microsoft
powershell.exe -NoExit -ExecutionPolicy Bypass -WindowStyle Hidden
  (New-Object System.Net.WebClient).DownloadFile('http://127.0.0.1/1.exe',
  'C:\\test-WDATP-test\\invoice.exe')
```

**Alerte generee :** `[Test Alert] Suspicious PowerShell commandline`

| Champ | Valeur |
|-------|--------|
| Technique | T1059.001 - PowerShell |
| Detection source | EDR (Behavior) |
| Process tree | cmd.exe → powershell.exe |
| Categorie | Execution |

---

## Advanced Hunting KQL (MDE P2 / E5)

Requetes KQL pour le threat hunting proactif dans MDE Advanced Hunting :

### Suspicious PowerShell (T1059.001)
```kql
DeviceProcessEvents
| where FileName == "powershell.exe"
| where ProcessCommandLine has_any ("-enc", "IEX", "DownloadString", "WebClient", "Bypass")
| project Timestamp, DeviceName, AccountName, ProcessCommandLine
| order by Timestamp desc
```

### Suspicious Network Connections (T1071)
```kql
DeviceNetworkEvents
| where RemotePort in (4444, 1337, 8080, 9001, 6666, 31337)
| where InitiatingProcessFileName !in~ ("chrome.exe", "firefox.exe", "msedge.exe")
| project Timestamp, DeviceName, RemoteIP, RemotePort, InitiatingProcessFileName
| order by Timestamp desc
```

### Office Apps Creating Executables (T1566.001)
```kql
DeviceFileEvents
| where InitiatingProcessFileName in~ ("WINWORD.EXE", "EXCEL.EXE", "POWERPNT.EXE")
| where FileName endswith ".exe" or FileName endswith ".ps1" or FileName endswith ".bat"
| project Timestamp, DeviceName, FileName, FolderPath, InitiatingProcessFileName
| order by Timestamp desc
```

---

## MITRE ATT&CK Coverage

| Technique | ID | Methode de detection |
|-----------|-----|---------------------|
| PowerShell Execution | T1059.001 | EDR Behavior + ASR Rule |
| Credential Dumping | T1003.001 | ASR Rule Block |
| Spearphishing Attachment | T1566.001 | ASR Rule Block |
| USB Malware | T1091 | ASR Rule Block |
| WMI Persistence | T1546.003 | ASR Rule Block |

---

## Fichiers

```
mde-endpoint-security-lab/
├── README.md
├── asr-rules/
│   └── configure-asr-rules.ps1        ← script configuration ASR
├── advanced-hunting/
│   ├── suspicious-powershell.kql      ← T1059.001
│   ├── network-connections.kql        ← T1071
│   └── office-executables.kql         ← T1566.001
└── docs/
```

---

## Certifications Context

- SC-200 Microsoft Security Operations Analyst
- SC-100 Microsoft Cybersecurity Architect

*MITRE ATT&CK Enterprise Matrix v14*
