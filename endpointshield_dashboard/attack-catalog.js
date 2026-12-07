const ATTACK_CATALOG = {
  "reference": "Selected Enterprise ATT&CK mapping; tactic taxonomy checked 2026-12-08",
  "tactics": [
    {
      "id": "TA0043",
      "name": "Reconnaissance",
      "gap": "External targeting telemetry",
      "url": "https://attack.mitre.org/tactics/TA0043/"
    },
    {
      "id": "TA0042",
      "name": "Resource Development",
      "gap": "External infrastructure intelligence",
      "url": "https://attack.mitre.org/tactics/TA0042/"
    },
    {
      "id": "TA0001",
      "name": "Initial Access",
      "gap": "Mail, authentication and exploit telemetry",
      "url": "https://attack.mitre.org/tactics/TA0001/"
    },
    {
      "id": "TA0002",
      "name": "Execution",
      "gap": "Process creation, arguments and script telemetry",
      "url": "https://attack.mitre.org/tactics/TA0002/"
    },
    {
      "id": "TA0003",
      "name": "Persistence",
      "gap": "Registry, services and scheduled tasks",
      "url": "https://attack.mitre.org/tactics/TA0003/"
    },
    {
      "id": "TA0004",
      "name": "Privilege Escalation",
      "gap": "Token, privilege and exploit telemetry",
      "url": "https://attack.mitre.org/tactics/TA0004/"
    },
    {
      "id": "TA0005",
      "name": "Stealth",
      "gap": "Command content, module loads and evasion context",
      "url": "https://attack.mitre.org/tactics/TA0005/"
    },
    {
      "id": "TA0112",
      "name": "Defense Impairment",
      "gap": "Security service and configuration changes",
      "url": "https://attack.mitre.org/tactics/TA0112/"
    },
    {
      "id": "TA0006",
      "name": "Credential Access",
      "gap": "Protected access and authentication events",
      "url": "https://attack.mitre.org/tactics/TA0006/"
    },
    {
      "id": "TA0007",
      "name": "Discovery",
      "gap": "Process creation and command arguments",
      "url": "https://attack.mitre.org/tactics/TA0007/"
    },
    {
      "id": "TA0008",
      "name": "Lateral Movement",
      "gap": "Remote authentication and service events",
      "url": "https://attack.mitre.org/tactics/TA0008/"
    },
    {
      "id": "TA0009",
      "name": "Collection",
      "gap": "File access and data staging telemetry",
      "url": "https://attack.mitre.org/tactics/TA0009/"
    },
    {
      "id": "TA0011",
      "name": "Command and Control",
      "gap": "Protocol content and destination intelligence",
      "url": "https://attack.mitre.org/tactics/TA0011/"
    },
    {
      "id": "TA0010",
      "name": "Exfiltration",
      "gap": "Transfer volume, direction and data context",
      "url": "https://attack.mitre.org/tactics/TA0010/"
    },
    {
      "id": "TA0040",
      "name": "Impact",
      "gap": "File operation history and verified impact evidence",
      "url": "https://attack.mitre.org/tactics/TA0040/"
    }
  ],
  "techniques": [
    {
      "id": "T1059",
      "name": "Command and Scripting Interpreter",
      "tactic": "TA0002",
      "signal": "Windows Script Host (language unresolved)",
      "url": "https://attack.mitre.org/techniques/T1059/"
    },
    {
      "id": "T1059.001",
      "name": "PowerShell",
      "tactic": "TA0002",
      "signal": "PowerShell interpreter name",
      "url": "https://attack.mitre.org/techniques/T1059/001/"
    },
    {
      "id": "T1059.003",
      "name": "Windows Command Shell",
      "tactic": "TA0002",
      "signal": "Command shell process name",
      "url": "https://attack.mitre.org/techniques/T1059/003/"
    },
    {
      "id": "T1059.004",
      "name": "Unix Shell",
      "tactic": "TA0002",
      "signal": "Unix shell interpreter name",
      "url": "https://attack.mitre.org/techniques/T1059/004/"
    },
    {
      "id": "T1059.006",
      "name": "Python",
      "tactic": "TA0002",
      "signal": "Python interpreter name",
      "url": "https://attack.mitre.org/techniques/T1059/006/"
    },
    {
      "id": "T1033",
      "name": "System Owner/User Discovery",
      "tactic": "TA0007",
      "signal": "whoami process name",
      "url": "https://attack.mitre.org/techniques/T1033/"
    },
    {
      "id": "T1082",
      "name": "System Information Discovery",
      "tactic": "TA0007",
      "signal": "systeminfo or hostname process name",
      "url": "https://attack.mitre.org/techniques/T1082/"
    },
    {
      "id": "T1016",
      "name": "System Network Configuration Discovery",
      "tactic": "TA0007",
      "signal": "ipconfig or ifconfig process name",
      "url": "https://attack.mitre.org/techniques/T1016/"
    },
    {
      "id": "T1049",
      "name": "System Network Connections Discovery",
      "tactic": "TA0007",
      "signal": "netstat process name",
      "url": "https://attack.mitre.org/techniques/T1049/"
    },
    {
      "id": "T1057",
      "name": "Process Discovery",
      "tactic": "TA0007",
      "signal": "tasklist or ps process name",
      "url": "https://attack.mitre.org/techniques/T1057/"
    }
  ],
  "rules": [
    {
      "id": "ES-B01",
      "name": "Office-associated shell",
      "mapped": true,
      "reason": "Interpreter subtype from sampled Office-child lineage; review only"
    },
    {
      "id": "ES-B02",
      "name": "Executable under temporary path",
      "mapped": false,
      "reason": "Insufficient specificity for an ATT&CK mapping"
    },
    {
      "id": "ES-B03",
      "name": "High sampled CPU share",
      "mapped": false,
      "reason": "Insufficient specificity for an ATT&CK mapping"
    },
    {
      "id": "ES-N01",
      "name": "Multiple global peers",
      "mapped": false,
      "reason": "Insufficient specificity for an ATT&CK mapping"
    },
    {
      "id": "ES-N02",
      "name": "Wildcard TCP listener",
      "mapped": false,
      "reason": "Insufficient specificity for an ATT&CK mapping"
    }
  ]
};
