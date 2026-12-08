# CyberSentinel EndpointShield

## Endpoint Detection and Response (EDR)

Version: 0.1.0-development
Developer: Samiullah Samsoor
Project Type: Academic Research and Security Engineering

## Research Title

Design, Development, and Evaluation of a Behavioral
Endpoint Detection and Response System for Windows-Based Environments.

## Project Objectives

- Real-time endpoint telemetry collection
- Behavioral threat detection
- Process and file monitoring
- Threat hunting and incident investigation
- Controlled incident response
- MITRE ATT&CK mapping
- Security reporting
- Independent accuracy and performance evaluation

## Security Principles

- Defensive security and authorized environments only
- Read-only monitoring by default
- Explicit authorization for response actions
- Isolated laboratory testing
- No fabricated security evidence
- Reproducible experimental results

## Development Status

Version 1.0.0 release preparation. Advanced EDR implementation and integration validation completed; publication review pending.


## Release Validation

| Validation | Recorded Result |
|---|---|
| Python integration tests | 201 passed, 6 skipped |
| Frontend test suites | 18 passed |
| Dashboard page routes | 23 validated |
| Authenticated API routes | 24 validated |
| Live Timeline API test | Passed |
| SIEM delivery | 12 observations acknowledged |
| Previous dependency audit | Zero remaining vulnerability records |

## Quick Start

Create a Python virtual environment and install dependencies:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe .\endpointshield_dashboard\dashboard_server.py --port 17985
```

Open the private dashboard URL displayed in the terminal.
Keep the session token confidential.

## Project Limitations

EndpointShield is a research-oriented EDR platform.
Telemetry is bounded and may be incomplete.
Snapshot observations are not confirmed attacks.
Enterprise production readiness has not been independently established.
