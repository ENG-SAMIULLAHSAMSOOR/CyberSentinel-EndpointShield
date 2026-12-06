# EndpointShield System Architecture

## Architecture Version: 0.1.0

## Core Components

1. Endpoint Agent
   - Windows endpoint identification
   - Agent health and heartbeat
   - Process and system monitoring

2. Telemetry Collector
   - Windows Event Logs
   - Sysmon events when available
   - Process activity
   - Network connections
   - File and registry activity

3. Event Processing
   - Schema validation
   - Event normalization
   - Deduplication
   - Timestamp normalization

4. Detection Engine
   - Signature-based detection
   - Behavioral detection
   - Event correlation
   - Explainable risk scoring
   - MITRE ATT&CK mapping

5. Response Engine
   - Authorized process termination
   - File quarantine and restoration
   - Controlled network isolation
   - Response audit history

6. Storage
   - SQLite database
   - Structured security events
   - Findings and incidents
   - Data retention controls

7. Backend
   - FastAPI
   - Authentication
   - Input validation
   - Secure API endpoints

8. Frontend
   - React and TypeScript
   - Endpoint security dashboard
   - Process trees
   - Investigation timelines
   - Security reporting

## Security Defaults

- Localhost-only API binding
- Read-only endpoint monitoring by default
- Explicit authorization for response actions
- No arbitrary remote command execution
- No automatic destructive actions
- Auditable security operations
- No collection of passwords or authentication secrets

## Initial Deployment

Windows 11, Python 3.12 and SQLite.

Additional infrastructure will be introduced only when
required and independently validated.
