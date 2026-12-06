# EndpointShield Threat Model

## Protected Assets

- Endpoint telemetry
- Security findings
- Authentication credentials
- Detection rules
- Incident evidence
- Response authorization
- Endpoint availability

## Threat Scenarios

T-01: Unauthorized API access
T-02: Malicious telemetry submission
T-03: Event and evidence tampering
T-04: Detection rule manipulation
T-05: Unauthorized response execution
T-06: Agent impersonation
T-07: Resource exhaustion
T-08: Sensitive information disclosure
T-09: Malicious frontend input
T-10: Unauthorized quarantine or isolation

## Security Controls

- Authentication and authorization
- Strict input validation
- Least-privilege permissions
- Secure configuration
- Response action allowlists
- Evidence integrity verification
- Bounded event processing
- Audit logging
- Data retention and privacy controls

## Testing Policy

Security controls must be validated using authorized
local systems and isolated laboratory environments.

Real observations, synthetic fixtures and simulated
attack scenarios must be explicitly distinguished.
