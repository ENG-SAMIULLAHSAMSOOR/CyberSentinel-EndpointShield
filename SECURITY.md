# Security Policy

## Project Scope

EndpointShield is a research-oriented Endpoint Detection and Response
platform designed for authorized monitoring and controlled security testing.

## Security Principles

- Read-only monitoring by default.
- Explicit authorization for supported response actions.
- Authenticated local dashboard API.
- Localhost-only dashboard access.
- Separation of live observations and laboratory evidence.
- Bounded telemetry collection.
- No automatic classification of observations as confirmed attacks.

## Responsible Disclosure

Report vulnerabilities privately to the repository maintainer.
Do not publish credentials, private endpoint evidence, or exploit details
before responsible coordination.

## Limitations

EndpointShield is not a replacement for independently certified
enterprise endpoint protection. Detection coverage depends on operating
system permissions, available telemetry and configured monitoring scope.
