# Security policy

## Authorized use

This repository contains an active validation request for a remote code
execution vulnerability. Use it only against systems you own or have explicit
permission to test. Do not use public infrastructure, third-party hosts, or a
production environment merely to determine whether the script works.

The safest operational sequence is:

1. inventory and patch the host;
2. restart affected IIS workers or the server as required;
3. validate in an isolated representative environment; and
4. review IIS, HTTP.sys, EDR, WAF, and process telemetry after testing.

The December 8, 2026 .NET Framework update is the definitive fix for
CVE-2026-142748. WAF rules and this validator do not replace it.

## Reporting problems with this repository

Open a GitHub issue for a reproducible defect in request construction, response
parsing, documentation, or the offline tests. Do not include credentials,
private target addresses, complete production request captures, customer data,
or other sensitive evidence in a public issue.

This repository is not a vulnerability-disclosure channel for Microsoft or for
operators of affected IIS servers. Report product vulnerabilities through the
relevant vendor process and notify system owners through an authorized channel.
