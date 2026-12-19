# Security and experimental scope

The Community source preview has no production qualification or supported production release series. Review [qualification](docs/QUALIFICATION.md) and [trust boundaries](docs/ARCHITECTURE.md) before evaluating a change. Use a disposable guest and synthetic data for execution tests.

## Report a concern privately

Use [GitHub private reporting](https://github.com/Alloyium-ai/AgentGate/security) if **Report a vulnerability** is available. Otherwise use an established private channel with a repository maintainer. If you need a contact, open a public issue asking only for a private reporting channel. Keep all details private until maintainers coordinate disclosure.

Include the affected commit or source identifier, component, expected and observed behavior, impact and a minimal description using synthetic data. Identify whether you observed a browser simulation, a service decision, a host report or an independent boot check. State which evidence was unavailable.

Do not attach credentials, private keys, sign-in codes, tokens, signed configuration, raw job logs, database files, trust stores or customer policies. Redact hostnames, private addresses and repository references. If a credential was exposed, revoke or rotate it through its owner and follow the operator's incident process.

## Evaluation boundaries

Use the [local lab](README.md#try-a-policy-locally) for policy edits. Keep kernel checks and workload experiments on explicitly authorized, isolated test infrastructure. A successful build or simulated decision cannot establish runtime enforcement. See the [host evidence guide](docs/HOST-ATTESTATION.md) for the limits of a boot check.
