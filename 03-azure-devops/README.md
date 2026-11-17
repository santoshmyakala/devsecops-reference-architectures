# 03 · Azure DevOps + AKS DevSecOps (Notation / Ratify)

The Microsoft-native supply chain: **Microsoft Security DevOps** analyzers feed Defender for Cloud DevOps security, images are built in **ACR**, signed with **Notation** using a certificate held in **Azure Key Vault**, and **Ratify + Gatekeeper** on AKS refuse unsigned images.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="diagrams/flow-dark.svg">
  <img alt="Azure DevOps: verify stage with Microsoft Security DevOps scanners reporting to Defender for Cloud; az acr build, Trivy image scan, Notation signing with a Key Vault key, push to ACR; deployments to AKS where Gatekeeper and Ratify verify signatures using the Key Vault trust store." src="diagrams/flow-light.svg" width="100%">
</picture>

<sub>Animated diagram generated from <a href="diagrams">diagrams/*.yaml</a> with <a href="https://github.com/santoshmyakala/santoshmyakala/tree/main/tools/archdiagram">archdiagram</a>.</sub>

| Concern | Azure-native answer |
|---|---|
| Pipeline → Azure auth | Service connection with **workload identity federation** (no client secret) |
| Signing key protection | Key Vault HSM-backed key; Notation `azure-kv` plugin signs remotely |
| Admission verification | Ratify verifier (`ratify-verify.yaml`) + Gatekeeper constraint |
| Approvals | Environment approvals and checks (business hours, required template) |
| Posture | Defender for Cloud aggregates MSDO results across repos |

**Validation:** CI checks [`azure-pipelines.yml`](azure-pipelines.yml) against the official Azure Pipelines schema (`scripts/validate_azure_pipeline.py`). The Marketplace MSDO task is checked against an explicit allowlist. Validation caught two real bugs while writing this:
- a `$(echo …)` expression inside task inputs: it's macro syntax and never executes, so the digest is now passed as an output variable;
- a wrong `HelmDeploy@1` input name.
