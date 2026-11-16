# 03 · Azure DevOps + AKS DevSecOps (Notation / Ratify)

The Microsoft-native supply chain: **Microsoft Security DevOps** analyzers feed Defender for Cloud DevOps security, images are built in **ACR**, signed with **Notation** using a certificate held in **Azure Key Vault**, and **Ratify + Gatekeeper** on AKS refuse unsigned images.

```mermaid
flowchart LR
  pr([PR / main]) --> v[Verify stage<br/>pytest · MSDO: Bandit, Checkov,<br/>Template Analyzer, Terrascan, Trivy]
  v --> b[az acr build]
  b --> s[MSDO Trivy image scan]
  s --> n[notation sign<br/>key never leaves Key Vault]
  n --> acr[(ACR<br/>image + signature)]
  acr --> dev[Deploy dev<br/>environment: wine-dev]
  dev --> prod[Deploy prod<br/>environment approvals + checks]
  subgraph aks[AKS]
    gk{{Gatekeeper + Ratify<br/>verify Notation signature}} --> pods[pods]
  end
  dev & prod --> gk
  v & s -.-> dfc[(Defender for Cloud<br/>DevOps security)]
  kv[(Key Vault<br/>signing cert)] -.-> n
  kv -.->|trust store| gk
```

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
