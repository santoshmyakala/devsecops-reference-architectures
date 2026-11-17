# DevSecOps reference architectures

[![ci](https://github.com/santoshmyakala/devsecops-reference-architectures/actions/workflows/ci.yml/badge.svg)](https://github.com/santoshmyakala/devsecops-reference-architectures/actions/workflows/ci.yml)
[![dast](https://github.com/santoshmyakala/devsecops-reference-architectures/actions/workflows/dast.yml/badge.svg)](https://github.com/santoshmyakala/devsecops-reference-architectures/actions/workflows/dast.yml)

There's no single "DevSecOps pipeline". The right architecture depends on your **platform** (GitHub, GitLab, Azure DevOps, AWS) and on **where** a control belongs: before commit, in CI, at admission, or at runtime. This repo covers eight architectures across both axes. Every one is executed or validated against its real tooling or schema in CI.

## Where each control sits

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/diagrams/lifecycle-dark.svg">
  <img alt="DevSecOps lifecycle: pre-commit gitleaks; CI on GitHub, GitLab, Azure DevOps and AWS-native pipelines feeding policy-as-code checks; admission control with Kyverno or Ratify and Gatekeeper; runtime DAST with ZAP, Falco detection and External Secrets." src="docs/diagrams/lifecycle-light.svg" width="100%">
</picture>

<sub>Animated diagram generated from <a href="docs/diagrams">docs/diagrams/*.yaml</a> with <a href="https://github.com/santoshmyakala/santoshmyakala/tree/main/tools/archdiagram">archdiagram</a>.</sub>

## Architectures

| # | Architecture | Platform | Signing | Gate at deploy | How it's proven here |
|---|---|---|---|---|---|
| 01 | [GitHub-native supply chain](01-github-native) | GitHub Actions, GHCR, Argo CD | cosign keyless (GitHub OIDC) | Kyverno `ImageValidatingPolicy` | **Running**: kind e2e in [devsecops-gitops-pipeline](https://github.com/santoshmyakala/devsecops-gitops-pipeline) |
| 02 | [GitLab-native](02-gitlab-ci) | GitLab CI, security templates | cosign keyless (GitLab `id_tokens`) | Protected environments | Validated against GitLab's CI schema |
| 03 | [Azure DevOps + AKS](03-azure-devops) | Azure Pipelines, MSDO, ACR | Notation + Key Vault | Ratify + Gatekeeper, environment approvals | Validated against the Azure Pipelines schema (caught 2 real bugs) |
| 04 | [AWS-native](04-aws-native) | CodePipeline, CodeBuild, ECR, Inspector | AWS Signer (Notation) | Manual security approval | `terraform test` (mocked AWS) |
| 05 | [Policy as code](05-policy-as-code) | Any CI | — | Conftest in PR | **19 Rego unit tests**; run against real repos |
| 06 | [DAST](06-dast) | GitHub Actions + OWASP ZAP | — | Fail on injection-class findings | **Active scan** of the published, signed wine-quality image |
| 07 | [Secrets management](07-secrets-management) | ESO + Secrets Manager / Key Vault | — | Namespace-restricted stores | kubeconform vs External Secrets v1 CRDs |
| 08 | [Runtime security](08-runtime-security) | Falco (eBPF) | — | Detect and respond | `falco -V` with the default ruleset |

## Choosing between them

| If you… | Prefer |
|---|---|
| live in GitHub and want zero key management | 01 |
| run self-managed GitLab or need built-in vulnerability management | 02 |
| are a Microsoft shop (Entra ID, AKS, Defender for Cloud) | 03 |
| must keep everything inside AWS accounts and audit boundaries | 04 |
| have many repos and want one rulebook everywhere | 05 on top of any of the above |
| expose HTTP APIs | add 06 |
| run Kubernetes in production | add 07 and 08 |

## Run the checks locally

```bash
opa test 05-policy-as-code/policy -v
```

```bash
cd 04-aws-native && terraform init -backend=false && terraform test
```

```bash
check-jsonschema --builtin-schema vendor.gitlab-ci 02-gitlab-ci/.gitlab-ci.yml
```

```bash
python scripts/validate_azure_pipeline.py 03-azure-devops/azure-pipelines.yml
```

```bash
docker run --rm -v "$PWD/08-runtime-security:/custom:ro" falcosecurity/falco:latest falco -V /etc/falco/falco_rules.yaml -V /custom/falco-rules.yaml
```

## Licence

MIT
