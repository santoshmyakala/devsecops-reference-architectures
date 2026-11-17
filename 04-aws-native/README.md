# 04 · AWS-native DevSecOps

Everything stays inside AWS-managed services: **CodePipeline / CodeBuild**, **ECR with Amazon Inspector continuous scanning**, **AWS Signer** (Notation) for image signing, and **EventBridge → SNS** for new critical findings, including those discovered *after* deployment.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="diagrams/flow-dark.svg">
  <img alt="AWS-native: GitHub via CodeConnections triggers CodeBuild (tests, Trivy, SBOM, build), which pushes to ECR, signs with AWS Signer and waits for manual approval; Amazon Inspector rescans images and EventBridge routes HIGH and CRITICAL findings to an SNS security topic." src="diagrams/flow-light.svg" width="100%">
</picture>

<sub>Animated diagram generated from <a href="diagrams">diagrams/*.yaml</a> with <a href="https://github.com/santoshmyakala/santoshmyakala/tree/main/tools/archdiagram">archdiagram</a>.</sub>

| Control | Implementation |
|---|---|
| Tamper-proof tags | ECR `IMMUTABLE` + digest-based signing |
| CVEs found after release | Inspector `CONTINUOUS_SCAN` + EventBridge alert |
| Signing key custody | AWS Signer (no key material in CI) |
| Least privilege | CodeBuild can push to **one** repo, sign with **one** profile; only `GetAuthorizationToken` uses `*` (it has no resource ARN) |
| Encryption | Customer-managed KMS key for artifacts, ECR and build logs |

**Tests:** `terraform test` asserts immutability, enhanced scanning, the signer platform, stage order, least privilege, encryption and the SNS publish condition. Admission-side verification on EKS uses Kyverno's `ImageValidatingPolicy` with a `notary` attestor that trusts the AWS Signer root.

> The AWS Signer Notation installer URL in `buildspec.yml` comes from the AWS Signer documentation. It couldn't be fetched from the build sandbox, so check it before first use.
