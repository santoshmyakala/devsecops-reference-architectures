# 04 · AWS-native DevSecOps

Everything stays inside AWS-managed services: **CodePipeline / CodeBuild**, **ECR with Amazon Inspector continuous scanning**, **AWS Signer** (Notation) for image signing, and **EventBridge → SNS** for new critical findings, including those discovered *after* deployment.

```mermaid
flowchart LR
  gh([GitHub main]) -->|CodeConnections<br/>no stored token| src[Source]
  src --> cb["CodeBuild (buildspec.yml)<br/>pytest · dvc repro · Trivy fs<br/>docker build · Trivy image · Syft SBOM"]
  cb -->|push| ecr[(ECR<br/>immutable tags · KMS)]
  cb -->|notation sign| signer[AWS Signer<br/>Notation-OCI-SHA384-ECDSA]
  cb --> appr{Manual security<br/>approval}
  ecr --> insp[Amazon Inspector<br/>continuous rescans]
  insp -->|CRITICAL/HIGH finding| eb[EventBridge rule] --> sns[[SNS security topic<br/>KMS]]
  appr -.-> sns
```

| Control | Implementation |
|---|---|
| Tamper-proof tags | ECR `IMMUTABLE` + digest-based signing |
| CVEs found after release | Inspector `CONTINUOUS_SCAN` + EventBridge alert |
| Signing key custody | AWS Signer (no key material in CI) |
| Least privilege | CodeBuild can push to **one** repo, sign with **one** profile; only `GetAuthorizationToken` uses `*` (it has no resource ARN) |
| Encryption | Customer-managed KMS key for artifacts, ECR and build logs |

**Tests:** `terraform test` asserts immutability, enhanced scanning, the signer platform, stage order, least privilege, encryption and the SNS publish condition. Admission-side verification on EKS uses Kyverno's `ImageValidatingPolicy` with a `notary` attestor that trusts the AWS Signer root.

> The AWS Signer Notation installer URL in `buildspec.yml` comes from the AWS Signer documentation. It couldn't be fetched from the build sandbox, so check it before first use.
