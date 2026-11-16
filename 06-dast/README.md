# 06 · Dynamic testing (DAST) of a running API

Static tools can't see runtime behaviour: framework defaults, error handling, input parsing, auth enforcement. This architecture runs an **active OWASP ZAP API scan** against the **exact signed image** that is deployed, using the service's own **OpenAPI document** to generate requests.

```mermaid
flowchart LR
  trig([push · weekly schedule · manual]) --> job[GitHub Actions]
  job -->|docker run image@digest| tgt[Target container<br/>wine-quality API]
  job --> zap[OWASP ZAP<br/>zap-api-scan.py]
  zap -->|GET /openapi.json| tgt
  zap -->|active attack requests<br/>SQLi · XSS · traversal · RCE| tgt
  zap --> rep[(HTML + JSON report<br/>artifact)]
  rep --> gate{FAIL-level rule hit?}
  gate -->|yes| block[❌ job fails]
  gate -->|no| sum[✅ job summary table]
```

## Design choices

- **Scan the artifact you ship.** The target is pinned by digest (the same digest promoted in [devsecops-gitops-pipeline](https://github.com/santoshmyakala/devsecops-gitops-pipeline)), not rebuilt from source.
- **API-aware.** OpenAPI-driven scanning reaches every endpoint and parameter, which matters more than crawling for JSON APIs.
- **Tuned gate.** [`zap-rules.tsv`](zap-rules.tsv) fails the build on injection, traversal and RCE classes. Browser-only header checks are ignored for a JSON API, and the reason is written next to each one.
- **Scheduled as well as on change.** New ZAP rules can find issues in unchanged code.
- **Isolated network.** Target and scanner share a throwaway Docker network; nothing is exposed.

Production variant: run the same scan post-deploy against the **dev** environment (with an auth context), triggered by Argo CD sync notifications.

## First scan result (real run)

Target: `ghcr.io/santoshmyakala/wine-quality-mlops@sha256:43db59cf…`. ZAP crawled **128 URLs** from the OpenAPI document.

| Outcome | Count |
|---|---:|
| Rules passed (including all SQL injection variants, XXE, path traversal, RCE) | **118** |
| Blocking failures | **0** |
| Warnings | **2** |

The warnings were missing `X-Content-Type-Options` (rule 10021) and `Cross-Origin-Resource-Policy` (rule 90004) headers. Both were **fixed at the source** in [wine-quality-mlops](https://github.com/santoshmyakala/wine-quality-mlops) with a security-headers middleware and a regression test, which closes the DevSecOps loop: DAST finding → code fix → test → new signed image.
