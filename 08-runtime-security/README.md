# 08 · Runtime threat detection (Falco)

Build-time controls can't see what happens **after** a container starts. Falco watches syscalls (eBPF) and alerts on behaviour that should never happen in this workload.

```mermaid
flowchart LR
  subgraph node[Kubernetes node]
    pods[wine-quality-api pods] -.syscalls.-> ebpf[Falco eBPF probe]
    ebpf --> rules{Default rules +<br/>falco-rules.yaml}
  end
  rules -->|alert| sk[Falcosidekick]
  sk --> slack[Slack / Teams]
  sk --> siem[(SIEM: Elastic / Sentinel /<br/>Security Hub)]
  sk -.->|optional response| kill[Talon: label / isolate pod]
```

| Rule | Why it matters for this workload | MITRE |
|---|---|---|
| Shell spawned in container | The image never needs a shell | T1059 |
| Write below `/etc` | The root filesystem is read-only by design | T1543 |
| Package manager at runtime | Bypasses image scanning and signing | Persistence |
| Outbound connection from the model API | The API only receives traffic | T1041 |

**Validation:** `falco -V` against Falco's default ruleset plus [`falco-rules.yaml`](falco-rules.yaml) passes, and runs in CI. The validator caught two mistakes while writing these rules:
- CIDR matching needs `fd.snet`, not `fd.sip`;
- label keys containing `/` need bracket syntax.

Managed equivalents: **GuardDuty EKS Runtime Monitoring** (AWS) and **Defender for Containers** (Azure).
