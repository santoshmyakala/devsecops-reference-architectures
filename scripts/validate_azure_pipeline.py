"""Validate azure-pipelines.yml against the official schema.

Marketplace extension tasks are not part of the built-in task schema, so they are checked against
an explicit allowlist (name + required inputs) and removed before schema validation.
"""

import copy
import subprocess
import sys
import tempfile

import yaml

MARKETPLACE_TASKS = {
    # Microsoft Security DevOps extension: https://marketplace.visualstudio.com/items?itemName=ms-securitydevops.microsoft-security-devops-azdevops
    "MicrosoftSecurityDevOps@1": {"allowed_inputs": {"categories", "tools", "break", "config", "policy", "languages"}},
}


def strip_marketplace(node, problems, path="$"):
    if isinstance(node, dict):
        for key, value in list(node.items()):
            if key == "steps" and isinstance(value, list):
                kept = []
                for i, step in enumerate(value):
                    task = step.get("task") if isinstance(step, dict) else None
                    if task in MARKETPLACE_TASKS:
                        extra = set(step.get("inputs", {})) - MARKETPLACE_TASKS[task]["allowed_inputs"]
                        if extra:
                            problems.append(f"{path}.steps[{i}] {task}: unknown inputs {sorted(extra)}")
                        bad = [k for k, v in step.get("inputs", {}).items() if not isinstance(v, str)]
                        if bad:
                            problems.append(f"{path}.steps[{i}] {task}: inputs must be strings: {bad}")
                    else:
                        kept.append(strip_marketplace(step, problems, f"{path}.steps[{i}]"))
                node[key] = kept
            else:
                node[key] = strip_marketplace(value, problems, f"{path}.{key}")
    elif isinstance(node, list):
        return [strip_marketplace(v, problems, f"{path}[{i}]") for i, v in enumerate(node)]
    return node


def main(path: str) -> int:
    problems: list[str] = []
    doc = strip_marketplace(copy.deepcopy(yaml.safe_load(open(path))), problems)
    with tempfile.NamedTemporaryFile("w", suffix=".yml", delete=False) as fh:
        yaml.safe_dump(doc, fh)
    result = subprocess.run(
        ["check-jsonschema", "--regex-variant", "python", "--builtin-schema", "vendor.azure-pipelines", fh.name],
        capture_output=True, text=True,
    )
    for p in problems:
        print("ERROR", p)
    print(result.stdout.strip() or result.stderr.strip()[-2000:])
    return 1 if problems or result.returncode else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
