"""IaC adapters: one per tool, same shape for every cloud.

| Tool | Clouds | Source | Live IDs from |
|---|---|---|---|
| Terraform, OpenTofu (incl. GCP Infrastructure Manager) | all | .tf .tofu .tf.json | state v4 / show -json |
| CDK for Terraform | all | TS/Py/Go/Java/C# | cdktf.out + Terraform state |
| Pulumi | all | TS/Py/Go/C#/Java, Pulumi YAML | stack export |
| CloudFormation, SAM | AWS | YAML/JSON templates | stack resources |
| CDK | AWS | TS/Py/Go/Java/C# | cdk.out aws:cdk:path + stack resources |
| Bicep, ARM | Azure | .bicep, deployment templates | deployment operations |
| Deployment Manager | GCP | YAML configs | resources list |
| Config Connector, Azure Service Operator, ACK, Crossplane | GCP, Azure, AWS | Kubernetes YAML | kubectl get -o json |
"""

from __future__ import annotations

from pathlib import Path

from cloudctl.debug.spg.adapters.aws import CDKAdapter, CloudFormationAdapter, SAMAdapter
from cloudctl.debug.spg.adapters.azure import ARMAdapter, BicepAdapter
from cloudctl.debug.spg.adapters.base import Adapter, OwnedResource, SourceOwner
from cloudctl.debug.spg.adapters.gcp import DeploymentManagerAdapter
from cloudctl.debug.spg.adapters.k8s import KubernetesResourceAdapter
from cloudctl.debug.spg.adapters.pulumi import CDKTFAdapter, PulumiAdapter
from cloudctl.debug.spg.adapters.terraform import TerraformAdapter

__all__ = ["Adapter", "OwnedResource", "SourceOwner", "all_adapters", "detect", "for_file"]


def all_adapters() -> list[Adapter]:
    # Order matters only for files two tools could claim: project markers
    # (cdk.json, cdktf.json, Pulumi.yaml) decide code files; templates are
    # told apart by their content.
    return [TerraformAdapter("opentofu"), TerraformAdapter("terraform"), CDKTFAdapter(), CDKAdapter(),
            PulumiAdapter(), SAMAdapter(), CloudFormationAdapter(), BicepAdapter(), ARMAdapter(),
            DeploymentManagerAdapter(), KubernetesResourceAdapter()]


def detect(root: str | Path) -> list[Adapter]:
    """Adapters for the tools used under root, most specific first."""
    root = Path(root)
    found = [a for a in all_adapters() if _safe_detect(a, root)]
    # A CDK/CDKTF/Pulumi project's code files belong to that tool alone.
    code_owners = [a for a in found if a.tool in ("cdk", "cdktf", "pulumi")]
    if code_owners:
        found = code_owners[:1] + [a for a in found if a.tool not in ("cdk", "cdktf", "pulumi")]
    return found


def for_file(adapters: list[Adapter], rel: str, text: str) -> Adapter | None:
    for a in adapters:
        if a.handles(rel, text):
            return a
    return None


def _safe_detect(a: Adapter, root: Path) -> bool:
    try:
        return a.detect(root)
    except OSError:
        return False
