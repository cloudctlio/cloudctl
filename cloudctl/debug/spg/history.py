"""Change events from all three clouds, in one shape, with the tool that made
each change read from its user agent or caller.

  AWS    CloudTrail write events (diff_first's rows or raw lookup-events)
  Azure  Activity Log entries (deployments share a correlation ID)
  GCP    Cloud Audit Log entries (protoPayload)"""

from __future__ import annotations

import re
from dataclasses import dataclass

from cloudctl.debug.spg.model import Delta

_AGENTS = [
    (r"\bOpenTofu/|\btofu\b", "opentofu"),
    (r"\bcdktf\b", "cdktf"),
    (r"\bTerraform/|terraform-provider|\bHashiCorp\b", "terraform"),
    (r"\bPulumi\b|pulumi-", "pulumi"),
    (r"aws-cdk|cdk-assets|\bCDK\b", "cdk"),
    (r"cloudformation\.amazonaws\.com|AWS CloudFormation|\bCloudFormation\b", "cloudformation"),
    (r"Deployment Manager|deploymentmanager\.googleapis\.com", "deployment-manager"),
    (r"cnrm|config-connector|kcc", "config-connector"),
    (r"azure-service-operator|\bASO\b", "azure-service-operator"),
    (r"aws-controllers-k8s|\back-\w+-controller", "aws-controllers-k8s"),
    (r"crossplane|upbound", "crossplane"),
    (r"Microsoft\.Resources/deployments|AzureResourceManager|\bBicep\b|ARM-Template", "azure-deployment"),
    (r"signin\.aws\.amazon\.com|console\.amazonaws\.com|AWS Internal|Mozilla/|Portal|Azure Portal|"
     r"console\.cloud\.google\.com", "console"),
    (r"aws-cli/|azure-cli|AZURECLI|AzurePowershell|google-cloud-sdk|gcloud", "cli"),
    (r"Boto3|aws-sdk|botocore|azsdk|google-api-|google-cloud-", "sdk"),
]
IAC_AGENTS = {"opentofu", "cdktf", "terraform", "pulumi", "cdk", "cloudformation", "deployment-manager",
              "config-connector", "azure-service-operator", "aws-controllers-k8s", "crossplane", "azure-deployment"}


def classify_agent(*parts: str) -> str:
    text = " ".join(p for p in parts if p)
    for rx, name in _AGENTS:
        if re.search(rx, text, re.I):
            return name
    return "unknown"


@dataclass
class ChangeEvent:
    cloud: str
    time: str                    # ISO
    operation: str
    resource: str                # ARN / resource ID / resource name, as the log gives it
    actor: str
    agent: str                   # classify_agent(...)
    group: str = ""              # deployment / correlation ID, when the cloud gives one

    @property
    def by_iac(self) -> bool:
        return self.agent in IAC_AGENTS


def from_aws(rows: list[dict]) -> list[ChangeEvent]:
    out = []
    for r in rows or []:
        ev = r.get("CloudTrailEvent") if isinstance(r.get("CloudTrailEvent"), dict) else r
        ui = ev.get("userIdentity") or {}
        res = r.get("resource") or r.get("ResourceName") or ""
        if not res:
            for x in r.get("Resources") or ev.get("resources") or []:
                res = x.get("ResourceName") or x.get("ARN") or res
        ua = ev.get("userAgent") or r.get("user_agent") or ""
        actor = ui.get("arn") or r.get("Username") or r.get("actor") or ""
        out.append(ChangeEvent("aws", str(ev.get("eventTime") or r.get("EventTime") or r.get("time") or ""),
                               ev.get("eventName") or r.get("EventName") or r.get("event_name") or "",
                               res, actor, classify_agent(ua, ev.get("invokedBy", ""), ev.get("sourceIPAddress", ""))))
    return out


def from_azure(entries: list[dict]) -> list[ChangeEvent]:
    out = []
    groups_by_deploy: set[str] = set()
    for e in entries or []:
        op = (e.get("operationName") or {}).get("value") if isinstance(e.get("operationName"), dict) else e.get("operationName", "")
        if op and op.lower().startswith("microsoft.resources/deployments/"):
            groups_by_deploy.add(e.get("correlationId", ""))
    for e in entries or []:
        op = (e.get("operationName") or {}).get("value") if isinstance(e.get("operationName"), dict) else e.get("operationName", "")
        if not op or not op.lower().endswith(("/write", "/delete", "/action")):
            continue
        corr = e.get("correlationId", "")
        claims = e.get("claims") or {}
        agent = "azure-deployment" if corr in groups_by_deploy else classify_agent(
            str((e.get("httpRequest") or {}).get("clientRequestId", "")), str(claims.get("appid", "")),
            str(e.get("caller", "")), str(e.get("userAgent", "")))
        out.append(ChangeEvent("azure", str(e.get("eventTimestamp", "")), op, e.get("resourceId", ""),
                               str(e.get("caller", "")), agent, group=corr))
    return out


def from_gcp(entries: list[dict]) -> list[ChangeEvent]:
    out = []
    for e in entries or []:
        pp = e.get("protoPayload") or {}
        method = pp.get("methodName", "")
        if not re.search(r"(insert|create|update|patch|delete|set|disable|enable)", method, re.I):
            continue
        meta = pp.get("requestMetadata") or {}
        auth = pp.get("authenticationInfo") or {}
        principal = auth.get("principalEmail", "")
        out.append(ChangeEvent("gcp", str(e.get("timestamp", "")), method, pp.get("resourceName", ""), principal,
                               classify_agent(meta.get("callerSuppliedUserAgent", ""), principal),
                               group=(e.get("operation") or {}).get("id", "")))
    return out


def attach(deltas: list[Delta], events: list[ChangeEvent], names_for) -> None:
    """Give each Delta the latest event that touched its resource. ``names_for``
    maps an address to the live names/IDs it can appear under."""
    for d in deltas:
        names = [n for r in d.resources for n in names_for(r) if n]
        best = None
        for ev in events:
            if any(n and (n == ev.resource or ev.resource.endswith(n) or n in ev.resource) for n in names):
                if best is None or ev.time > best.time:
                    best = ev
        if best:
            d.when = d.when or best.time
            d.actor = d.actor or f"{best.actor} via {best.agent}"
