"""Containers and Kubernetes (0.56.0): ``verfy run --container IMAGE`` and ``verfy k8s egress``.

``verfy run --container IMAGE -- CMD`` runs the command in a throwaway container with the narrowest settings Docker
or Podman offer without a custom profile: no network (``--network none``; ``--container-network bridge`` to allow it),
a read-only root file system, every Linux capability dropped, ``no-new-privileges``, at most 512 processes, a private
``/tmp``, and the project mounted at ``/work`` as the only place it can write. It runs as the calling user's uid on
Linux and macOS. The kernel and the container runtime enforce all of it, before anything happens.

``verfy k8s egress --agent NAME`` writes the network rules for an agent's pod from the policy: a Kubernetes
NetworkPolicy that allows no egress but DNS, and a CiliumNetworkPolicy that allows the hosts in ``network.allow`` by
name (``toFQDNs``; plain NetworkPolicy cannot name hosts). Apply both, or the first alone to cut the pod off.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

FLAGS = ["--rm", "-i", "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", "512",
         "--tmpfs", "/tmp:rw,nosuid,nodev,size=256m", "--workdir", "/work"]


def runtime() -> str | None:
    """Docker, else Podman, on PATH."""
    for name in ("docker", "podman"):
        found = shutil.which(name)
        if found:
            return found
    return None


def command(image: str, cmd: list[str], workspace: str, *, network: str = "none", extra_write: list[str] | None = None,
            exe: str = "docker", env: dict[str, str] | None = None, max_processes: int | None = None) -> list[str]:
    if network not in ("none", "bridge"):
        raise ValueError("--container-network is none or bridge")
    if not image or image.startswith("-"):
        raise ValueError("the image is a name such as python:3.13-slim")
    flags = list(FLAGS)
    if max_processes is not None:
        if not 1 <= max_processes <= 100000:
            raise ValueError("--max-processes is from 1 to 100000")
        flags[flags.index("--pids-limit") + 1] = str(max_processes)
    out = [exe, "run", *flags, "--network", network, "-v", f"{Path(workspace).resolve()}:/work:rw"]
    for i, p in enumerate(extra_write or []):
        out += ["-v", f"{Path(p).resolve()}:/mnt/write{i}:rw"]
    if hasattr(os, "getuid"):
        out += ["--user", f"{os.getuid()}:{os.getgid()}"]
    for k, v in (env or {}).items():
        out += ["-e", f"{k}={v}"]
    return [*out, image, *cmd]


def run(image: str, cmd: list[str], workspace: str, *, network: str = "none", extra_write: list[str] | None = None,
        max_processes: int | None = None) -> int:
    exe = runtime()
    if exe is None:
        raise OSError("neither docker nor podman is on PATH")
    return subprocess.call(command(image, cmd, workspace, network=network, extra_write=extra_write, exe=exe, max_processes=max_processes))  # noqa: S603


# ---------------------------------------------------------------- Kubernetes

def _quote(s: str) -> str:
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def egress(policy: dict, agent: str, namespace: str = "default", label: str = "verfy.dev/agent") -> str:
    """Two YAML documents: a NetworkPolicy (egress to DNS only) and a CiliumNetworkPolicy (the allowed hosts)."""
    import re
    if not re.fullmatch(r"[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?", agent):
        raise ValueError("the agent name is a Kubernetes label value: lowercase letters, digits and dashes")
    hosts = [h for h in ((policy.get("network") or {}).get("allow") or []) if isinstance(h, str) and h]
    fqdns = []
    for h in hosts:
        h = h.strip().lower().split(":")[0]
        if h.startswith("*."):
            fqdns.append(f"        - matchPattern: {_quote(h)}")
        elif re.fullmatch(r"[a-z0-9.-]+", h):
            fqdns.append(f"        - matchName: {_quote(h)}")
    name = f"verfy-{agent}-egress"
    doc1 = f"""# Written by `verfy k8s egress` from the policy in force: the agent's pods may reach DNS and nothing else.
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: {name}
  namespace: {namespace}
spec:
  podSelector:
    matchLabels:
      {label}: {agent}
  policyTypes: [Egress]
  egress:
    - ports:
        - {{protocol: UDP, port: 53}}
        - {{protocol: TCP, port: 53}}
"""
    if not fqdns:
        return doc1 + "# network.allow is empty: no host is allowed, so there is no CiliumNetworkPolicy.\n"
    doc2 = f"""---
# The hosts in network.allow, by name (Cilium resolves them through its DNS proxy).
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata:
  name: {name}-hosts
  namespace: {namespace}
spec:
  endpointSelector:
    matchLabels:
      {label}: {agent}
  egress:
    - toEndpoints:
        - matchLabels:
            k8s:io.kubernetes.pod.namespace: kube-system
            k8s:k8s-app: kube-dns
      toPorts:
        - ports: [{{port: "53", protocol: ANY}}]
          rules:
            dns: [{{matchPattern: "*"}}]
    - toFQDNs:
{chr(10).join(fqdns)}
      toPorts:
        - ports: [{{port: "443", protocol: TCP}}]
"""
    return doc1 + doc2


def as_dict(policy: dict, agent: str, namespace: str = "default") -> list[Any]:
    """The same rules, parsed, for tests and tools (needs PyYAML only if you want YAML back)."""
    return [d for d in egress(policy, agent, namespace).split("---\n") if d.strip()]
