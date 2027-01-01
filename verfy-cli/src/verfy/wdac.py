"""``verfy enforce windows`` (0.63.0): an App Control for Business (WDAC) policy that refuses programs before they start.

Windows refuses to start a program only for a driver or for App Control (formerly WDAC), the code integrity policy
the kernel itself enforces: a program a policy denies never runs, whoever starts it, Verfy or not. Verfy cannot load a
driver without a signature from Microsoft, and deploying a policy needs an administrator, so Verfy writes the policy
and the person deploys it:

* the policy allows everything, so nothing a person uses stops working, and denies the programs given: by default
  the script hosts and system tools attackers use to run code past other checks and an agent has no reason to start
  (mshta, wscript, cscript, wmic, bitsadmin, installutil, regasm, regsvcs, cmstp, msxsl, odbcconf), matched by the
  file name Windows reads from the program itself, so a copy under another name is refused too;
* ``--deny-path`` adds folders no program may start from (such as the temporary folders, where a downloaded program
  lands); Windows 10 1903 and later read path rules;
* by default it is written in audit mode: Windows starts the programs and writes an event (3076) for each one the
  policy would have refused, so a person can see what it would break first; ``--enforce`` writes it to refuse (3077);
* when ``ConvertFrom-CIPolicy`` is on this computer, the binary policy is made too, which also checks the XML.

Deploying it (administrator): ``CiTool --update-policy <file>.cip``; taking it out again: ``CiTool --remove-policy
{id}``. ``verfy enforce windows --events`` lists what the policy refused or would have refused. Verfy never deploys it.
"""

from __future__ import annotations

import subprocess
import uuid
from pathlib import Path
from xml.sax.saxutils import escape, quoteattr

DEFAULT_DENY = ["mshta.exe", "wscript.exe", "cscript.exe", "wmic.exe", "bitsadmin.exe", "installutil.exe", "regasm.exe",
                "regsvcs.exe", "cmstp.exe", "msxsl.exe", "odbcconf.exe"]
PLATFORM = "{2E07F7E4-194C-4D20-B7C9-6F44A6C5A234}"
NAME = "Verfy agent guard"


def policy(deny: list[str], deny_paths: list[str] | None = None, audit: bool = True, policy_id: str | None = None,
           name: str = NAME, version: str = "1.0.0.0") -> tuple[str, str]:
    """(the policy XML, its id)."""
    pid = policy_id or "{" + str(uuid.uuid4()).upper() + "}"
    options = ["Enabled:Unsigned System Integrity Policy", "Enabled:Advanced Boot Options Menu", "Enabled:UMCI",
               "Enabled:Update Policy No Reboot", "Enabled:Inherit Default Policy", "Disabled:Script Enforcement"]
    if audit:
        options.append("Enabled:Audit Mode")
    rules, refs = ['    <Allow ID="ID_ALLOW_A_1" FileName="*" />', '    <Allow ID="ID_ALLOW_A_2" FileName="*" />'], []
    for i, prog in enumerate(dict.fromkeys(p.strip() for p in deny if p.strip()), 1):
        rid = f"ID_DENY_VERFY_{i}"
        rules.append(f'    <Deny ID="{rid}" FriendlyName={quoteattr("Verfy: " + prog)} FileName={quoteattr(prog)} '
                     'MinimumFileVersion="65535.65535.65535.65535" />')
        refs.append(rid)
    for i, path in enumerate(dict.fromkeys(p.strip() for p in deny_paths or [] if p.strip()), 1):
        rid = f"ID_DENY_VERFY_PATH_{i}"
        rules.append(f'    <Deny ID="{rid}" FriendlyName={quoteattr("Verfy: programs in " + path)} FilePath={quoteattr(path)} />')
        refs.append(rid)
    user_refs = "\n".join(f'          <FileRuleRef RuleID="{r}" />' for r in ["ID_ALLOW_A_2", *refs])
    xml = f"""<?xml version="1.0" encoding="utf-8"?>
<SiPolicy xmlns="urn:schemas-microsoft-com:sipolicy" PolicyType="Base Policy">
  <VersionEx>{escape(version)}</VersionEx>
  <PolicyID>{pid}</PolicyID>
  <BasePolicyID>{pid}</BasePolicyID>
  <PlatformID>{PLATFORM}</PlatformID>
  <Rules>
{chr(10).join(f"    <Rule><Option>{o}</Option></Rule>" for o in options)}
  </Rules>
  <EKUs />
  <FileRules>
{chr(10).join(rules)}
  </FileRules>
  <Signers />
  <SigningScenarios>
    <SigningScenario Value="131" ID="ID_SIGNINGSCENARIO_DRIVERS_1" FriendlyName="Drivers">
      <ProductSigners>
        <FileRulesRef>
          <FileRuleRef RuleID="ID_ALLOW_A_1" />
        </FileRulesRef>
      </ProductSigners>
    </SigningScenario>
    <SigningScenario Value="12" ID="ID_SIGNINGSCENARIO_WINDOWS" FriendlyName="Programs">
      <ProductSigners>
        <FileRulesRef>
{user_refs}
        </FileRulesRef>
      </ProductSigners>
    </SigningScenario>
  </SigningScenarios>
  <UpdatePolicySigners />
  <CiSigners />
  <HvciOptions>0</HvciOptions>
  <Settings>
    <Setting Provider="PolicyInfo" Key="Information" ValueName="Name">
      <Value>
        <String>{escape(name)}</String>
      </Value>
    </Setting>
    <Setting Provider="PolicyInfo" Key="Information" ValueName="Id">
      <Value>
        <String>verfy</String>
      </Value>
    </Setting>
  </Settings>
</SiPolicy>
"""
    return xml, pid


def compile_policy(xml_path: Path, out: Path) -> str | None:
    """Make the binary policy with ConvertFrom-CIPolicy; None when it worked, else what went wrong."""
    script = f"ConvertFrom-CIPolicy -XmlFilePath '{xml_path}' -BinaryFilePath '{out}' | Out-Null"
    try:
        r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script], capture_output=True, text=True, errors="replace",  # noqa: S603,S607
                           timeout=120, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError) as e:
        return str(e)
    if r.returncode != 0 or not out.is_file():
        return (r.stderr or r.stdout or "ConvertFrom-CIPolicy failed").strip().splitlines()[0][:300]
    return None


def events(limit: int = 50) -> list[dict] | None:
    """What App Control refused (3077) or would have refused in audit mode (3076), newest first; None when unreadable."""
    script = ("Get-WinEvent -LogName 'Microsoft-Windows-CodeIntegrity/Operational' -MaxEvents 2000 -ErrorAction Stop | "
              "Where-Object { $_.Id -in 3076,3077 } | Select-Object -First " + str(int(limit)) + " | ForEach-Object { "
              "[pscustomobject]@{ id = $_.Id; time = $_.TimeCreated.ToString('o'); text = ($_.Message -split \"`n\")[0] } } | "
              "ConvertTo-Json -Compress")
    try:
        r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script], capture_output=True, text=True, errors="replace",  # noqa: S603,S607
                           timeout=60, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        return None
    if r.returncode != 0:
        return None
    import json
    text = r.stdout.strip()
    if not text:
        return []
    try:
        data = json.loads(text)
    except ValueError:
        return None
    rows = data if isinstance(data, list) else [data]
    return [{"event": x.get("id"), "refused": x.get("id") == 3077, "time": x.get("time"), "text": str(x.get("text") or "").strip()} for x in rows]
