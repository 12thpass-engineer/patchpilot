"""Windows machines, reached through the OpenSSH server that is part of Windows. Uses only what Windows brings along.
Searching for updates works over SSH. Installing does not: Windows refuses it for remote logins, so the installation runs in a one-time
scheduled task under the SYSTEM account, and PatchPilot follows its progress."""
import base64, json, re
from . import sorting

MAX_LINE = 8000          # cmd.exe, the default shell of Windows' SSH server, accepts 8191 characters
_PRE = "$ProgressPreference='SilentlyContinue';try{[Console]::OutputEncoding=New-Object Text.UTF8Encoding $false}catch{};"
_EPOCH = "function E($d){if($d){[DateTimeOffset]::new([DateTime]::SpecifyKind($d,'Utc')).ToUnixTimeSeconds()}};"


def ps(script, pre=_PRE):
    """Command line that runs a PowerShell script whatever the SSH server's default shell is. ValueError if it is too long."""
    line = "powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand " + base64.b64encode((pre + script).encode("utf-16-le")).decode()
    if len(line) > MAX_LINE: raise ValueError("the command is too long for Windows (about 2,900 characters at most)")
    return line


FACTS = _EPOCH + r"""$ErrorActionPreference='Stop'
$o=Get-CimInstance Win32_OperatingSystem;$c=Get-CimInstance Win32_ComputerSystem;$d=Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$env:SystemDrive'"
$i=[Security.Principal.WindowsIdentity]::GetCurrent()
$h=$null;try{$q=(New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher();$n=$q.GetTotalHistoryCount()
if($n){$h=$q.QueryHistory(0,[Math]::Min(100,$n))|Where-Object{$_.Operation -eq 1 -and $_.ResultCode -in 2,3 -and $_.Title -notmatch 'KB2267602|KB4052623'}|Select-Object -First 1}}catch{}
$k='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\'
@{os=$o.Caption;version=(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').DisplayVersion;build=$o.BuildNumber
cpus=$c.NumberOfLogicalProcessors;mem=[int]($o.TotalVisibleMemorySize/1024);disk=[int](100-100*$d.FreeSpace/$d.Size);model=$c.Model
uptime=[int]((Get-Date)-$o.LastBootUpTime).TotalSeconds;user=$i.Name
admin=([Security.Principal.WindowsPrincipal]$i).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
reboot=(Test-Path ($k+'WindowsUpdate\Auto Update\RebootRequired')) -or (Test-Path ($k+'Component Based Servicing\RebootPending'))
patched=$(if($h){E $h.Date});winget=[bool](Get-Command winget -ErrorAction SilentlyContinue)}|ConvertTo-Json -Compress"""

SEARCH = _EPOCH + r"""$ErrorActionPreference='Stop'
$r=(New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher().Search('IsInstalled=0 and IsHidden=0')
@{code=$r.ResultCode;updates=@(foreach($u in $r.Updates){@{title=$u.Title;id=$u.Identity.UpdateID;driver=$u.Type -eq 2;kb=@($u.KBArticleIDs|ForEach-Object{"$_"});severity="$($u.MsrcSeverity)"
date=(E $u.LastDeploymentChangeTime);cats=@($u.Categories|ForEach-Object{$_.CategoryID});cve=@($u.CveIDs|ForEach-Object{"$_"});optional=[bool]$u.BrowseOnly}})}|ConvertTo-Json -Depth 4 -Compress"""

SERVICES = "@{services=@(Get-Service|Where-Object{$_.Status -eq 'Running'}|ForEach-Object{$_.DisplayName}|Sort-Object -Unique)}|ConvertTo-Json -Compress"
# Only the public winget source: the Microsoft Store source would need its terms accepted
WINGET = "winget upgrade --source winget --disable-interactivity --include-unknown;'@@exit '+$LASTEXITCODE"
WINGET_PATCH = "winget upgrade --all --source winget --silent --accept-package-agreements --disable-interactivity;exit $LASTEXITCODE"
WINGET_SOME = ("$r=0;foreach($i in %s){winget upgrade --id $i --exact --source winget --silent --accept-package-agreements --disable-interactivity;"
               "if($LASTEXITCODE){$r=$LASTEXITCODE}};exit $r")
WINGET_NOTHING = {0, -1978335189, -1978335212, 2316632107, 2316632084}       # worked / nothing to upgrade / nothing found
REBOOT = 'shutdown /r /t 5 /c "PatchPilot restart"'
UPTIME = "[int]((Get-Date)-(Get-CimInstance Win32_OperatingSystem).LastBootUpTime).TotalSeconds"
MAX_PICK = 50                                                                   # more would not fit into the command line

# @I@: the chosen updates (start of their ids), or nothing for all of them
_INSTALL_INNER = r"""$f='@F@';$w='@I@';function J($o){$o|ConvertTo-Json -Compress -Depth 4|Set-Content -Encoding UTF8 $f}
try{$s=New-Object -ComObject Microsoft.Update.Session;$r=$s.CreateUpdateSearcher().Search('IsInstalled=0 and IsHidden=0')
$c=New-Object -ComObject Microsoft.Update.UpdateColl
foreach($u in $r.Updates){if($u.BrowseOnly -or $u.InstallationBehavior.CanRequestUserInput -or ($w -and !$w.Contains($u.Identity.UpdateID.Substring(0,8)))){continue};if(!$u.EulaAccepted){$u.AcceptEula()};[void]$c.Add($u)}
if(!$c.Count){J @{done=1;code=2;items=@()};exit}
J @{stage="Downloading $($c.Count) update(s)"};$d=$s.CreateUpdateDownloader();$d.Updates=$c;[void]$d.Download()
J @{stage="Installing $($c.Count) update(s)"};$i=$s.CreateUpdateInstaller();$i.Updates=$c;$x=$i.Install()
J @{done=1;code=$x.ResultCode;reboot=$x.RebootRequired;items=@(for($k=0;$k -lt $c.Count;$k++){$z=$x.GetUpdateResult($k);"$(if($z.ResultCode -in 2,3){'ok    '}else{'FAILED'}) $($c.Item($k).Title) $(if($z.HResult){'0x{0:X8}' -f $z.HResult})"})}
}catch{J @{done=1;error="$_"}}"""
_INSTALL = r"""$ErrorActionPreference='Stop';$g=[guid]::NewGuid().ToString('N');$f="$env:SystemRoot\Temp\patchpilot-$g.json";$n="PatchPilot updates $g"
$e=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes(@'
""" + _INSTALL_INNER + r"""
'@.Replace('@F@',$f)))
$a=New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand $e"
$t=New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Hours 3) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
$x=1;try{[void](Register-ScheduledTask $n -Action $a -Settings $t -User 'S-1-5-18' -RunLevel Highest);Start-ScheduledTask $n;$l='';$idle=0
while($true){Start-Sleep 3;$j=$null;try{$j=Get-Content -Raw $f|ConvertFrom-Json}catch{}
if($j.done){$j.items;if($j.error){"error: $($j.error)"}else{if($j.reboot){'A restart is needed to finish.'};if($j.code -eq 2){$x=0;if(!@($j.items).Count){'No updates to install.'}}};break}
if($j.stage -and $j.stage -ne $l){$l=$j.stage;$l}else{[Console]::Out.Write(' ')}
if((Get-ScheduledTask $n).State -eq 'Running'){$idle=0}elseif(++$idle -gt 5){'error: the update task ended without a result';break}}
}finally{Unregister-ScheduledTask $n -Confirm:$false -ErrorAction SilentlyContinue;Remove-Item $f -ErrorAction SilentlyContinue};exit $x"""


def install(ids=()):
    """The script that installs updates: these ones, or without ids everything that is offered."""
    if bad := [i for i in ids if not re.fullmatch(r"[0-9A-Fa-f]{8}", i)]: raise ValueError(f"unexpected update id {bad[0]!r}")
    return _INSTALL.replace("@I@", ",".join(ids[:MAX_PICK]))


INSTALL = install()


def winget_some(ids):
    if bad := [i for i in ids if not re.fullmatch(r"[\w.+-]{2,120}", i)]: raise ValueError(f"unexpected program id {bad[0]!r}")
    return WINGET_SOME % ",".join(f"'{i}'" for i in ids)


def adopt_key(pub):
    """Allow PatchPilot's key. Windows keeps the keys of administrators in one shared file that only they and SYSTEM may touch."""
    return ps(r"""$ErrorActionPreference='Stop';$k='""" + pub.replace("'", "") + r"""'
$adm=([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if($adm){$p="$env:ProgramData\ssh\administrators_authorized_keys"}else{$p="$env:USERPROFILE\.ssh\authorized_keys";[void](New-Item -ItemType Directory -Force (Split-Path $p))}
$old=@(if(Test-Path $p){Get-Content $p});if($old -notcontains $k){Set-Content -Path $p -Value ($old+$k) -Encoding ascii}
if($adm){icacls $p /inheritance:r /grant '*S-1-5-18:F' '*S-1-5-32-544:F'|Out-Null}""")


def data(out):
    """The JSON object a script printed. ValueError with the machine's own words if there is none."""
    for l in reversed(out.splitlines()):
        if l.strip().startswith("{"):
            try: return json.loads(l)
            except ValueError: break
    raise ValueError(clean(out)[-300:] or "Windows gave no answer")


def clean(text):
    """PowerShell wraps errors in XML when nobody is looking; keep the words."""
    if "#< CLIXML" not in text: return text.strip()
    words = re.findall(r'<S S="Error">(.*?)</S>', text, re.S)
    text = re.sub(r"_x000D__x000A_", "\n", "".join(words)) if words else re.sub(r"#< CLIXML\s*|<Objs.*?</Objs>", "", text, flags=re.S)
    return text.replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&").strip()


def parse_facts(out):
    d = data(out)
    return {"os": " ".join(str(x) for x in (d["os"].replace("Microsoft ", ""), d.get("version")) if x), "kernel": f"build {d['build']}", "cpus": str(d["cpus"]),
            "mem_mb": d["mem"], "disk_used": d["disk"], "model": d.get("model") or "", "uptime": d["uptime"], "reboot_required": bool(d["reboot"]),
            "patched": d.get("patched") or None, "tools": ["service"] + (["winget"] if d.get("winget") else []), "family": "windows",
            "access": {"level": "root" if d["admin"] else "user", "user": d["user"].split("\\")[-1]}}


_SECURITY = "0fa1201d-4330-4fa8-8ae9-b877473b6441"


def parse_updates(out):
    """-> (updates, {update: [CVE ids]}, problem)"""
    d = data(out); up, cves = [], {}
    for u in d.get("updates") or []:
        kb = ", ".join(f"KB{k}" for k in u.get("kb") or [])
        name = re.sub(r"\s*\(KB\d+\)", "", u["title"]).strip()
        cat = sorting.windows([str(c).lower() for c in u.get("cats") or []], u.get("severity"), bool(u.get("driver")), bool(u.get("optional")))
        up.append({"pkg": name, "old": "", "new": kb or "new", "released": u.get("date"), "src": "system", "cat": cat, "security": cat == "security",
                   "uid": str(u.get("id") or "")[:8], **({"optional": True, "note": "Optional: not installed by PatchPilot"} if u.get("optional") else {})})
        if u.get("cve"): cves[name] = u["cve"]
    return up, cves, "" if d.get("code") == 2 else f"Windows Update finished its search with code {d.get('code')}, so the list may be incomplete"


def parse_winget(out):
    """winget prints a table whose headings are translated, so columns are found by position under the dashed line."""
    lines = [l.rstrip().split("\r")[-1] for l in out.splitlines()]
    code = next((int(l.split()[1]) for l in reversed(lines) if re.match(r"@@exit -?\d+$", l)), None)
    at = next((i for i, l in enumerate(lines) if re.fullmatch(r"-{20,}", l.strip())), None)
    if at is None:
        if code in WINGET_NOTHING: return []
        raise ValueError(f"winget ended with code {code}")
    cols = [m.start() for m in re.finditer(r"\S+", lines[at - 1])]
    out = []
    for l in lines[at + 1:]:
        if len(cols) < 4 or len(l) <= cols[3] or not l.strip(): break
        f = [l[a:b].strip() for a, b in zip(cols, cols[1:4] + [cols[4] if len(cols) > 4 else None])]
        if " " in f[1] or not f[3]: break                            # the summary line below the table
        out.append({"pkg": f[0], "old": f[2], "new": f[3], "security": False, "src": "winget", "note": f[1]})
    return out
