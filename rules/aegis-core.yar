// Aegis-Guard Beta Dynamic YARA-Lite Rule Pack
// Hot-reloadable without recompiling or restarting the engine.

rule Aegis_Linux_ReverseShell_Beta
{
    meta:
        id = "YARA-BETA-001"
        description = "Detects common Linux interactive reverse-shell patterns"
        severity = "critical"
        confidence = "high"
    strings:
        $s1 = "/dev/tcp/" nocase
        $s2 = "bash -i >&" nocase
        $s3 = "nc -e /bin/" nocase
    condition:
        any of them
}

rule Aegis_CryptoMiner_XMRig_Beta
{
    meta:
        id = "YARA-BETA-002"
        description = "Detects XMRig/Stratum cryptocurrency mining configuration markers"
        severity = "high"
        confidence = "high"
    strings:
        $s1 = "stratum+tcp://" nocase
        $s2 = "stratum+ssl://" nocase
        $s3 = "donate-level" nocase
        $s4 = "randomx" nocase
    condition:
        2 of them
}

rule Aegis_CredDump_Mimikatz_Beta
{
    meta:
        id = "YARA-BETA-003"
        description = "Detects credential dumping command markers"
        severity = "critical"
        confidence = "high"
    strings:
        $s1 = "sekurlsa::logonpasswords" nocase
        $s2 = "lsadump::sam" nocase
        $s3 = "procdump -ma lsass" nocase
    condition:
        any of them
}

rule Aegis_Webshell_Dropper_Beta
{
    meta:
        id = "YARA-BETA-004"
        description = "Detects PHP/JSP webshell command-execution stubs"
        severity = "high"
        confidence = "medium"
    strings:
        $s1 = "eval(base64_decode($_" nocase
        $s2 = "system($_REQUEST[" nocase
        $s3 = "Runtime.getRuntime().exec(request.getParameter" nocase
    condition:
        any of them
}
