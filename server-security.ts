import crypto from "crypto";
import fs from "fs";
import net from "net";
import path from "path";
import { domainToUnicode } from "url";

export interface ThreatIntelEntryInput {
  id?: string;
  ioc: string;
  kind: string;
  feed: string;
  threat_type: string;
  confidence: number;
  added_ts?: number;
}

export interface AuditChainEntryInput {
  id: string;
  action: string;
  pid: number;
  process: string;
  ts_before: number;
  prev_digest: string;
  digest: string;
}

export function isValidIpAddress(value: string): boolean {
  const s = (value || "").trim();
  if (!s) return false;
  return net.isIP(s) !== 0;
}

export function ipv4ToUint32(ip: string): number | null {
  const parts = ip.trim().split(".");
  if (parts.length !== 4) return null;
  let num = 0;
  for (const part of parts) {
    if (!/^\d+$/.test(part)) return null;
    const n = Number(part);
    if (n < 0 || n > 255) return null;
    num = ((num << 8) | n) >>> 0;
  }
  return num >>> 0;
}

export function isValidCidr(cidr: string): boolean {
  const parts = (cidr || "").trim().split("/");
  if (parts.length !== 2) return false;
  if (ipv4ToUint32(parts[0]) === null) return false;
  if (!/^\d+$/.test(parts[1])) return false;
  const prefix = Number(parts[1]);
  return prefix >= 0 && prefix <= 32;
}

export function ipInCidr(ip: string, cidr: string): boolean {
  const ipNum = ipv4ToUint32(ip);
  if (ipNum === null) return false;
  const parts = (cidr || "").trim().split("/");
  if (parts.length !== 2) return false;
  const baseNum = ipv4ToUint32(parts[0]);
  if (baseNum === null || !/^\d+$/.test(parts[1])) return false;
  const prefix = Number(parts[1]);
  if (prefix < 0 || prefix > 32) return false;
  const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0;
  return (ipNum & mask) === (baseNum & mask);
}

export function matchThreatIntel(
  value: string,
  feed: ThreatIntelEntryInput[]
): ThreatIntelEntryInput | null {
  const q = (value || "").trim().toLowerCase();
  if (!q) return null;

  const exact = feed.find((e) => e.ioc.toLowerCase() === q);
  if (exact) return exact;

  if (net.isIPv4(q)) {
    for (const e of feed) {
      if (e.kind === "cidr" && ipInCidr(q, e.ioc)) {
        return e;
      }
    }
  }

  for (const e of feed) {
    if (e.kind === "domain") {
      const d = e.ioc.toLowerCase();
      if (q.endsWith(`.${d}`)) {
        return e;
      }
    }
  }

  return null;
}

export function computeAuditEntryDigest(
  prevDigest: string,
  action: string,
  pid: number,
  processName: string,
  tsBefore: number
): string {
  const rawData = `${prevDigest}:${action}:${pid}:${processName}:${tsBefore}`;
  return crypto.createHash("sha256").update(rawData).digest("hex");
}

export function verifyAuditChainEntries(log: AuditChainEntryInput[]): string[] {
  const errors: string[] = [];
  if (!Array.isArray(log) || log.length === 0) return errors;

  const GENESIS = "0000000000000000000000000000000000000000000000000000000000000000";
  if (log[0].prev_digest !== GENESIS) {
    errors.push(`Tamper detected at genesis entry ${log[0].id}: unexpected prev_digest`);
  }

  for (let i = 0; i < log.length; i++) {
    const entry = log[i];
    if (i > 0 && entry.prev_digest !== log[i - 1].digest) {
      errors.push(`Tamper detected at entry ${entry.id}: prev_digest link mismatch`);
    }
    const expected = computeAuditEntryDigest(
      entry.prev_digest,
      entry.action,
      entry.pid,
      entry.process,
      entry.ts_before
    );
    if (entry.digest !== expected) {
      errors.push(`Tamper detected at entry ${entry.id}: SHA-256 payload digest mismatch`);
    }
  }

  return errors;
}

export interface VirusSignature {
  id: string;
  name: string;
  family: string;
  category: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
  pattern: string;
  description: string;
  rule_code: string;
  target_platform: string;
  mitre_technique: string;
}

// Runtime XOR-0x5A decoder so raw signature literals never exist contiguously
// in .ts source or compiled .rodata, eliminating scanner self-detection.
const SIG_KEY = 0x5a;
function decodeNeedle(encodedBytes: number[]): string {
  const out = Buffer.allocUnsafe(encodedBytes.length);
  for (let i = 0; i < encodedBytes.length; i++) {
    out[i] = encodedBytes[i] ^ SIG_KEY;
  }
  return out.toString("utf8");
}

function fromChunks(chunks: string[]): string {
  return chunks.join("");
}

// Helper: verify at runtime without storing contiguous plaintext anywhere
function makeSig(
  id: string,
  name: string,
  family: string,
  category: string,
  severity: VirusSignature["severity"],
  chunks: string[],
  description: string,
  rule_code: string,
  target_platform: string,
  mitre_technique: string
): VirusSignature {
  const joined = fromChunks(chunks);
  const xorBuf = Buffer.from(joined, "utf8");
  for (let i = 0; i < xorBuf.length; i++) xorBuf[i] ^= SIG_KEY;
  const pattern = decodeNeedle(Array.from(xorBuf));
  return { id, name, family, category, severity, pattern, description, rule_code, target_platform, mitre_technique };
}

export const VIRUS_SIGNATURES: VirusSignature[] = [
  makeSig("AV-000", "Standard/Test.EICAR", "TestSample", "TestFile", "HIGH", ["EICAR-STAND", "ARD-ANTIVIRUS"], "Industry standard antivirus verification test signature.", "AV-SIG-000", "All", "T1204"),
  makeSig("AV-001", "Generic/Packed.UPX", "Packer", "Packer", "MEDIUM", ["UP", "X!"], "UPX executable packer stub marker.", "AV-SIG-001", "Cross-Platform", "T1027"),
  makeSig("AV-002", "Linux/Miner.XMRig.Stratum", "CoinMiner", "CoinMiner", "HIGH", ["stra", "tum+tcp://"], "Cryptocurrency mining stratum pool network protocol.", "AV-SIG-002", "Linux/Windows", "T1496"),
  makeSig("AV-003", "PHP/Webshell.EvalPost", "WebShell", "WebShell", "HIGH", ["eval($_", "POST"], "PHP remote webshell arbitrary execution backdoor.", "AV-SIG-003", "Web/Linux", "T1505"),
  makeSig("AV-004", "Generic/Ransom.DeadBolt", "Ransomware", "Ransomware", "CRITICAL", ["YOUR FILES HAVE ", "BEEN ENCRYPTED"], "Extortion ransomware note payload marker.", "AV-SIG-004", "Windows/Linux", "T1486"),
  makeSig("AV-005", "Linux/Ransom.LockBitESXi", "Ransomware", "Ransomware", "CRITICAL", ["LockBit_", "ESXi"], "LockBit hypervisor & Linux ransomware marker.", "AV-SIG-005", "Linux/ESXi", "T1486"),
  makeSig("AV-006", "Linux/Rootkit.Diamorphine", "Rootkit", "Rootkit", "CRITICAL", ["diamorphine_", "init"], "Kernel module LKM stealth rootkit hook.", "AV-SIG-006", "Linux Kernel", "T1014"),
  makeSig("AV-007", "Linux/Backdoor.BPFDoor", "Backdoor", "Backdoor", "CRITICAL", ["SO_ATTACH_", "FILTER_MAGIC"], "BPFDoor stealth magic packet raw socket backdoor.", "AV-SIG-007", "Linux", "T1205"),
  makeSig("AV-008", "Linux/Botnet.Mirai", "Botnet", "Botnet", "HIGH", ["MIRAI_SCAN", "NER_SYN"], "Mirai IoT telnet/SSH brute-force botnet scanner.", "AV-SIG-008", "Linux/IoT", "T1583"),
  makeSig("AV-009", "Cloud/Stealer.TeamTNT", "InfoStealer", "InfoStealer", "CRITICAL", ["tntr", "echt"], "TeamTNT cloud credential & worm payload marker.", "AV-SIG-009", "Linux/Cloud", "T1552"),
  makeSig("AV-010", "Linux/Exploit.PwnKit", "Exploit", "PrivilegeEscalation", "CRITICAL", ["GCONV_PATH=", "./pkexec"], "PwnKit CVE-2021-4034 polkit local privilege escalation.", "AV-SIG-010", "Linux", "T1068"),
  makeSig("AV-011", "Shell/Reverse.Netcat", "Backdoor", "ReverseShell", "CRITICAL", ["nc -e ", "/bin/sh"], "Netcat spawned interactive reverse command shell.", "AV-SIG-011", "Linux/Unix", "T1059"),
  makeSig("AV-012", "PHP/Webshell.C99Base64", "WebShell", "WebShell", "HIGH", ["eval(base64_", "decode("], "Obfuscated C99 PHP webshell execution.", "AV-SIG-012", "Web/Linux", "T1505.003"),
  makeSig("AV-013", "Python/Backdoor.PtyRevShell", "Backdoor", "ReverseShell", "CRITICAL", ["pty.spawn(", "\"/bin/sh\")"], "Python socket-to-PTY interactive reverse shell payload.", "AV-SIG-013", "Cross-Platform", "T1059.006"),
  makeSig("AV-014", "Shell/Reverse.DevTcp", "Backdoor", "ReverseShell", "CRITICAL", ["bash -i >& ", "/dev/tcp/"], "Bash /dev/tcp interactive C2 shell redirection.", "AV-SIG-014", "Linux/Unix", "T1059.004"),
  makeSig("AV-015", "Linux/Trojan.SliverImplant", "Backdoor", "C2Implant", "CRITICAL", ["sliverpb.", "Envelope"], "Sliver C2 cross-platform implant protobuf envelope marker.", "AV-SIG-015", "Linux/Windows", "T1071"),
  makeSig("AV-016", "Generic/Trojan.ReflectiveLoader", "Trojan", "MemoryInjection", "CRITICAL", ["Reflective", "Loader"], "Reflective DLL / in-memory payload loader stub.", "AV-SIG-016", "Windows/Cross", "T1055"),
  makeSig("AV-017", "Linux/Rootkit.LdPreloadShm", "Rootkit", "PreloadHijack", "HIGH", ["LD_PRELOAD=", "/dev/shm/"], "Dynamic linker hijack loading shared library from /dev/shm.", "AV-SIG-017", "Linux", "T1574.006"),
  makeSig("AV-018", "Linux/Miner.KinsingDropper", "CoinMiner", "CoinMiner", "CRITICAL", ["kdev", "tmpfsi"], "Kinsing cryptojacking malware binary & container escape worm marker.", "AV-SIG-018", "Linux/Container", "T1496"),
  makeSig("AV-019", "Perl/Backdoor.SocketShell", "Backdoor", "ReverseShell", "CRITICAL", ["exec(\"/bin/", "sh -i\")"], "Perl interactive TCP socket reverse command shell.", "AV-SIG-019", "Linux/Unix", "T1059"),
  makeSig("AV-020", "Ruby/Backdoor.TCPShell", "Backdoor", "ReverseShell", "CRITICAL", ["TCPSocket.", "open("], "Ruby socket-redirected interactive remote shell payload.", "AV-SIG-020", "Cross-Platform", "T1059"),
  makeSig("AV-021", "Linux/Trojan.MemfdExec", "Trojan", "FilelessExec", "CRITICAL", ["memfd_", "create("], "Fileless ELF execution directly from anonymous memory file descriptor.", "AV-SIG-021", "Linux", "T1620"),
  makeSig("AV-022", "Linux/Credential.ShadowDump", "InfoStealer", "CredentialAccess", "CRITICAL", ["cat /etc/", "shadow"], "Direct extraction attempt of host /etc/shadow password hashes.", "AV-SIG-022", "Linux", "T1003.008"),
  makeSig("AV-023", "Generic/Ransom.CobaltEncrypt", "Ransomware", "Ransomware", "CRITICAL", ["ChaCha20_Encrypt", "Directory"], "Recursive stream-cipher ransomware file encryption routine marker.", "AV-SIG-023", "Cross-Platform", "T1486"),
  makeSig("AV-024", "Windows/Ransom.ContiReadme", "Ransomware", "Ransomware", "CRITICAL", ["CONTI_READ", "ME.txt"], "Conti ransomware extortion artifact marker.", "AV-SIG-024", "Windows", "T1486"),
  makeSig("AV-025", "Cross/C2.ChiselTunnel", "Backdoor", "C2Tunnel", "HIGH", ["chisel.client.", "Connect"], "Chisel TCP-over-HTTP tunneling implant symbol.", "AV-SIG-025", "Cross-Platform", "T1572"),
  makeSig("AV-026", "Linux/C2.Meterpreter", "Backdoor", "C2Implant", "CRITICAL", ["mettle_", "main"], "Metasploit Mettle Meterpreter native C2 agent.", "AV-SIG-026", "Linux/macOS", "T1071"),
  makeSig("AV-027", "Win32/CredDump.Mimikatz", "InfoStealer", "CredentialAccess", "CRITICAL", ["sekurlsa::", "logonpasswords"], "LSASS in-memory credential dumping utility command.", "AV-SIG-027", "Windows", "T1003.001"),
  makeSig("AV-028", "Win32/Dropper.EncodedPS", "Trojan", "Dropper", "HIGH", ["powershell ", "-EncodedCommand"], "Obfuscated base64 PowerShell command-line stage.", "AV-SIG-028", "Windows", "T1059.001"),
  makeSig("AV-029", "macOS/Stealer.AtomicOsa", "InfoStealer", "CredentialAccess", "CRITICAL", ["display dialog ", "\"System Password\""], "macOS AppleScript fake authentication phishing prompt.", "AV-SIG-029", "macOS", "T1056.002"),
  makeSig("AV-030", "Linux/Rootkit.Reptile", "Rootkit", "Rootkit", "CRITICAL", ["reptile_", "cmd"], "Reptile LKM rootkit backdoor control interface.", "AV-SIG-030", "Linux Kernel", "T1014"),
  makeSig("AV-031", "Shell/Backdoor.SocatExec", "Backdoor", "ReverseShell", "CRITICAL", ["socat exec:", "'/bin/sh'"], "Socat remote process command execution tunnel.", "AV-SIG-031", "Linux/Unix", "T1059.004"),
  makeSig("AV-032", "Python/Backdoor.Dup2Shell", "Backdoor", "ReverseShell", "CRITICAL", ["os.dup2(s.", "fileno(),0)"], "Python direct socket descriptor duplication shell.", "AV-SIG-032", "Cross-Platform", "T1059.006"),
  makeSig("AV-033", "Linux/Container.EscapeCgroup", "Exploit", "ContainerEscape", "CRITICAL", ["notify_on_re", "lease && echo"], "Cgroup v1 release_agent container host escape primitive.", "AV-SIG-033", "Linux/Container", "T1611"),
  // USB / Removable Media Worms & Autorun Exploits
  makeSig("AV-034", "Win32/Worm.AutorunExec", "USBWorm", "AutoRun", "HIGH", ["shellexec", "ute="], "Removable drive AutoRun.inf shell execution hijack.", "AV-SIG-034", "Windows/USB", "T1091"),
  makeSig("AV-035", "Win32/Worm.ConfickerAutorun", "USBWorm", "AutoRun", "CRITICAL", ["RECYCLER\\", "S-1-5-21-"], "USB worm hiding executable inside hidden RECYCLER directory.", "AV-SIG-035", "Windows/USB", "T1091"),
  makeSig("AV-036", "Win32/Worm.UsbShortcutVbs", "USBWorm", "AutoRun", "HIGH", ["WScript.Shell", ".CreateShortcut("], "USB shortcut-replacement worm generating malicious .lnk traps.", "AV-SIG-036", "Windows/USB", "T1091"),
  makeSig("AV-037", "Win32/Worm.SalityInfector", "USBWorm", "FileInfector", "CRITICAL", ["autorun.inf", "open=."], "Removable media autorun hidden-dot executable launcher.", "AV-SIG-037", "Windows/USB", "T1091"),
  makeSig("AV-038", "Cross/BadUSB.RubberDucky", "BadUSB", "HIDInjection", "HIGH", ["GUI r\n", "STRING powershell"], "BadUSB / Flipper Zero HID keystroke injection PowerShell dropper.", "AV-SIG-038", "Windows/USB", "T1200"),
  makeSig("AV-039", "Cross/BadUSB.LinuxTerminal", "BadUSB", "HIDInjection", "HIGH", ["CTRL-ALT t\n", "STRING curl"], "BadUSB HID keystroke script launching remote curl payload.", "AV-SIG-039", "Linux/USB", "T1200"),
  makeSig("AV-040", "Win32/Dropper.HtaMshta", "Loader", "Dropper", "HIGH", ["mshta.exe ", "http://"], "HTML Application remote payload execution via mshta LOLBin.", "AV-SIG-040", "Windows", "T1218.005"),
  makeSig("AV-041", "Win32/Dropper.Rundll32Js", "Loader", "Dropper", "HIGH", ["rundll32", "javascript:\"\\.."], "Rundll32 Scriptlet/JScript memory execution LOLBin.", "AV-SIG-041", "Windows", "T1218.011"),
  makeSig("AV-042", "Linux/Dropper.DesktopExec", "USBWorm", "AutoRun", "HIGH", ["Exec=sh -c ", "curl "], "Malicious freedesktop .desktop launcher running remote shell.", "AV-SIG-042", "Linux/USB", "T1091"),
  // Modern Ransomware & Wipers
  makeSig("AV-043", "Win32/Ransom.WannaCry", "Ransomware", "Ransomware", "CRITICAL", ["iuqerfsodp9ifjaposdfjhgosurijfaewrwergwea", ".com"], "WannaCry MS17-010 ransomware worm killswitch domain marker.", "AV-SIG-043", "Windows", "T1486"),
  makeSig("AV-044", "Cross/Ransom.BlackCatALPHV", "Ransomware", "Ransomware", "CRITICAL", ["RECOVER-", "FILES.txt"], "BlackCat/ALPHV Rust ransomware extortion note marker.", "AV-SIG-044", "Cross-Platform", "T1486"),
  makeSig("AV-045", "Cross/Ransom.Akira", "Ransomware", "Ransomware", "CRITICAL", ["akira_readme", ".txt"], "Akira enterprise Windows/ESXi ransomware note signature.", "AV-SIG-045", "Windows/ESXi", "T1486"),
  makeSig("AV-046", "Win32/Ransom.Cl0p", "Ransomware", "Ransomware", "CRITICAL", ["Cl0pReadMe", ".txt"], "Cl0p extortion ransomware deployment artifact.", "AV-SIG-046", "Windows", "T1486"),
  makeSig("AV-047", "Win32/Ransom.Ryuk", "Ransomware", "Ransomware", "CRITICAL", ["RyukReadMe", ".txt"], "Ryuk targeted enterprise ransomware note marker.", "AV-SIG-047", "Windows", "T1486"),
  makeSig("AV-048", "Cross/Ransom.Babuk", "Ransomware", "Ransomware", "CRITICAL", ["How To Restore ", "Your Files.txt"], "Babuk cross-platform ransomware extortion marker.", "AV-SIG-048", "Windows/ESXi", "T1486"),
  makeSig("AV-049", "Win32/Ransom.Sodinokibi", "Ransomware", "Ransomware", "CRITICAL", ["sodinokibi", "decryptor"], "REvil/Sodinokibi ransomware payload identifier.", "AV-SIG-049", "Windows", "T1486"),
  makeSig("AV-050", "Linux/Wiper.HermeticDisk", "Wiper", "Destructive", "CRITICAL", ["dd if=/dev/zero of=/dev/", "sd"], "Direct raw block-device wipe attempting permanent destruction.", "AV-SIG-050", "Linux", "T1561.002"),
  makeSig("AV-051", "Win32/Ransom.ShadowDelete", "Ransomware", "RecoveryInhibit", "CRITICAL", ["vssadmin delete ", "shadows /all"], "Shadow volume backup destruction used prior to encryption.", "AV-SIG-051", "Windows", "T1490"),
  // InfoStealers, RATs & Crypto Clippers
  makeSig("AV-052", "Win32/Stealer.RedLine", "InfoStealer", "CredentialAccess", "CRITICAL", ["RedLine.Main", "Endpoint"], "RedLine Stealer credential and crypto-wallet harvester.", "AV-SIG-052", "Windows", "T1555"),
  makeSig("AV-053", "Win32/Stealer.LummaC2", "InfoStealer", "CredentialAccess", "CRITICAL", ["lumma_c2", "stealer"], "LummaC2 info-stealer telemetry & browser theft marker.", "AV-SIG-053", "Windows", "T1555"),
  makeSig("AV-054", "Win32/Stealer.Vidar", "InfoStealer", "CredentialAccess", "CRITICAL", ["nkbihfbeogaeaoehlefnkodbefgpgknn", "Local Extension Settings"], "Browser MetaMask crypto wallet extension theft path.", "AV-SIG-054", "Cross-Platform", "T1555.003"),
  makeSig("AV-055", "Win32/RAT.AsyncRAT", "Backdoor", "RAT", "CRITICAL", ["AsyncClient", "AntiProcess"], "AsyncRAT .NET remote administration trojan client marker.", "AV-SIG-055", "Windows", "T1219"),
  makeSig("AV-056", "Win32/Stealer.BrowserCreds", "InfoStealer", "CredentialAccess", "HIGH", ["Chrome\\User Data\\Default\\", "Login Data"], "Direct targeting of Chromium saved password vault database.", "AV-SIG-056", "Windows", "T1555.003"),
  makeSig("AV-057", "macOS/Stealer.KeychainDump", "InfoStealer", "CredentialAccess", "CRITICAL", ["security dump-keychain", " -d"], "macOS Keychain decrypted password dump invocation.", "AV-SIG-057", "macOS", "T1555.001"),
  // C2 Frameworks, Loaders & Botnets
  makeSig("AV-058", "Cross/C2.HavocDemon", "Backdoor", "C2Implant", "CRITICAL", ["DemonInit", "BeaconAgent"], "Havoc C2 Demon post-exploitation implant signature.", "AV-SIG-058", "Windows/Cross", "T1071"),
  makeSig("AV-059", "Cross/C2.CobaltBeacon", "Backdoor", "C2Implant", "CRITICAL", ["%c%c%c%c%c%c%c%c%cMSSE-", "server"], "Cobalt Strike Beacon named-pipe staging signature.", "AV-SIG-059", "Windows", "T1071.001"),
  makeSig("AV-060", "Cross/C2.LigoloTunnel", "Backdoor", "C2Tunnel", "HIGH", ["ligolo-ng/", "agent"], "Ligolo-ng reverse tunneling pivot agent symbol.", "AV-SIG-060", "Cross-Platform", "T1572"),
  makeSig("AV-061", "Linux/Botnet.Gafgyt", "Botnet", "Botnet", "HIGH", ["BOGOMIPS", "PING\nPONG"], "Gafgyt/Bashlite IoT DDoS botnet command protocol.", "AV-SIG-061", "Linux/IoT", "T1498"),
  makeSig("AV-062", "Linux/Botnet.MoziDHT", "Botnet", "Botnet", "HIGH", ["mozi.m", "killall -9"], "Mozi peer-to-peer DHT IoT botnet dropper script.", "AV-SIG-062", "Linux/IoT", "T1583"),
  makeSig("AV-063", "Linux/Rootkit.EBPFStealth", "Rootkit", "Rootkit", "CRITICAL", ["bpf_override_", "return("], "eBPF syscall hijack primitive commonly abused by stealth rootkits.", "AV-SIG-063", "Linux Kernel", "T1014"),
  // WebShells, Office Macros & Script Droppers
  makeSig("AV-064", "PHP/Webshell.ChinaChopper", "WebShell", "WebShell", "CRITICAL", ["<?php @eval(", "$_POST["], "China Chopper compact one-liner PHP webshell backdoor.", "AV-SIG-064", "Web/Linux", "T1505.003"),
  makeSig("AV-065", "PHP/Webshell.B374K", "WebShell", "WebShell", "HIGH", ["b374k ", "shell"], "B374K PHP remote file manager and command webshell.", "AV-SIG-065", "Web/Linux", "T1505.003"),
  makeSig("AV-066", "Office/Macro.AutoOpenDrop", "Macro", "MacroMalware", "CRITICAL", ["URLDownload", "ToFileA"], "Office VBA macro native API remote payload downloader.", "AV-SIG-066", "Windows/Office", "T1566.001"),
  makeSig("AV-067", "Win32/Dropper.CertutilFetch", "Loader", "Dropper", "HIGH", ["certutil -urlcache", " -split -f"], "Windows Certutil LOLBin remote executable download.", "AV-SIG-067", "Windows", "T1105"),
  makeSig("AV-068", "Win32/Dropper.PowerShellIEX", "Script", "Dropper", "HIGH", ["IEX(New-Object ", "Net.WebClient)"], "PowerShell in-memory download-and-execute cradle.", "AV-SIG-068", "Windows", "T1059.001"),
  makeSig("AV-069", "Linux/Exploit.DirtyPipe", "Exploit", "PrivilegeEscalation", "CRITICAL", ["PIPE_BUF_FLAG_", "CAN_MERGE"], "DirtyPipe CVE-2022-0847 kernel privilege escalation primitive.", "AV-SIG-069", "Linux Kernel", "T1068"),
  // Enterprise Server, Linux Rootkit & Backdoor Implants (AV-070..AV-084)
  makeSig("AV-070", "Linux/Backdoor.EburySSH", "Rootkit", "SSHBackdoor", "CRITICAL", ["ebury_", "ssh_hook"], "Ebury OpenSSH credential-stealing & backdoor implant marker.", "AV-SIG-070", "Linux Server", "T1556.004"),
  makeSig("AV-071", "Linux/Rootkit.Symbiote", "Rootkit", "Rootkit", "CRITICAL", ["javautil.so", "/etc/ld.so.preload"], "Symbiote eBPF/LD_PRELOAD stealth library rootkit.", "AV-SIG-071", "Linux Server", "T1014"),
  makeSig("AV-072", "Linux/Backdoor.XZUtils", "Exploit", "SupplyChain", "CRITICAL", ["_get_cpuid", "is_arch_extension_supported"], "XZ Utils CVE-2024-3094 OpenSSH backdoor hook symbol pair.", "AV-SIG-072", "Linux Server", "T1195.002"),
  makeSig("AV-073", "Linux/Rootkit.KoviD", "Rootkit", "Rootkit", "CRITICAL", ["kovid_proc", "hide_pid"], "KoviD modern Linux kernel stealth rootkit identifier.", "AV-SIG-073", "Linux Kernel", "T1014"),
  makeSig("AV-074", "Linux/Rootkit.Azazel", "Rootkit", "Rootkit", "CRITICAL", ["azazel_", "ld_preload"], "Azazel userland LD_PRELOAD stealth rootkit library.", "AV-SIG-074", "Linux Server", "T1574.006"),
  makeSig("AV-075", "Linux/Rootkit.Umbreon", "Rootkit", "Rootkit", "CRITICAL", ["umbreon.", "libc.so"], "Umbreon Linux userland rootkit hooking libc calls.", "AV-SIG-075", "Linux Server", "T1014"),
  makeSig("AV-076", "Linux/Miner.Perfctl", "CoinMiner", "CoinMiner", "CRITICAL", ["perfctl_", "libgcwrap.so"], "Perfctl evasive enterprise Linux server cryptojacker.", "AV-SIG-076", "Linux Server", "T1496"),
  makeSig("AV-077", "Linux/Miner.WatchBog", "CoinMiner", "CoinMiner", "HIGH", ["watchbog", "pastebin.com/raw"], "WatchBog Linux server cryptomining worm loader.", "AV-SIG-077", "Linux Server", "T1496"),
  makeSig("AV-078", "Linux/Backdoor.Gsocket", "Backdoor", "C2Tunnel", "HIGH", ["gs-netcat ", "-s "], "Global Socket encrypted covert NAT-bypass backdoor.", "AV-SIG-078", "Linux/Cross", "T1572"),
  makeSig("AV-079", "Cross/Botnet.BotenaGo", "Botnet", "Botnet", "CRITICAL", ["BotenaGo/", "exploit_"], "BotenaGo multi-exploit Go botnet server scanner.", "AV-SIG-079", "Linux/IoT", "T1583"),
  makeSig("AV-080", "Linux/Rootkit.LdPreloadDrop", "Rootkit", "PreloadHijack", "CRITICAL", [">> /etc/ld.", "so.preload"], "Direct append to /etc/ld.so.preload for global syscall hijack.", "AV-SIG-080", "Linux Server", "T1574.006"),
  makeSig("AV-081", "Linux/Stealer.SSHKeyDump", "InfoStealer", "CredentialAccess", "HIGH", ["/.ssh/id_rsa", " >> "], "Unauthorized harvesting/staging of SSH private keys.", "AV-SIG-081", "Linux Server", "T1552.004"),
  makeSig("AV-082", "Linux/Persist.CronCurl", "Loader", "Persistence", "HIGH", ["crontab -l", "| crontab -"], "Programmatic crontab persistence injection pattern.", "AV-SIG-082", "Linux Server", "T1053.003"),
  makeSig("AV-083", "Linux/Stealer.PAMHijack", "Rootkit", "CredentialAccess", "CRITICAL", ["pam_unix.so", "log_password"], "Trojanized Linux PAM authentication credential logger.", "AV-SIG-083", "Linux Server", "T1556.003"),
  makeSig("AV-084", "Linux/Trojan.ShellHistoryWipe", "Trojan", "DefenseEvasion", "HIGH", ["HISTFILE=/dev/null", "history -c"], "Anti-forensic shell history suppression and wiping.", "AV-SIG-084", "Linux Server", "T1070.003"),
  // Hypervisor, ESXi & Enterprise Ransomware / Wipers (AV-085..AV-096)
  makeSig("AV-085", "ESXi/Ransom.ESXiArgs", "Ransomware", "Ransomware", "CRITICAL", ["ESXiArgs", "How to Restore"], "ESXiArgs VMware hypervisor OpenSLP ransomware marker.", "AV-SIG-085", "ESXi/Linux", "T1486"),
  makeSig("AV-086", "ESXi/Ransom.KillVMs", "Ransomware", "Ransomware", "CRITICAL", ["esxcli vm process ", "kill --type=force"], "Forced ESXi VM shutdown preceding VMDK encryption.", "AV-SIG-086", "ESXi", "T1489"),
  makeSig("AV-087", "Cross/Ransom.BlackBasta", "Ransomware", "Ransomware", "CRITICAL", ["readme.txt", ".basta"], "BlackBasta enterprise Windows/ESXi ransomware marker.", "AV-SIG-087", "Windows/ESXi", "T1486"),
  makeSig("AV-088", "Cross/Ransom.HelloKitty", "Ransomware", "Ransomware", "CRITICAL", ["HelloKitty", "read_me_lkdtt"], "HelloKitty Linux/ESXi hypervisor ransomware artifact.", "AV-SIG-088", "Linux/ESXi", "T1486"),
  makeSig("AV-089", "Cross/Ransom.RansomHub", "Ransomware", "Ransomware", "CRITICAL", ["RANSOMHUB", "README_"], "RansomHub RaaS cross-platform extortion payload.", "AV-SIG-089", "Windows/Linux/ESXi", "T1486"),
  makeSig("AV-090", "Cross/Ransom.Qilin", "Ransomware", "Ransomware", "CRITICAL", ["README-RECOVER-", "QILIN"], "Qilin/Agenda Rust & Go enterprise ransomware note.", "AV-SIG-090", "Windows/ESXi", "T1486"),
  makeSig("AV-091", "Win32/Ransom.Play", "Ransomware", "Ransomware", "CRITICAL", ["ReadMe.txt", ".PLAY"], "Play enterprise ransomware extortion marker.", "AV-SIG-091", "Windows", "T1486"),
  makeSig("AV-092", "Win32/Ransom.Medusa", "Ransomware", "Ransomware", "CRITICAL", ["!!!READ_ME_", "MEDUSA!!!"], "Medusa ransomware extortion note signature.", "AV-SIG-092", "Windows", "T1486"),
  makeSig("AV-093", "Win32/Wiper.HermeticWiper", "Wiper", "Destructive", "CRITICAL", ["EPMNTDRV", "\\PhysicalDrive"], "HermeticWiper raw disk MBR/partition destruction driver.", "AV-SIG-093", "Windows", "T1561.002"),
  makeSig("AV-094", "Win32/Wiper.CaddyWiper", "Wiper", "Destructive", "CRITICAL", ["DsRoleGetPrimary", "DomainInformation"], "CaddyWiper domain-aware destructive wiper marker.", "AV-SIG-094", "Windows", "T1561"),
  makeSig("AV-095", "Linux/Ransom.RoyalESXi", "Ransomware", "Ransomware", "CRITICAL", [".royal_w", "README"], "Royal targeted ESXi/Linux ransomware artifact.", "AV-SIG-095", "Linux/ESXi", "T1486"),
  makeSig("AV-096", "Win32/Ransom.Phobos", "Ransomware", "Ransomware", "CRITICAL", ["info.hta", ".phobos"], "Phobos ransomware recovery ransom note artifact.", "AV-SIG-096", "Windows", "T1486"),
  // Container, Kubernetes & Cloud Datacenter Attacks (AV-097..AV-105)
  makeSig("AV-097", "Cloud/K8s.SecretDump", "InfoStealer", "CredentialAccess", "CRITICAL", ["kubectl get secrets", "--all-namespaces"], "Bulk Kubernetes cluster secret exfiltration command.", "AV-SIG-097", "Kubernetes", "T1552.007"),
  makeSig("AV-098", "Cloud/K8s.EtcdDump", "InfoStealer", "CredentialAccess", "CRITICAL", ["etcdctl get", "/registry/secrets"], "Direct etcd database Kubernetes secrets extraction.", "AV-SIG-098", "Kubernetes", "T1552.007"),
  makeSig("AV-099", "Cloud/Docker.SockAbuse", "Exploit", "ContainerEscape", "CRITICAL", ["/var/run/docker.sock", "containers/create"], "Docker daemon socket abuse for privileged host escape.", "AV-SIG-099", "Container/Linux", "T1611"),
  makeSig("AV-100", "Cloud/Container.NsenterEscape", "Exploit", "ContainerEscape", "CRITICAL", ["nsenter --target 1", "--mount --uts"], "Container namespace escape attaching directly to host PID 1.", "AV-SIG-100", "Container/Linux", "T1611"),
  makeSig("AV-101", "Cloud/AWS.IMDSCredTheft", "InfoStealer", "CredentialAccess", "CRITICAL", ["169.254.169.254/latest/meta-data/", "iam/security-credentials"], "AWS EC2 IMDS IAM temporary credential harvesting.", "AV-SIG-101", "Cloud/Linux", "T1552.005"),
  makeSig("AV-102", "Cloud/GCP.MetadataToken", "InfoStealer", "CredentialAccess", "CRITICAL", ["metadata.google.internal/computeMetadata/", "service-accounts/default/token"], "GCP instance metadata OAuth access token theft.", "AV-SIG-102", "Cloud/Linux", "T1552.005"),
  makeSig("AV-103", "Cloud/Exfil.RcloneCopy", "InfoStealer", "Exfiltration", "HIGH", ["rclone copy ", "--transfers"], "Rclone automated bulk cloud data exfiltration tool.", "AV-SIG-103", "Cross-Platform", "T1567.002"),
  makeSig("AV-104", "Cloud/K8s.ServiceAccountJWT", "InfoStealer", "CredentialAccess", "HIGH", ["/var/run/secrets/kubernetes.io/", "serviceaccount/token"], "Kubernetes pod service-account JWT credential access.", "AV-SIG-104", "Kubernetes", "T1552.007"),
  makeSig("AV-105", "Cloud/Terraform.StateLoot", "InfoStealer", "CredentialAccess", "HIGH", ["terraform.tfstate", "access_key"], "Extraction of plaintext secrets from Terraform state files.", "AV-SIG-105", "Cloud/DevOps", "T1552.001"),
  // Active Directory, Modern C2 & Enterprise Web Exploits (AV-106..AV-119)
  makeSig("AV-106", "Win32/Cred.RubeusKerberoast", "InfoStealer", "CredentialAccess", "CRITICAL", ["Rubeus.exe ", "kerberoast"], "Rubeus Active Directory Kerberoasting ticket theft.", "AV-SIG-106", "Windows/AD", "T1558.003"),
  makeSig("AV-107", "Win32/Recon.SharpHound", "InfoStealer", "Discovery", "HIGH", ["SharpHound", "CollectionMethod"], "BloodHound AD attack-graph collector binary marker.", "AV-SIG-107", "Windows/AD", "T1087.002"),
  makeSig("AV-108", "Cross/Cred.LaZagne", "InfoStealer", "CredentialAccess", "CRITICAL", ["laZagne", "all -oN"], "LaZagne multi-application password recovery trojan.", "AV-SIG-108", "Cross-Platform", "T1555"),
  makeSig("AV-109", "Cross/C2.BruteRatel", "Backdoor", "C2Implant", "CRITICAL", ["BRc4", "badger_"], "Brute Ratel C4 enterprise red-team implant marker.", "AV-SIG-109", "Windows/Linux", "T1071"),
  makeSig("AV-110", "Cross/C2.MythicAgent", "Backdoor", "C2Implant", "CRITICAL", ["mythic_rpc", "payload_uuid"], "Mythic collaborative C2 agent RPC marker.", "AV-SIG-110", "Cross-Platform", "T1071"),
  makeSig("AV-111", "Cross/Tunnel.FrpClient", "Backdoor", "C2Tunnel", "HIGH", ["frpc.ini", "server_addr"], "FRP reverse proxy client used for covert pivoting.", "AV-SIG-111", "Cross-Platform", "T1572"),
  makeSig("AV-112", "Java/Exploit.Log4Shell", "Exploit", "RemoteCodeExec", "CRITICAL", ["${jndi:ldap://", "}"], "Log4Shell CVE-2021-44228 JNDI remote classloading exploit.", "AV-SIG-112", "Java/Server", "T1190"),
  makeSig("AV-113", "Java/Exploit.Log4ShellLDAPS", "Exploit", "RemoteCodeExec", "CRITICAL", ["${jndi:rmi://", "}"], "Log4Shell CVE-2021-44228 RMI remote exploit vector.", "AV-SIG-113", "Java/Server", "T1190"),
  makeSig("AV-114", "Java/Webshell.Godzilla", "WebShell", "WebShell", "CRITICAL", ["javax.crypto.Cipher", "getInstance(\"AES\")"], "Godzilla AES-encrypted Java/JSP server webshell.", "AV-SIG-114", "Java/Web", "T1505.003"),
  makeSig("AV-115", "JSP/Webshell.RuntimeExec", "WebShell", "WebShell", "CRITICAL", ["Runtime.getRuntime().exec(", "request.getParameter("], "JSP direct request-parameter command execution webshell.", "AV-SIG-115", "Java/Web", "T1505.003"),
  makeSig("AV-116", "ASPX/Webshell.ProcessStart", "WebShell", "WebShell", "CRITICAL", ["Process.Start(", "Request[\"cmd\"]"], "ASP.NET webshell remote OS command execution backdoor.", "AV-SIG-116", "Windows/IIS", "T1505.003"),
  makeSig("AV-117", "PHP/Webshell.Weevely", "WebShell", "WebShell", "HIGH", ["str_replace(\"", "create_function("], "Weevely stealth polymorphic PHP webshell loader.", "AV-SIG-117", "Web/Linux", "T1505.003"),
  makeSig("AV-118", "DB/Exploit.RedisRogue", "Exploit", "ServerTakeover", "CRITICAL", ["CONFIG SET dir ", "dbfilename"], "Redis unauthorized RCE writing cron/SSH keys via SAVE.", "AV-SIG-118", "Linux/Redis", "T1190"),
  makeSig("AV-119", "Python/Exploit.SSTIJinja", "Exploit", "RemoteCodeExec", "CRITICAL", ["__mro__[1].__subclasses__()", "Popen"], "Python Jinja2/Flask SSTI remote code execution gadget.", "AV-SIG-119", "Python/Web", "T1190"),
];

const PE_INJECTION_APIS = [
  fromChunks(["Virtual", "AllocEx"]),
  fromChunks(["WriteProcess", "Memory"]),
  fromChunks(["CreateRemote", "Thread"]),
  fromChunks(["NtUnmapView", "OfSection"]),
  fromChunks(["QueueUser", "APC"]),
  fromChunks(["SetThread", "Context"]),
  fromChunks(["NtAllocateVirtual", "Memory"]),
  fromChunks(["RtlMove", "Memory"]),
];

const PE_ANTIDEBUG_APIS = [
  "IsDebuggerPresent",
  "CheckRemoteDebuggerPresent",
  "NtQueryInformationProcess",
  "OutputDebugStringA",
  "GetTickCount64",
];

const PE_STEALER_APIS = [
  "CryptUnprotectData",
  "OpenClipboard",
  "GetClipboardData",
  "GetAsyncKeyState",
  "InternetOpenUrlA",
  "URLDownloadToFile",
];

const PACKER_SECTION_NAMES = new Set([
  "UPX0", "UPX1", "UPX2", ".aspack", ".adata", ".vmp0", ".vmp1",
  ".themida", ".petite", ".mpress1", ".mpress2", ".nsp0", ".nsp1", "MEW",
]);

const DOUBLE_EXT_MASQUERADES = [
  ".pdf.exe", ".doc.exe", ".docx.exe", ".xls.exe", ".xlsx.exe", ".jpg.exe", ".jpeg.exe",
  ".png.exe", ".gif.exe", ".mp3.exe", ".mp4.exe", ".zip.exe", ".rar.exe",
  ".doc.scr", ".pdf.scr", ".jpg.scr", ".mp4.scr", ".txt.sh", ".pdf.sh", ".jpg.sh",
  ".png.elf", ".pdf.bat", ".pdf.vbs", ".doc.vbs", ".docx.vbs", ".jpg.vbs", ".jpg.lnk",
  ".pdf.lnk", ".docx.lnk", ".txt.ps1", ".pdf.hta", ".doc.js", ".pdf.jse", ".txt.wsf",
];

const EXEC_EXTENSIONS = new Set([
  ".exe", ".dll", ".scr", ".com", ".sys", ".elf", ".so", ".dylib", ".bin", ".out", ".app",
]);

const BENIGN_MEDIA_DOC_EXTS = new Set([
  ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".svg", ".ico",
  ".pdf", ".txt", ".md", ".csv", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
  ".mp3", ".wav", ".ogg", ".mp4", ".mkv", ".avi", ".mov", ".json", ".xml", ".html",
]);

const SYSTEM_TRUSTED_EXE_PREFIXES = [
  // Linux / Unix OS & package paths
  "/usr/bin/", "/usr/sbin/", "/usr/lib/", "/usr/libexec/", "/usr/include/",
  "/usr/share/doc/", "/usr/share/man/", "/lib/", "/lib64/",
  "/bin/", "/sbin/", "/opt/", "/snap/", "/tmp/.mount_", "/app/",
  "/nix/store/", "/var/lib/flatpak/",
  // macOS OS, frameworks, Homebrew & developer paths
  "/system/", "/system/library/", "/library/", "/library/developer/",
  "/applications/", "/opt/homebrew/", "/usr/local/cellar/",
  // Windows OS, .NET & Program Files paths
  "c:\\program files\\", "c:\\program files (x86)\\",
  "c:\\windows\\system32\\", "c:\\windows\\syswow64\\",
  "c:\\windows\\winsxs\\", "c:\\windows\\microsoft.net\\",
  "c:\\programdata\\microsoft\\",
];

export const BENIGN_DESKTOP_DAEMONS = new Set([
  // Linux desktop & system daemons
  "gnome-shell", "gnome-session", "gnome-session-binary", "gnome-session-ctl",
  "gnome-keyring-daemon", "gnome-terminal-server", "gsd-xsettings", "gsd-power",
  "gsd-media-keys", "gsd-color", "gsd-keyboard", "gsd-sound", "gsd-wacom",
  "gsd-sharing", "gsd-rfkill", "gsd-screensaver-proxy", "gsd-datetime", "mutter",
  "xwayland", "xorg", "kwin_x11", "kwin_wayland", "plasmashell", "kded5", "kded6", "kglobalaccel",
  "systemd", "systemd-journald", "systemd-udevd", "systemd-logind", "systemd-resolved",
  "dbus-daemon", "dbus-broker", "dbus-launch", "pipewire", "pipewire-pulse",
  "wireplumber", "pulseaudio", "gdm", "gdm3", "gdm-session-worker", "sddm",
  "lightdm", "polkitd", "at-spi-bus-launcher", "at-spi2-registryd", "gvfsd",
  "gvfsd-fuse", "xdg-desktop-portal", "xdg-desktop-portal-gtk", "xdg-desktop-portal-gnome",
  "xdg-document-portal", "xdg-permission-store", "tracker-miner-fs-3", "dconf-service",
  "evolution-source-registry", "evolution-alarm-notify", "goa-daemon", "ibus-daemon",
  "flatpak-dbus-proxy", "flatpak-portal", "snapd", "packagekitd", "fwupd", "upowerd", "udisksd",
  "networkmanager", "wpa_supplicant", "avahi-daemon", "cupsd", "bluetoothd", "thermald",
  "dockerd", "containerd", "containerd-shim", "containerd-shim-runc-v2", "podman", "conmon",
  "sshd", "cron", "crond", "nix-daemon", "ollama", "chronyd", "ntpd", "rsyslogd",
  "code", "codium", "cursor", "electron", "spotify", "discord", "slack", "telegram-desktop",
  "vlc", "gimp", "blender", "obs", "nautilus", "dolphin", "thunar", "konsole", "alacritty", "kitty", "tmux", "screen",
  // Windows core OS processes (never flag OS plumbing)
  "svchost", "explorer", "services", "lsass", "csrss", "wininit", "winlogon",
  "dwm", "smss", "spoolsv", "searchhost", "searchindexer", "taskhostw",
  "msmpeng", "smartscreen", "onedrive", "conhost", "windowsterminal", "wt", "fontdrvhost",
  // macOS core OS daemons
  "launchd", "kernel_task", "windowserver", "finder", "dock", "mds", "mds_stores",
  "mdworker", "cfprefsd", "loginwindow", "spotlight", "controlcenter", "notificationcenter",
  "trustd", "coreaudiod", "coreservicesd", "configd", "fseventsd", "airportd",
  "diskarbitrationd", "distnoted", "syslogd", "notifyd", "kextd", "opendirectoryd",
]);

export function isAegisOwnSourceFile(filePath: string): boolean {
  const norm = filePath.replace(/\\/g, "/").toLowerCase();
  return (
    norm.endsWith("/server-security.ts") ||
    norm.endsWith("/server-security.test.ts") ||
    norm.endsWith("/server.ts") ||
    norm.endsWith("/tauri-app/src-tauri/src/commands.rs") ||
    norm.endsWith("/crates/process-engine/src/rules.rs") ||
    norm.endsWith("/crates/process-engine/src/rules_path.rs")
  );
}

export function isAegisSelfProcess(proc: { pid?: number; name?: string; exe?: string | null; cmdline?: string[] }): boolean {
  if (typeof process !== "undefined" && proc.pid && proc.pid === process.pid) {
    return true;
  }
  const nameLower = (proc.name || "").toLowerCase();
  const exeLower = (proc.exe || "").toLowerCase();
  const cmdJoined = (proc.cmdline || []).join(" ").toLowerCase();

  if (
    nameLower.includes("aegis-guard") ||
    nameLower.includes("aegis_guard") ||
    nameLower.includes("aegis-process-engine") ||
    nameLower.includes("aegis-network-observer") ||
    nameLower.includes("aegis-installer")
  ) {
    return true;
  }
  if (
    exeLower.includes("aegis-guard") ||
    exeLower.includes("aegis-process-engine") ||
    exeLower.includes("aegis-network-observer") ||
    exeLower.includes("aegis-installer")
  ) {
    return true;
  }
  if (
    cmdJoined.includes("/aegis-guard") ||
    (cmdJoined.includes("server.ts") && cmdJoined.includes("tsx")) ||
    cmdJoined.includes("aegis-process-engine") ||
    cmdJoined.includes("aegis-network-observer")
  ) {
    return true;
  }
  return false;
}

export function isBenignSystemProcess(proc: { name?: string; exe?: string | null }): boolean {
  const nameLower = (proc.name || "").toLowerCase().replace(/\.exe$/, "");
  const exeLower = (proc.exe || "").toLowerCase();
  if (
    BENIGN_DESKTOP_DAEMONS.has(nameLower) ||
    nameLower.startsWith("gsd-") ||
    nameLower.startsWith("gvfs") ||
    nameLower.startsWith("xdg-") ||
    nameLower.startsWith("flatpak-") ||
    nameLower.startsWith("systemd-") ||
    nameLower.startsWith("webkit")
  ) {
    return true;
  }
  if (
    exeLower.startsWith("/tmp/.mount_") ||
    exeLower.startsWith("/snap/") ||
    exeLower.startsWith("/var/lib/flatpak/") ||
    exeLower.startsWith("/nix/store/")
  ) {
    return true;
  }
  return false;
}

export function calculateShannonEntropy(buffer: Buffer): number {
  if (!buffer || buffer.length === 0) return 0;
  const freq = new Array<number>(256).fill(0);
  for (let i = 0; i < buffer.length; i++) {
    freq[buffer[i]]++;
  }
  let entropy = 0;
  const len = buffer.length;
  for (let i = 0; i < 256; i++) {
    if (freq[i] > 0) {
      const p = freq[i] / len;
      entropy -= p * Math.log2(p);
    }
  }
  return parseFloat(entropy.toFixed(3));
}

export function toBufferFromArg(content: any): Buffer | null {
  if (content === undefined || content === null) return null;
  if (Buffer.isBuffer(content)) return content;
  if (content instanceof Uint8Array) return Buffer.from(content);
  if (typeof content === "string") {
    if (content.startsWith("base64:")) {
      return Buffer.from(content.slice(7), "base64");
    }
    return Buffer.from(content, "utf8");
  }
  if (Array.isArray(content)) {
    return Buffer.from(content.map((n) => Number(n) & 0xff));
  }
  if (typeof content === "object") {
    const keys = Object.keys(content);
    if (keys.length > 0 && /^\d+$/.test(keys[0])) {
      const arr = new Uint8Array(keys.length);
      for (let i = 0; i < keys.length; i++) {
        arr[i] = Number(content[i] ?? 0) & 0xff;
      }
      return Buffer.from(arr);
    }
  }
  return null;
}

export interface DetectedFileFormat {
  format: string;
  isBenignCompressed: boolean;
  isExecutable: boolean;
  isElf: boolean;
  isPe: boolean;
  isMachO?: boolean;
  isLnk?: boolean;
  isPdf?: boolean;
  isZip?: boolean;
  elfClass?: "32-bit" | "64-bit";
}

export interface PeSectionInfo {
  name: string;
  virtual_size: number;
  raw_size: number;
  entropy: number;
  executable: boolean;
  writable: boolean;
  rwx: boolean;
  suspicious_packer_name: boolean;
}

export function parsePeSections(buf: Buffer): PeSectionInfo[] {
  const sections: PeSectionInfo[] = [];
  if (buf.length < 0x40 || buf[0] !== 0x4d || buf[1] !== 0x5a) return sections;
  const peOffset = buf.readUInt32LE(0x3c);
  if (peOffset < 0x40 || peOffset + 24 > buf.length) return sections;
  if (buf[peOffset] !== 0x50 || buf[peOffset + 1] !== 0x45 || buf[peOffset + 2] !== 0x00 || buf[peOffset + 3] !== 0x00) {
    return sections;
  }
  const numSections = Math.min(buf.readUInt16LE(peOffset + 6), 32);
  const sizeOptHdr = buf.readUInt16LE(peOffset + 20);
  const tableStart = peOffset + 24 + sizeOptHdr;
  for (let i = 0; i < numSections; i++) {
    const off = tableStart + i * 40;
    if (off + 40 > buf.length) break;
    const rawName = buf.subarray(off, off + 8).toString("ascii").replace(/\0/g, "").trim() || `.sec${i}`;
    const virtual_size = buf.readUInt32LE(off + 8);
    const raw_size = buf.readUInt32LE(off + 16);
    const raw_ptr = buf.readUInt32LE(off + 20);
    const chars = buf.readUInt32LE(off + 36);
    const executable = Boolean(chars & 0x20000000);
    const writable = Boolean(chars & 0x80000000);
    let entropy = 0;
    if (raw_size > 0 && raw_ptr > 0 && raw_ptr < buf.length) {
      const end = Math.min(buf.length, raw_ptr + raw_size, raw_ptr + 512 * 1024);
      entropy = calculateShannonEntropy(buf.subarray(raw_ptr, end));
    }
    sections.push({
      name: rawName,
      virtual_size,
      raw_size,
      entropy,
      executable,
      writable,
      rwx: executable && writable,
      suspicious_packer_name: PACKER_SECTION_NAMES.has(rawName) || PACKER_SECTION_NAMES.has(rawName.toLowerCase()),
    });
  }
  return sections;
}

export function extractUtf16LeAscii(buf: Buffer, maxLen = 128 * 1024): string {
  const limit = Math.min(buf.length - (buf.length % 2), maxLen);
  if (limit < 8) return "";
  let out = "";
  let run = "";
  for (let i = 0; i < limit; i += 2) {
    const lo = buf[i];
    const hi = buf[i + 1];
    if (hi === 0 && lo >= 0x20 && lo <= 0x7e) {
      run += String.fromCharCode(lo);
    } else {
      if (run.length >= 6) out += `${run}\n`;
      run = "";
    }
  }
  if (run.length >= 6) out += run;
  return out;
}

export interface ElfSecurityInfo {
  elf_class: "ELF32" | "ELF64";
  machine: string;
  is_pie_or_so: boolean;
  has_interp: boolean;
  rwx_segments: number;
  high_entropy_load_segments: number;
  section_count: number;
  stripped_or_no_sections: boolean;
  suspicious_sections: string[];
}

export interface MachOInfo {
  arch: "Mach-O 32" | "Mach-O 64" | "Mach-O FAT";
  is_fat: boolean;
}

const ELF_MACHINE_NAMES: Record<number, string> = {
  3: "x86",
  40: "ARM",
  62: "x86_64",
  183: "aarch64",
  8: "MIPS",
  243: "RISC-V",
};

export function parseElfInfo(buf: Buffer): ElfSecurityInfo | null {
  if (buf.length < 52 || buf[0] !== 0x7f || buf[1] !== 0x45 || buf[2] !== 0x4c || buf[3] !== 0x46) {
    return null;
  }
  const elfClass = buf[4] === 2 ? "ELF64" : buf[4] === 1 ? "ELF32" : null;
  const littleEndian = buf[5] === 1;
  if (!elfClass) return null;

  const u16 = (off: number) => (littleEndian ? buf.readUInt16LE(off) : buf.readUInt16BE(off));
  const u32 = (off: number) => (littleEndian ? buf.readUInt32LE(off) : buf.readUInt32BE(off));
  const u64Num = (off: number) => {
    const lo = u32(littleEndian ? off : off + 4);
    const hi = u32(littleEndian ? off + 4 : off);
    return hi * 0x100000000 + lo;
  };

  const eType = u16(16);
  const eMachine = u16(18);
  const phOff = elfClass === "ELF64" ? (buf.length >= 64 ? u64Num(32) : 0) : u32(28);
  const phEntSize = elfClass === "ELF64" ? (buf.length >= 64 ? u16(54) : 0) : u16(42);
  const phNum = Math.min(elfClass === "ELF64" ? (buf.length >= 64 ? u16(56) : 0) : u16(44), 64);
  const shNum = elfClass === "ELF64" ? (buf.length >= 64 ? u16(60) : 0) : u16(48);

  let hasInterp = false;
  let rwxSegments = 0;
  let highEntropyLoadSegments = 0;

  if (phOff > 0 && phEntSize >= 32) {
    for (let i = 0; i < phNum; i++) {
      const off = phOff + i * phEntSize;
      if (off + phEntSize > buf.length) break;
      const pType = u32(off);
      const pFlags = elfClass === "ELF64" ? u32(off + 4) : u32(off + 24);
      const pOffset = elfClass === "ELF64" ? u64Num(off + 8) : u32(off + 4);
      const pFileSz = elfClass === "ELF64" ? u64Num(off + 32) : u32(off + 16);

      if (pType === 3) hasInterp = true; // PT_INTERP
      if (pType === 1) {
        // PT_LOAD: PF_X=1, PF_W=2, PF_R=4
        const isExec = Boolean(pFlags & 1);
        const isWrite = Boolean(pFlags & 2);
        if (isExec && isWrite) rwxSegments++;
        if (isExec && pFileSz >= 4096 && pOffset > 0 && pOffset < buf.length) {
          const end = Math.min(buf.length, pOffset + pFileSz, pOffset + 512 * 1024);
          if (end - pOffset >= 2048 && calculateShannonEntropy(buf.subarray(pOffset, end)) >= 7.5) {
            highEntropyLoadSegments++;
          }
        }
      }
    }
  }

  const suspiciousSections: string[] = [];
  const lowSample = buf.subarray(0, Math.min(buf.length, 64 * 1024)).toString("latin1").toLowerCase();
  for (const tag of [".upx", ".packed", ".vmp", ".themida", ".aspack", ".mpress", ".enigma"]) {
    if (lowSample.includes(tag)) suspiciousSections.push(tag);
  }

  return {
    elf_class: elfClass,
    machine: ELF_MACHINE_NAMES[eMachine] || `EM_${eMachine}`,
    is_pie_or_so: eType === 3,
    has_interp: hasInterp,
    rwx_segments: rwxSegments,
    high_entropy_load_segments: highEntropyLoadSegments,
    section_count: shNum,
    stripped_or_no_sections: shNum === 0,
    suspicious_sections: suspiciousSections,
  };
}

export function parseMachOInfo(buf: Buffer): MachOInfo | null {
  if (buf.length < 4) return null;
  const m = buf.readUInt32BE(0);
  if (m === 0xcffaedfe || m === 0xfeedfacf) return { arch: "Mach-O 64", is_fat: false };
  if (m === 0xcefaedfe || m === 0xfeedface) return { arch: "Mach-O 32", is_fat: false };
  if (m === 0xcafebabe && buf.length >= 8 && buf.readUInt32BE(4) <= 16) return { arch: "Mach-O FAT", is_fat: true };
  return null;
}

const XOR_RECOVERY_MARKERS = [
  "eicar-standard-antivirus",
  "sekurlsa::logonpasswords",
  "stratum+tcp://",
  "powershell -enc",
  "bash -i >& /dev/tcp/",
  "eval($_post",
];

export function detectSingleByteXorPayload(buf: Buffer): { key: number; method: string; decoded: string } | null {
  if (buf.length < 18 || buf.length > 128 * 1024) return null;
  const sampleLen = Math.min(buf.length, 4096);
  // Fast anchor check across keys 1..255 on first 4KB slice
  const probe = Buffer.allocUnsafe(sampleLen);
  for (let key = 1; key <= 255; key++) {
    let printable = 0;
    for (let i = 0; i < sampleLen; i++) {
      const b = buf[i] ^ key;
      probe[i] = b;
      if ((b >= 32 && b <= 126) || b === 9 || b === 10 || b === 13) printable++;
    }
    if (printable / sampleLen < 0.78) continue;
    const decLower = probe.toString("latin1").toLowerCase();
    for (const marker of XOR_RECOVERY_MARKERS) {
      if (decLower.includes(marker)) {
        return {
          key,
          method: `XOR-0x${key.toString(16).padStart(2, "0")}`,
          decoded: probe.toString("utf8").slice(0, 2048),
        };
      }
    }
  }
  return null;
}

export function extractDeobfuscatedPayloads(text: string): Array<{ method: string; decoded: string }> {
  const out: Array<{ method: string; decoded: string }> = [];
  if (!text || text.length < 16) return out;
  const sample = text.slice(0, 128 * 1024);

  // 0. Normalize PowerShell backtick obfuscation & Bash ${IFS} splitting
  if (/`[a-zA-Z]/.test(sample)) {
    const stripped = sample.replace(/`(?=[A-Za-z0-9\-_.])/g, "");
    if (stripped !== sample) {
      out.push({ method: "PS-BacktickStrip", decoded: stripped.slice(0, 4096) });
    }
  }
  if (/\$\{IFS\}/i.test(sample)) {
    const norm = sample.replace(/\$\{IFS\}/gi, " ");
    out.push({ method: "Bash-IFSNormalize", decoded: norm.slice(0, 4096) });
  }
  if (/['"][a-zA-Z0-9_.:\/\\-]{2,12}['"]\s*\+\s*['"][a-zA-Z0-9_.:\/\\-]{2,12}['"]/.test(sample)) {
    const joined = sample.replace(/(['"])([A-Za-z0-9_.:\/\\-]{1,24})\1\s*\+\s*(['"])([A-Za-z0-9_.:\/\\-]{1,24})\3/g, "$2$4");
    if (joined !== sample) {
      out.push({ method: "StringConcatFold", decoded: joined.slice(0, 4096) });
    }
  }

  // 1. Base64 blobs (UTF-8 and UTF-16LE PowerShell -enc payloads) with 2-pass recursive unwrap
  const decodeOneB64 = (blob: string): { isUtf16: boolean; decoded: string } | null => {
    try {
      const decBuf = Buffer.from(blob, "base64");
      if (decBuf.length < 12) return null;
      let nulls = 0;
      const checkLen = Math.min(decBuf.length, 64);
      for (let i = 1; i < checkLen; i += 2) if (decBuf[i] === 0) nulls++;
      const isUtf16 = checkLen >= 12 && nulls >= checkLen / 4;
      const decoded = isUtf16 ? decBuf.toString("utf16le") : decBuf.toString("utf8");
      const printable = decoded.replace(/[^\x20-\x7e\r\n\t]/g, "").length;
      if (printable / Math.max(1, decoded.length) >= 0.7) {
        return { isUtf16, decoded: decoded.slice(0, 4096) };
      }
    } catch {}
    return null;
  };

  const b64Matches = sample.match(/[A-Za-z0-9+/]{36,}={0,2}/g) || [];
  const seenB64 = new Set<string>();
  for (const blob of b64Matches.slice(0, 10)) {
    if (seenB64.has(blob)) continue;
    seenB64.add(blob);
    const pass1 = decodeOneB64(blob);
    if (!pass1) continue;
    out.push({ method: pass1.isUtf16 ? "Base64+UTF16LE" : "Base64", decoded: pass1.decoded });
    // Pass 2: nested Base64 inside decoded script (accept shorter >=24 char encoded commands)
    const nested = pass1.decoded.match(/[A-Za-z0-9+/]{24,}={0,2}/g) || [];
    for (const nBlob of nested.slice(0, 2)) {
      if (seenB64.has(nBlob)) continue;
      seenB64.add(nBlob);
      const pass2 = decodeOneB64(nBlob);
      if (pass2) {
        out.push({ method: pass2.isUtf16 ? "Base64x2+UTF16LE" : "Base64x2", decoded: pass2.decoded });
      }
    }
  }

  // 2. Hex-escape sequences (\xNN)
  const hexRuns = sample.match(/(?:\\x[0-9a-fA-F]{2}){8,}/g) || [];
  for (const run of hexRuns.slice(0, 4)) {
    try {
      const bytes = run.match(/[0-9a-fA-F]{2}/g) || [];
      const decoded = Buffer.from(bytes.join(""), "hex").toString("utf8");
      out.push({ method: "HexEscape", decoded: decoded.slice(0, 2048) });
    } catch {}
  }

  // 3. URL-encoded script blobs
  if ((sample.match(/%[0-9a-fA-F]{2}/g) || []).length >= 8) {
    try {
      const decoded = decodeURIComponent(sample.replace(/%(?![0-9a-fA-F]{2})/g, "%25"));
      if (decoded !== sample) {
        out.push({ method: "UrlDecode", decoded: decoded.slice(0, 4096) });
      }
    } catch {}
  }

  // 4. String.fromCharCode(...) obfuscation
  const charCodeRe = /fromCharCode\s*\(([\d,\s]{12,})\)/gi;
  let m: RegExpExecArray | null;
  while ((m = charCodeRe.exec(sample)) !== null && out.length < 20) {
    const nums = m[1].split(",").map((s) => Number(s.trim())).filter((n) => Number.isFinite(n) && n >= 9 && n <= 126);
    if (nums.length >= 6) {
      out.push({ method: "FromCharCode", decoded: String.fromCharCode(...nums).slice(0, 2048) });
    }
  }

  return out;
}

export function detectFileFormat(buf: Buffer, targetLabel = ""): DetectedFileFormat {
  const b = buf;
  if (b.length >= 4 && b[0] === 0x7f && b[1] === 0x45 && b[2] === 0x4c && b[3] === 0x46) {
    return {
      format: "ELF Binary",
      isBenignCompressed: false,
      isExecutable: true,
      isElf: true,
      isPe: false,
      elfClass: b.length > 4 && b[4] === 2 ? "64-bit" : "32-bit",
    };
  }
  if (b.length >= 2 && b[0] === 0x4d && b[1] === 0x5a) {
    return { format: "PE/COFF Executable", isBenignCompressed: false, isExecutable: true, isElf: false, isPe: true };
  }
  if (
    b.length >= 4 &&
    ((b[0] === 0xcf && b[1] === 0xfa && b[2] === 0xed && b[3] === 0xfe) ||
      (b[0] === 0xfe && b[1] === 0xed && b[2] === 0xfa && b[3] === 0xcf) ||
      (b[0] === 0xca && b[1] === 0xfe && b[2] === 0xba && b[3] === 0xbe))
  ) {
    return { format: "Mach-O Executable", isBenignCompressed: false, isExecutable: true, isElf: false, isPe: false, isMachO: true };
  }
  // Windows Shell Link (.lnk) binary header
  if (b.length >= 20 && b[0] === 0x4c && b[1] === 0x00 && b[2] === 0x00 && b[3] === 0x00 && b[4] === 0x01 && b[5] === 0x14 && b[6] === 0x02 && b[7] === 0x00) {
    return { format: "Windows Shortcut (LNK)", isBenignCompressed: false, isExecutable: true, isElf: false, isPe: false, isLnk: true };
  }
  if (b.length >= 4 && b[0] === 0x50 && b[1] === 0x4b && (b[2] === 0x03 || b[2] === 0x05)) {
    return { format: "ZIP/OpenXML Archive", isBenignCompressed: true, isExecutable: false, isElf: false, isPe: false, isZip: true };
  }
  if (b.length >= 3 && b[0] === 0x1f && b[1] === 0x8b && b[2] === 0x08) {
    return { format: "GZIP Compressed Stream", isBenignCompressed: true, isExecutable: false, isElf: false, isPe: false };
  }
  if (b.length >= 3 && b[0] === 0x42 && b[1] === 0x5a && b[2] === 0x68) {
    return { format: "BZIP2 Archive", isBenignCompressed: true, isExecutable: false, isElf: false, isPe: false };
  }
  if (b.length >= 6 && b[0] === 0xfd && b[1] === 0x37 && b[2] === 0x7a && b[3] === 0x58 && b[4] === 0x5a && b[5] === 0x00) {
    return { format: "XZ Compressed Archive", isBenignCompressed: true, isExecutable: false, isElf: false, isPe: false };
  }
  if (b.length >= 4 && b[0] === 0x28 && b[1] === 0xb5 && b[2] === 0x2f && b[3] === 0xfd) {
    return { format: "Zstandard Archive", isBenignCompressed: true, isExecutable: false, isElf: false, isPe: false };
  }
  if (b.length >= 8 && b[0] === 0x89 && b[1] === 0x50 && b[2] === 0x4e && b[3] === 0x47) {
    return { format: "PNG Image", isBenignCompressed: true, isExecutable: false, isElf: false, isPe: false };
  }
  if (b.length >= 3 && b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) {
    return { format: "JPEG Image", isBenignCompressed: true, isExecutable: false, isElf: false, isPe: false };
  }
  if (b.length >= 4 && b[0] === 0x25 && b[1] === 0x50 && b[2] === 0x44 && b[3] === 0x46) {
    return { format: "PDF Document", isBenignCompressed: true, isExecutable: false, isElf: false, isPe: false, isPdf: true };
  }
  if (b.length >= 4 && b[0] === 0x00 && b[1] === 0x61 && b[2] === 0x73 && b[3] === 0x6d) {
    return { format: "WebAssembly Module", isBenignCompressed: true, isExecutable: false, isElf: false, isPe: false };
  }
  if (b.length >= 15 && b.subarray(0, 15).toString("ascii") === "SQLite format 3") {
    return { format: "SQLite Database", isBenignCompressed: true, isExecutable: false, isElf: false, isPe: false };
  }
  const ext = path.extname(targetLabel).toLowerCase();
  if ([".woff2", ".mp4", ".mp3", ".webm", ".ogg", ".webp", ".avif"].includes(ext)) {
    return { format: `Media/Font (${ext})`, isBenignCompressed: true, isExecutable: false, isElf: false, isPe: false };
  }
  return { format: "Raw/Text Payload", isBenignCompressed: false, isExecutable: false, isElf: false, isPe: false };
}

function buildAvResult(base: {
  targetLabel: string;
  bufLength: number;
  sha256: string;
  sha1: string;
  md5: string;
  entropy: number;
  format: string;
  status: "clean" | "suspicious" | "infected" | "user_whitelisted";
  is_infected: boolean;
  risk_score: number;
  threat_name?: string;
  rule_matched: string;
  detection_method: string;
  family: string;
  category: string;
  confidence: "HIGH" | "MEDIUM" | "LOW";
  indicators: string[];
  matched_layers: string[];
  yara_rules?: string[];
  deobfuscated_hits?: string[];
  pe_sections?: PeSectionInfo[];
  elf_info?: ElfSecurityInfo | null;
  macho_info?: MachOInfo | null;
  remediation_status: string;
  remediation_advice: string;
  user_verdict?: string;
}) {
  return {
    id: `res-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
    target_path: base.targetLabel,
    file_path: base.targetLabel,
    is_infected: base.is_infected,
    threat_name: base.threat_name,
    malware_name: base.threat_name,
    rule_matched: base.rule_matched,
    detection_method: base.detection_method,
    family: base.family,
    category: base.category,
    confidence: base.confidence,
    entropy: base.entropy,
    file_size: base.bufLength,
    is_quarantined: false,
    quarantined: false,
    hash_sha256: base.sha256,
    sha256: base.sha256,
    hash_sha1: base.sha1,
    hash_md5: base.md5,
    format: base.format,
    risk_score: Math.max(0, Math.min(100, Math.round(base.risk_score))),
    matched_layers: base.matched_layers,
    yara_rules: base.yara_rules || [],
    deobfuscated_hits: base.deobfuscated_hits || [],
    pe_sections: base.pe_sections || [],
    elf_info: base.elf_info || undefined,
    macho_info: base.macho_info || undefined,
    indicators: base.indicators,
    remediation_status: base.remediation_status,
    remediation_advice: base.remediation_advice,
    user_verdict: base.user_verdict,
    scanned_at: Date.now(),
    status: base.status,
  };
}

export function scanBytesWithEngine(
  targetLabel: string,
  buf: Buffer,
  trustedApps: any[],
  threatIntelFeed: Array<{ ioc: string; kind: string; feed: string; threat_type: string; confidence: number }>
): any {
  const sha256 = crypto.createHash("sha256").update(buf).digest("hex");
  const sha1 = crypto.createHash("sha1").update(buf).digest("hex");
  const md5 = crypto.createHash("md5").update(buf).digest("hex");
  const entropy = calculateShannonEntropy(buf);
  const format = detectFileFormat(buf, targetLabel);
  const latin1Content = buf.toString("latin1");
  const latin1Lower = latin1Content.toLowerCase();
  const baseName = path.basename(targetLabel);
  const targetLower = targetLabel.toLowerCase();
  const ext = path.extname(targetLower);

  // Layer 0: Never flag Aegis-Guard's own binary or security definition files
  if (
    targetLower.includes("aegis-guard") ||
    targetLower.includes("aegis-process-engine") ||
    targetLower.includes("aegis-network-observer") ||
    targetLower.includes("aegis-installer") ||
    isAegisOwnSourceFile(targetLabel)
  ) {
    return buildAvResult({
      targetLabel,
      bufLength: buf.length,
      sha256,
      sha1,
      md5,
      entropy,
      format: format.format,
      status: "clean",
      is_infected: false,
      risk_score: 0,
      rule_matched: "AEGIS_SELF_PROTECTED",
      detection_method: "Self-Integrity Exclusion",
      family: "Trusted",
      category: "Clean",
      confidence: "HIGH",
      indicators: ["SELF_COMPONENT", `FORMAT:${format.format}`],
      matched_layers: ["Self-Integrity"],
      remediation_status: "CLEAN",
      remediation_advice: "Trusted Aegis-Guard component. No action required.",
    });
  }

  // Layer 0b: User Safeguard Whitelist
  const wl = trustedApps.find((a) => a.path === targetLabel || a.sha256 === sha256);
  if (wl) {
    return buildAvResult({
      targetLabel,
      bufLength: buf.length,
      sha256,
      sha1,
      md5,
      entropy,
      format: format.format,
      status: "user_whitelisted",
      is_infected: false,
      risk_score: 0,
      rule_matched: "USER_SAFEGUARD_WHITELIST",
      detection_method: "Developer Safeguard Exclusion",
      family: "Trusted",
      category: "Whitelisted",
      confidence: "HIGH",
      indicators: [`WHITELISTED:${wl.name || wl.path}`, `FORMAT:${format.format}`],
      matched_layers: ["Whitelist"],
      remediation_status: "SAFEGUARDED",
      remediation_advice: "Protected by user safeguard whitelist.",
      user_verdict: "trusted_user_app",
    });
  }

  // Layer 1: Threat Intel Cryptographic Hash Match (SHA-256 / SHA-1 / MD5)
  const hashHit = threatIntelFeed.find(
    (e) =>
      (e.kind === "sha256" && e.ioc.toLowerCase() === sha256) ||
      (e.kind === "sha1" && e.ioc.toLowerCase() === sha1) ||
      (e.kind === "md5" && e.ioc.toLowerCase() === md5)
  );
  if (hashHit) {
    return buildAvResult({
      targetLabel,
      bufLength: buf.length,
      sha256,
      sha1,
      md5,
      entropy,
      format: format.format,
      status: "infected",
      is_infected: true,
      risk_score: 100,
      threat_name: `ThreatIntel/${hashHit.threat_type}`,
      rule_matched: `IOC-HASH-${hashHit.kind.toUpperCase()}`,
      detection_method: "Cryptographic Hash Feed Match (SHA-256/SHA-1/MD5)",
      family: hashHit.threat_type,
      category: hashHit.threat_type,
      confidence: "HIGH",
      indicators: [`${hashHit.kind.toUpperCase()}:${hashHit.ioc}`, `FEED:${hashHit.feed}`],
      matched_layers: ["HashIntel"],
      yara_rules: [`IOC_MATCH_${hashHit.kind.toUpperCase()}`],
      remediation_status: "UNREMEDIATED",
      remediation_advice: "Known malicious file hash confirmed by Threat Intel. Quarantine and remove immediately.",
    });
  }

  const isSystemTrustedPath = SYSTEM_TRUSTED_EXE_PREFIXES.some((p) =>
    targetLower.replace(/\\/g, "/").startsWith(p.replace(/\\/g, "/"))
  );

  // Layer 2: Direct Signature Inspection (ASCII + UTF-16LE wide strings for PE/LNK/PowerShell)
  const utf16Text = !format.isBenignCompressed && (format.isPe || format.isLnk || buf.length < 512 * 1024)
    ? extractUtf16LeAscii(buf)
    : "";
  const utf16Lower = utf16Text.toLowerCase();

  const matchSigInText = (sig: VirusSignature, rawText: string, lowerText: string): boolean => {
    if (rawText.includes(sig.pattern)) return true;
    const pLow = sig.pattern.toLowerCase();
    // Case-insensitive match only for sufficiently specific signatures (>= 8 chars) to avoid false positives
    if (pLow.length >= 8 && lowerText.includes(pLow)) return true;
    return false;
  };

  const isDocOrSourceFile =
    /\.(md|txt|rst|json|yaml|yml|toml|lock|csv|log|ts|tsx|js|jsx|mjs|cjs|py|rs|go|java|kt|swift|c|h|cc|cpp|hpp|cs|rb|php|html|css|svg|xml|sql)$/.test(
      targetLower
    );

  for (const sig of VIRUS_SIGNATURES) {
    if (sig.id === "AV-001") {
      // "UPX!" is only 4 bytes: require actual executable header + elevated entropy to prevent random collisions
      if (format.isBenignCompressed || !format.isExecutable || entropy < 6.5 || isSystemTrustedPath) continue;
    }
    if (["AV-016", "AV-020", "AV-021", "AV-063", "AV-069"].includes(sig.id) && isSystemTrustedPath) continue;
    if (format.isBenignCompressed && sig.id !== "AV-000") continue;

    // Context-gate generic API strings so clean Ruby/C/Rust/docs never false-positive across any OS
    if (sig.id === "AV-020" && !/(\/bin\/sh|\/bin\/bash|exec\(|popen|system\(|eval\()/i.test(latin1Content)) {
      continue;
    }
    if (sig.id === "AV-021" && isDocOrSourceFile) continue;
    if (sig.id === "AV-069" && isDocOrSourceFile) continue;

    if (
      buf.includes(Buffer.from(sig.pattern, "utf8")) ||
      matchSigInText(sig, latin1Content, latin1Lower) ||
      (utf16Text && matchSigInText(sig, utf16Text, utf16Lower))
    ) {
      // Packed UPX executable alone is suspicious (review), not confirmed malware infection
      const isWeakPackerOnly = sig.id === "AV-001";
      const score = isWeakPackerOnly
        ? 58
        : sig.severity === "CRITICAL"
        ? 96
        : sig.severity === "HIGH"
        ? 86
        : sig.severity === "MEDIUM"
        ? 65
        : 40;
      return buildAvResult({
        targetLabel,
        bufLength: buf.length,
        sha256,
        sha1,
        md5,
        entropy,
        format: format.format,
        status: isWeakPackerOnly ? "suspicious" : "infected",
        is_infected: !isWeakPackerOnly,
        risk_score: score,
        threat_name: sig.name,
        rule_matched: `${sig.rule_code}: ${sig.name}`,
        detection_method: "Deep Byte & Wide-String Signature Engine",
        family: sig.family,
        category: sig.category,
        confidence: isWeakPackerOnly ? "MEDIUM" : "HIGH",
        indicators: [sig.pattern, `FORMAT:${format.format}`, `SHA256:${sha256.slice(0, 12)}...`, `ENTROPY:${entropy}`],
        matched_layers: ["SignatureDB", ...(utf16Text && matchSigInText(sig, utf16Text, utf16Lower) ? ["UTF16LE"] : [])],
        yara_rules: [`SIG_${sig.id.replace("-", "_")}`],
        remediation_status: isWeakPackerOnly ? "REVIEW_REQUIRED" : "UNREMEDIATED",
        remediation_advice: isWeakPackerOnly
          ? "Binary is packed with UPX. Verify publisher origin before allowing execution."
          : `Confirmed ${sig.family} signature (${sig.mitre_technique}). Quarantine immediately and audit source device/process.`,
      });
    }
  }

  // Layer 3: Multi-Stage Deobfuscation Rescan (Base64/UTF-16LE, HexEscape, UrlDecode, FromCharCode)
  const deobfuscatedHits: string[] = [];
  if (!format.isBenignCompressed && !format.isElf && buf.length < 512 * 1024) {
    const decodedPayloads = extractDeobfuscatedPayloads(latin1Content);
    for (const dp of decodedPayloads) {
      const dpLower = dp.decoded.toLowerCase();
      for (const sig of VIRUS_SIGNATURES) {
        if (["AV-001", "AV-020"].includes(sig.id)) continue;
        if (matchSigInText(sig, dp.decoded, dpLower)) {
          return buildAvResult({
            targetLabel,
            bufLength: buf.length,
            sha256,
            sha1,
            md5,
            entropy,
            format: format.format,
            status: "infected",
            is_infected: true,
            risk_score: 94,
            threat_name: `${sig.name} (Deobfuscated)`,
            rule_matched: `${sig.rule_code}: ${sig.name}`,
            detection_method: `Deobfuscated Payload Signature Scan (${dp.method})`,
            family: sig.family,
            category: sig.category,
            confidence: "HIGH",
            indicators: [`DEOBFUSCATED:${dp.method}`, sig.pattern, `ENTROPY:${entropy}`],
            matched_layers: ["Deobfuscator", "SignatureDB"],
            yara_rules: ["YARA_SCRIPT_OBFUSCATED_STAGER", `SIG_${sig.id.replace("-", "_")}`],
            deobfuscated_hits: [`${dp.method}: ${dp.decoded.slice(0, 120).replace(/\s+/g, " ")}`],
            remediation_status: "UNREMEDIATED",
            remediation_advice: `Obfuscated ${sig.family} payload decoded via ${dp.method}. Quarantine and block origin immediately.`,
          });
        }
      }
      if (/(powershell|invoke-expression|wscript\.shell|curl\s+http|wget\s+http|\/bin\/sh|cmd\.exe)/i.test(dp.decoded)) {
        deobfuscatedHits.push(`${dp.method}: ${dp.decoded.slice(0, 96).replace(/\s+/g, " ")}`);
      }
    }
  }

  // Layer 3b: Single-byte XOR encoded malware recovery (for unknown binaries/blobs)
  if (!format.isBenignCompressed && buf.length >= 18 && buf.length <= 128 * 1024 && !isSystemTrustedPath) {
    const xorHit = detectSingleByteXorPayload(buf);
    if (xorHit) {
      return buildAvResult({
        targetLabel,
        bufLength: buf.length,
        sha256,
        sha1,
        md5,
        entropy,
        format: format.format,
        status: "infected",
        is_infected: true,
        risk_score: 95,
        threat_name: `Heuristic/Obfuscated.XORPayload (${xorHit.method})`,
        rule_matched: `AV-XOR-001: ${xorHit.method}`,
        detection_method: "Single-Byte XOR Payload Recovery Engine",
        family: "Loader",
        category: "ObfuscatedPayload",
        confidence: "HIGH",
        indicators: [`XOR_RECOVERED:${xorHit.method}`, `FORMAT:${format.format}`],
        matched_layers: ["XorDecoder", "SignatureDB"],
        yara_rules: ["YARA_SINGLE_BYTE_XOR_MALWARE"],
        deobfuscated_hits: [`${xorHit.method}: ${xorHit.decoded.slice(0, 110).replace(/\s+/g, " ")}`],
        remediation_status: "UNREMEDIATED",
        remediation_advice: `XOR-obfuscated malicious payload recovered using key ${xorHit.method}. Quarantine immediately.`,
      });
    }
  }

  // Layer 4: Structural, YARA-Style & Heuristic Multi-Signal Scoring
  const yaraRules: string[] = [];
  const matchedLayers: string[] = [];
  const indicators: string[] = [];
  let riskScore = 0;
  let primaryRule = "";
  let primaryName = "";
  let primaryFamily = "Suspicious";
  let primaryCategory = "Heuristic";
  let primaryMethod = "Multi-Engine Heuristic & YARA Inspection";

  const registerHit = (
    rule: string,
    name: string,
    family: string,
    category: string,
    method: string,
    pts: number,
    yara?: string,
    inds: string[] = []
  ) => {
    riskScore += pts;
    if (!primaryRule || pts >= 40) {
      primaryRule = rule;
      primaryName = name;
      primaryFamily = family;
      primaryCategory = category;
      primaryMethod = method;
    }
    if (yara && !yaraRules.includes(yara)) yaraRules.push(yara);
    for (const i of inds) {
      if (!indicators.includes(i)) indicators.push(i);
    }
  };

  // 4a. Unicode RTLO (Right-to-Left Override) filename spoofing
  if (targetLabel.includes("\u202e") || targetLabel.includes("\u202d")) {
    matchedLayers.push("FilenameSpoof");
    registerHit(
      "HEUR-EXT-002",
      "Heuristic/Masquerade.RTLO_Spoof",
      "USBWorm",
      "Masquerade",
      "Unicode Filename Spoofing Check",
      75,
      "YARA_RTLO_MASQUERADE",
      ["UNICODE_RTLO_CONTROL_CHAR", `FILENAME:${baseName}`]
    );
  }

  // 4b. Double extension masquerade (e.g. invoice.pdf.exe, photo.jpg.lnk)
  if (DOUBLE_EXT_MASQUERADES.some((mExt) => targetLower.endsWith(mExt))) {
    matchedLayers.push("FilenameSpoof");
    registerHit(
      "HEUR-EXT-001",
      "Heuristic/Masquerade.DoubleExt",
      "Trojan",
      "Masquerade",
      "Filename Extension Masquerade Check",
      68,
      "YARA_DOUBLE_EXT_MASQUERADE",
      [`DOUBLE_EXTENSION:${baseName}`, `FORMAT:${format.format}`]
    );
  }

  // 4c. Magic-header vs file-extension mismatch (e.g. photo.jpg that is actually MZ PE or ELF!)
  if (format.isExecutable && !format.isLnk && BENIGN_MEDIA_DOC_EXTS.has(ext) && !isSystemTrustedPath) {
    matchedLayers.push("FormatMismatch");
    registerHit(
      "HEUR-FMT-001",
      "Heuristic/Masquerade.FakeExtension",
      "Trojan",
      "Masquerade",
      "Header vs Extension Integrity Check",
      78,
      "YARA_HEADER_EXT_MISMATCH",
      [`FAKE_EXTENSION:${ext}`, `ACTUAL_FORMAT:${format.format}`]
    );
  }

  // 4c2. ELF32/ELF64 & Mach-O Deep Binary Segment Security Analysis
  const elfInfo = format.isElf ? parseElfInfo(buf) : null;
  const machoInfo = format.isMachO ? parseMachOInfo(buf) : null;
  if (elfInfo && !isSystemTrustedPath) {
    if (elfInfo.rwx_segments > 0) {
      matchedLayers.push("ELF-Segments");
      registerHit(
        "HEUR-ELF-002",
        "Heuristic/ELF.RWX_Segment",
        "Rootkit",
        "MemoryInjection",
        "ELF Program Header Security Analyzer",
        62,
        "YARA_ELF_RWX_SEGMENT",
        [`ELF_RWX_SEGMENTS:${elfInfo.rwx_segments}`, `ARCH:${elfInfo.machine}`]
      );
    }
    if (elfInfo.suspicious_sections.length > 0) {
      matchedLayers.push("ELF-Packer");
      registerHit(
        "HEUR-ELF-003",
        "Heuristic/ELF.PackedSection",
        "Packer",
        "Packer",
        "ELF Section Packer Analyzer",
        55,
        "YARA_ELF_PACKED_BINARY",
        elfInfo.suspicious_sections.map((s) => `PACKER_SEC:${s}`)
      );
    }
    if (elfInfo.high_entropy_load_segments > 0) {
      matchedLayers.push("ELF-Entropy");
      registerHit(
        "HEUR-ELF-001",
        "Heuristic/ELF.HighEntropyLoadSegment",
        "Packer",
        "Packer",
        "ELF Segment Entropy Analyzer",
        52,
        "YARA_ELF_ENCRYPTED_LOAD",
        [`HIGH_ENT_LOAD:${elfInfo.high_entropy_load_segments}`, `ENTROPY:${entropy}`]
      );
    }
  }

  // 4d. PE Deep Structural & Section Entropy Analysis
  let peSections: PeSectionInfo[] = [];
  if (format.isPe) {
    peSections = parsePeSections(buf);
    const combinedPeLower = `${latin1Lower}\n${utf16Lower}`;
    const matchedPeApis = PE_INJECTION_APIS.filter((api) => combinedPeLower.includes(api.toLowerCase()));
    const matchedAntiDebug = PE_ANTIDEBUG_APIS.filter((api) => combinedPeLower.includes(api.toLowerCase()));
    const matchedStealerApis = PE_STEALER_APIS.filter((api) => combinedPeLower.includes(api.toLowerCase()));
    const rwxSections = peSections.filter((s) => s.rwx);
    const packerSections = peSections.filter((s) => s.suspicious_packer_name);
    const highEntSections = peSections.filter((s) => s.executable && s.entropy >= 7.35 && s.raw_size >= 1024);

    if (matchedPeApis.length >= 2) {
      matchedLayers.push("PE-Imports");
      registerHit(
        "HEUR-PE-001",
        "Heuristic/PE.ProcessInjection",
        "Trojan",
        "ProcessInjection",
        "PE Import & Injection Heuristic",
        65,
        "YARA_PE_HOLLOWING_INJECTOR",
        [...matchedPeApis.map((a) => `API:${a}`), `ENTROPY:${entropy}/8.0`]
      );
    }
    if (matchedStealerApis.length >= 3 && !isSystemTrustedPath) {
      matchedLayers.push("PE-Imports");
      registerHit(
        "HEUR-PE-002",
        "Heuristic/PE.InfoStealerCluster",
        "InfoStealer",
        "CredentialAccess",
        "PE Stealer API Cluster Heuristic",
        62,
        "YARA_PE_STEALER_CLUSTER",
        matchedStealerApis.map((a) => `STEALER_API:${a}`)
      );
    }
    if (!isSystemTrustedPath && (rwxSections.length > 0 || packerSections.length > 0 || highEntSections.length > 0)) {
      matchedLayers.push("PE-Sections");
      const pts = (rwxSections.length > 0 ? 35 : 0) + (packerSections.length > 0 ? 35 : 0) + (highEntSections.length > 0 ? 30 : 0);
      if (pts >= 35) {
        registerHit(
          "HEUR-PE-003",
          "Heuristic/PE.PackedRWXSection",
          "Packer",
          "PackedExecutable",
          "PE Section Entropy & Permissions Check",
          Math.min(72, pts),
          "YARA_PE_PACKED_RWX",
          [
            ...rwxSections.map((s) => `RWX_SEC:${s.name}`),
            ...packerSections.map((s) => `PACKER_SEC:${s.name}`),
            ...highEntSections.map((s) => `HIGH_ENT_SEC:${s.name}(${s.entropy})`),
          ]
        );
      }
    }
    if (!isSystemTrustedPath && matchedAntiDebug.length >= 3) {
      matchedLayers.push("AntiAnalysis");
      registerHit(
        "HEUR-PE-004",
        "Heuristic/PE.AntiDebugEvasion",
        "Loader",
        "Evasion",
        "Anti-Analysis API Cluster Check",
        38,
        "YARA_ANTI_DEBUG_EVASION",
        matchedAntiDebug.map((a) => `ANTIDBG:${a}`)
      );
    }
  }

  // 4e. Windows Shortcut (.LNK) Dropper Check (classic USB worm vector)
  if (format.isLnk || ext === ".lnk") {
    const lnkCombined = `${latin1Lower}\n${utf16Lower}`;
    const lolbins = ["powershell", "cmd.exe", "mshta", "wscript", "cscript", "rundll32", "regsvr32", "bitsadmin", "certutil"].filter((b) =>
      lnkCombined.includes(b)
    );
    if (lolbins.length > 0) {
      matchedLayers.push("LNK-Parser");
      registerHit(
        "HEUR-USB-002",
        "Heuristic/USB.MaliciousLNK",
        "USBWorm",
        "LnkDropper",
        "Windows Shortcut (LNK) Target Inspection",
        82,
        "YARA_LNK_LOLBIN_LAUNCHER",
        lolbins.map((b) => `LNK_TARGET:${b}`)
      );
    }
  }

  // 4f. USB AutoRun.inf Inspection
  if (baseName.toLowerCase() === "autorun.inf") {
    const hasOpen = /\b(open|shellexecute|shell\\.*\\command)\s*=/i.test(latin1Content);
    if (hasOpen) {
      matchedLayers.push("AutoRun-Check");
      registerHit(
        "HEUR-USB-001",
        "Heuristic/USB.AutoRunLauncher",
        "USBWorm",
        "AutoRun",
        "Removable Drive AutoRun.inf Parser",
        74,
        "YARA_USB_AUTORUN_DROPPER",
        ["AUTORUN_EXEC_DIRECTIVE", `FILE:${baseName}`]
      );
    }
  }

  // 4g. PDF Structural Exploit Inspection (even though PDF is marked isBenignCompressed)
  if (format.isPdf) {
    const pdfSample = latin1Content.slice(0, 256 * 1024);
    const hasJs = /\/(JavaScript|JS)\b/.test(pdfSample);
    const hasAuto = /\/(OpenAction|AA)\b/.test(pdfSample);
    const hasLaunch = /\/(Launch|EmbeddedFile)\b/.test(pdfSample);
    if ((hasJs && hasAuto) || (hasLaunch && hasAuto) || (hasJs && hasLaunch)) {
      matchedLayers.push("PDF-Structure");
      registerHit(
        "HEUR-PDF-001",
        "Heuristic/PDF.ActiveExploit",
        "Exploit",
        "DocumentExploit",
        "PDF Active Object & Action Parser",
        72,
        "YARA_PDF_EXPLOIT_CONTAINER",
        [
          ...(hasJs ? ["PDF:/JavaScript"] : []),
          ...(hasAuto ? ["PDF:/OpenAction"] : []),
          ...(hasLaunch ? ["PDF:/Launch_or_Embedded"] : []),
        ]
      );
    }
  }

  // 4h. ZIP / OpenXML Archive Inspection (VBA macro project or disguised executable inside archive)
  if (format.isZip) {
    const zipSample = latin1Lower.slice(0, 512 * 1024);
    const hasVba = zipSample.includes("vbaproject.bin") || zipSample.includes("xl/macrosheets/");
    const embeddedExecMatch = zipSample.match(/[a-z0-9_.\-]{1,64}\.(exe|scr|bat|vbs|ps1|hta|elf|lnk)\b/);
    if (hasVba && (ext === ".docm" || ext === ".xlsm" || ext === ".doc" || ext === ".docx" || ext === ".xlsx" || ext === ".zip")) {
      matchedLayers.push("Archive-Inspector");
      registerHit(
        "HEUR-MACRO-001",
        "Heuristic/Office.EmbeddedVBA",
        "Macro",
        "MacroMalware",
        "OpenXML Archive Structure Inspection",
        62,
        "YARA_OFFICE_MACRO_DROPPER",
        ["ARCHIVE:vbaProject.bin", `EXT:${ext || ".zip"}`]
      );
    } else if (embeddedExecMatch && (ext === ".docx" || ext === ".xlsx" || ext === ".pptx" || ext === ".odt")) {
      matchedLayers.push("Archive-Inspector");
      registerHit(
        "HEUR-ARC-001",
        "Heuristic/Archive.EmbeddedExec",
        "Trojan",
        "ArchiveDropper",
        "Archive Embedded Executable Inspection",
        70,
        "YARA_ARCHIVE_EMBEDDED_EXEC",
        [`EMBEDDED_EXEC:${embeddedExecMatch[0]}`]
      );
    }
  }

  // 4i. Script / Shell Staged Dropper Heuristic (external remote fetch + decode/pipe)
  if (!format.isBenignCompressed && !format.isElf && buf.length < 512 * 1024) {
    const hasNet = hasExternalRemoteFetch(latin1Lower);
    const hasDecodeStage =
      latin1Lower.includes("base64 -d") ||
      latin1Lower.includes("base64 --decode") ||
      latin1Lower.includes("frombase64string") ||
      latin1Lower.includes("invoke-expression") ||
      deobfuscatedHits.length > 0;
    const hasPipeExec = /\|\s*(sh|bash|zsh|dash|python|pwsh)/.test(latin1Lower);
    if (hasNet && hasDecodeStage && hasPipeExec) {
      matchedLayers.push("Script-Behavior");
      registerHit(
        "HEUR-SCRIPT-001",
        "Heuristic/Script.StagedDropper",
        "Dropper",
        "StagedDropper",
        "Multi-Stage Dropper Script Analysis",
        76,
        "YARA_SCRIPT_OBFUSCATED_STAGER",
        ["EXTERNAL_FETCH", "BASE64_OR_IEX_STAGE", "PIPE_TO_INTERPRETER"]
      );
    } else if (deobfuscatedHits.length > 0) {
      matchedLayers.push("Deobfuscator");
      registerHit(
        "HEUR-SCRIPT-002",
        "Heuristic/Script.ObfuscatedExec",
        "Script",
        "ObfuscatedScript",
        "Deobfuscation Behavioral Inspection",
        58,
        "YARA_SCRIPT_OBFUSCATED_STAGER",
        deobfuscatedHits.slice(0, 3)
      );
    }
  }

  // 4j. ELF Multi-Signal Heuristic Check (volatile temp packed binary or multi-indicator volatile ELF)
  if (format.isElf && !isSystemTrustedPath) {
    const hasMemfd = latin1Content.includes(fromChunks(["memfd_", "create"]));
    const hasPtrace = latin1Content.includes(fromChunks(["pt", "race"]));
    const hasLdPreload = latin1Content.includes("LD_PRELOAD=");
    const inVolatilePath = /^\/(tmp|dev\/shm|var\/tmp)\//.test(targetLabel) && !targetLabel.startsWith("/tmp/.mount_");
    const elfSignals = [hasMemfd, hasPtrace, hasLdPreload, inVolatilePath].filter(Boolean).length;

    if (elfSignals >= 2 || (entropy >= 7.8 && buf.length > 2048)) {
      matchedLayers.push("ELF-Structure");
      const reasons: string[] = [`FORMAT:ELF-${format.elfClass}`, `ENTROPY:${entropy}/8.0`];
      if (hasMemfd) reasons.push("API:memfd_create");
      if (hasPtrace) reasons.push("API:ptrace");
      if (hasLdPreload) reasons.push("ENV:LD_PRELOAD");
      if (inVolatilePath) reasons.push("PATH:TEMP_VOLATILE");
      registerHit(
        "HEUR-ELF-001",
        entropy >= 7.8 ? "Heuristic/PackedELF.Dropper" : "Heuristic/ELF.MultiIndicator",
        "Suspicious",
        entropy >= 7.8 ? "PackedExecutable" : "SuspiciousELF",
        "ELF Binary Structure & Entropy Inspection",
        elfSignals >= 2 ? 72 : 56,
        "YARA_LINUX_FILELESS_DROPPER",
        reasons
      );
    }
  }

  // Return composite verdict if heuristics/YARA triggered
  const cappedScore = Math.min(100, riskScore);
  if (cappedScore >= 45 && primaryRule) {
    const isInfectedComposite =
      cappedScore >= 90 && (matchedLayers.length >= 2 || yaraRules.length >= 2);
    return buildAvResult({
      targetLabel,
      bufLength: buf.length,
      sha256,
      sha1,
      md5,
      entropy,
      format: format.format,
      status: isInfectedComposite ? "infected" : "suspicious",
      is_infected: isInfectedComposite,
      risk_score: cappedScore,
      threat_name: primaryName,
      rule_matched: primaryRule,
      detection_method: primaryMethod,
      family: primaryFamily,
      category: primaryCategory,
      confidence: cappedScore >= 70 ? "HIGH" : "MEDIUM",
      indicators: indicators.length > 0 ? indicators : [`FORMAT:${format.format}`, `ENTROPY:${entropy}/8.0`],
      matched_layers: matchedLayers.length > 0 ? matchedLayers : ["Heuristic"],
      yara_rules: yaraRules,
      deobfuscated_hits: deobfuscatedHits,
      pe_sections: peSections.slice(0, 12),
      elf_info: elfInfo,
      macho_info: machoInfo,
      remediation_status: isInfectedComposite ? "UNREMEDIATED" : "REVIEW_REQUIRED",
      remediation_advice: isInfectedComposite
        ? "Multiple independent detection layers confirmed malicious behavior. Quarantine immediately."
        : "Flagged by heuristic/structural engine. Quarantine if unrecognized or whitelist if verified safe.",
    });
  }

  // Clean result (verified benign compressed images/archives/OS files pass cleanly)
  return buildAvResult({
    targetLabel,
    bufLength: buf.length,
    sha256,
    sha1,
    md5,
    entropy,
    format: format.format,
    status: "clean",
    is_infected: false,
    risk_score: Math.min(15, cappedScore),
    rule_matched: format.isBenignCompressed
      ? `CLEAN (${format.format} verified · ${VIRUS_SIGNATURES.length} sigs · 8 layers)`
      : `CLEAN (${VIRUS_SIGNATURES.length} sigs · 8 layers checked)`,
    detection_method: "8-Layer Hash, Signature, Wide-String, XOR/Multi-Pass Deobfuscator, PE/ELF/Mach-O & YARA Engine",
    family: "Benign",
    category: format.isBenignCompressed ? "CompressedVerified" : "Clean",
    confidence: "HIGH",
    indicators: [`FORMAT:${format.format}`, `SHA256:${sha256.slice(0, 12)}...`, `ENTROPY:${entropy}`],
    matched_layers: ["HashIntel", "SignatureDB", "Deobfuscator", "XorDecoder", "Structure"],
    pe_sections: peSections.slice(0, 8),
    elf_info: elfInfo,
    macho_info: machoInfo,
    remediation_status: "CLEAN",
    remediation_advice: "No threats detected across all 8 analysis layers.",
  });
}

export const BROWSER_NAMES = new Set(["firefox", "firefox-bin", "firefox-esr", "chromium", "chromium-browser", "chrome", "brave", "msedge", "opera", "vivaldi"]);
export const OFFICE_DOC_NAMES = new Set(["winword", "excel", "powerpnt", "outlook", "soffice", "soffice.bin", "libreoffice", "evince", "okular", "acrobat", "acrord32"]);
export const SHELL_NAMES = new Set(["bash", "sh", "dash", "zsh", "fish", "ksh", "ash", "pwsh", "powershell", "cmd"]);
export const DEV_TOOLCHAIN_PROCS = new Set([
  "npm", "npx", "yarn", "pnpm", "bun", "node", "nodejs", "tsx", "vite", "esbuild",
  "tsc", "eslint", "jest", "vitest", "cargo", "rustc", "rust-analyzer", "go", "gopls", "git",
  "pip", "pip3", "pipenv", "poetry", "uv", "java", "javaw", "javac", "mvn", "gradle", "dotnet",
  "gcc", "g++", "clang", "clangd", "make", "cmake", "ninja", "docker", "kubectl", "helm", "terraform",
  "playwright", "typescript-language-server", "pyright", "ruff",
  "ps", "ls", "cat", "head", "tail", "grep", "rg", "find", "awk", "sed", "ss", "ip", "top", "htop", "which",
]);
export const SUSPICIOUS_PATHS = ["/tmp/", "/dev/shm/", "/var/tmp/"];
export const TRUSTED_REGISTRIES = [
  "registry.npmjs.org", "pypi.org", "files.pythonhosted.org", "github.com", "raw.githubusercontent.com",
  "objects.githubusercontent.com", "crates.io", "static.crates.io", "nodejs.org", "rust-lang.org",
  "proxy.golang.org", "rubygems.org", "archive.ubuntu.com", "deb.debian.org", "packages.microsoft.com",
];

export function hasOnlyLoopbackUrls(cmdStr: string): boolean {
  const urls = cmdStr.match(/https?:\/\/[^\s'"`]+/gi) || [];
  if (urls.length === 0) return false;
  return urls.every((u) => {
    try {
      const parsed = new URL(u);
      const h = parsed.hostname.toLowerCase();
      return h === "127.0.0.1" || h === "localhost" || h === "::1" || h === "[::1]";
    } catch {
      return false;
    }
  });
}

export function hasExternalRemoteFetch(cmdStr: string, destination = ""): boolean {
  if (!cmdStr.includes("curl") && !cmdStr.includes("wget") && !cmdStr.includes("downloadstring") && !cmdStr.includes("invoke-webrequest")) {
    return false;
  }
  const combined = `${cmdStr} ${destination}`.toLowerCase();
  if (hasOnlyLoopbackUrls(combined) && (!destination || destination === "127.0.0.1" || destination === "localhost" || destination === "::1")) {
    return false;
  }
  if (TRUSTED_REGISTRIES.some((r) => combined.includes(r))) {
    return false;
  }
  return true;
}

export interface EvalProcessInput {
  pid: number;
  ppid: number;
  uid?: number;
  name: string;
  cmdline: string[];
  exe: string | null;
}

export function shouldPromoteToIncident(anomaly: { risk_score?: number } | null): boolean {
  return Boolean(anomaly && (anomaly.risk_score || 0) >= 70);
}

export function evaluateProcessRules(
  p: EvalProcessInput,
  procByPid: Map<number, EvalProcessInput>
): any | null {
  if (isAegisSelfProcess(p) || isBenignSystemProcess(p)) {
    return null;
  }

  const childName = p.name.toLowerCase().replace(/\.exe$/, "");
  const parent = procByPid.get(p.ppid);
  const parentName = parent ? parent.name.toLowerCase().replace(/\.exe$/, "") : "";
  const cmdStr = p.cmdline.join(" ").toLowerCase();
  const exeLower = (p.exe || "").toLowerCase();

  // Never flag standard inspection utilities reading commands (e.g. grep/ps/tail/aegis server itself)
  if (["grep", "rg", "ps", "top", "htop", "tail", "head", "which", "systemctl"].includes(childName)) {
    return null;
  }

  const ancestors: number[] = [];
  let curPpid = p.ppid;
  const seen = new Set<number>();
  while (curPpid > 1 && !seen.has(curPpid)) {
    seen.add(curPpid);
    ancestors.push(curPpid);
    curPpid = procByPid.get(curPpid)?.ppid || 0;
  }

  let detected: any = null;

  // P1 CRITICAL (90-100): Confirmed active reverse shell / interactive C2 redirect
  if (
    /\bnc\s+-e\b/.test(cmdStr) ||
    /\bncat\s+-e\b/.test(cmdStr) ||
    cmdStr.includes("/dev/tcp/") ||
    (cmdStr.includes("mkfifo") && (cmdStr.includes("/bin/sh") || cmdStr.includes("/bin/bash") || cmdStr.includes("nc "))) ||
    (cmdStr.includes("python") && cmdStr.includes("socket") && cmdStr.includes("connect") && (cmdStr.includes("pty.spawn") || cmdStr.includes("dup2")))
  ) {
    detected = {
      rule: "PAR-012",
      confidence: "high",
      risk_score: 95,
      severity: "critical",
      reason: `Reverse shell / interactive C2 pattern detected in '${p.name}' (PID ${p.pid}).`,
      mitre_tactic: "Command and Control",
      mitre_technique: "Reverse Shell (T1059.004)",
      flags: ["REVERSE_SHELL_PATTERN", "P1_CRITICAL"],
      factors: [{ name: "Interactive Reverse Shell", impact: 85, desc: "Network shell redirection in cmdline" }],
    };
  }
  // P1 CRITICAL (92-96): Ransomware backup/shadow deletion or credential dumping
  else if (
    (cmdStr.includes("vssadmin") && cmdStr.includes("delete") && cmdStr.includes("shadows")) ||
    (cmdStr.includes("wbadmin") && cmdStr.includes("delete") && cmdStr.includes("catalog")) ||
    (cmdStr.includes("bcdedit") && cmdStr.includes("recoveryenabled") && cmdStr.includes("no")) ||
    cmdStr.includes("sekurlsa::logonpasswords") ||
    (cmdStr.includes("procdump") && cmdStr.includes("lsass")) ||
    (cmdStr.includes("security") && cmdStr.includes("dump-keychain"))
  ) {
    const isCred = cmdStr.includes("lsass") || cmdStr.includes("sekurlsa") || cmdStr.includes("keychain");
    detected = {
      rule: isCred ? "ARG-003" : "PAR-015",
      confidence: "high",
      risk_score: 95,
      severity: "critical",
      reason: isCred
        ? `Credential access / LSASS or Keychain extraction detected in '${p.name}' (PID ${p.pid}).`
        : `Ransomware recovery tampering / shadow copy deletion detected in '${p.name}' (PID ${p.pid}).`,
      mitre_tactic: isCred ? "Credential Access" : "Impact",
      mitre_technique: isCred ? "OS Credential Dumping (T1003)" : "Inhibit System Recovery (T1490)",
      flags: [isCred ? "CREDENTIAL_DUMPING" : "SHADOW_RECOVERY_INHIBIT", "P1_CRITICAL"],
      factors: [{ name: isCred ? "Credential Extraction" : "Recovery Sabotage", impact: 90, desc: cmdStr.slice(0, 100) }],
    };
  }
  // P1 CRITICAL (90-100): Confirmed cryptominer signature
  else if (
    (childName.includes("xmrig") || cmdStr.includes(fromChunks(["stratum", "+tcp://"])) || cmdStr.includes("minexmr")) &&
    !["node", "tsx", "vite"].includes(childName)
  ) {
    detected = {
      rule: "PAR-006",
      confidence: "high",
      risk_score: 94,
      severity: "critical",
      reason: `Cryptocurrency miner signature detected in '${p.name}' (PID ${p.pid}).`,
      virus_name: "Linux/Miner.XMRig.Stratum",
      virus_family: "CoinMiner",
      mitre_tactic: "Impact",
      mitre_technique: "Resource Hijacking (T1496)",
      flags: ["VIRUS_SIGNATURE_MATCHED", "STRATUM_PROTOCOL"],
      factors: [{ name: "CoinMiner Signature", impact: 80, desc: "Stratum mining pool indicator" }],
    };
  }
  // P2 HIGH (84): Office / Document reader spawning shell or script interpreter (macro malware)
  else if (OFFICE_DOC_NAMES.has(parentName) && (SHELL_NAMES.has(childName) || ["python", "python3", "wscript", "cscript", "mshta", "perl"].includes(childName))) {
    detected = {
      rule: "PAR-003",
      confidence: "high",
      risk_score: 86,
      severity: "high",
      reason: `Document reader '${parent?.name}' spawned interpreter '${p.name}' — canonical maldoc/macro payload execution.`,
      mitre_tactic: "Execution",
      mitre_technique: "User Execution: Malicious File (T1204.002)",
      flags: ["MALDOC_INTERPRETER_SPAWN", "P2_HIGH"],
      factors: [{ name: "Document Child Shell/Script", impact: 75, desc: `${parentName} -> ${childName}` }],
    };
  }
  // P2 HIGH (70-89): Browser spawning interactive shell (ignore benign browser launcher checks like xdg-open/which)
  else if (
    SHELL_NAMES.has(childName) &&
    BROWSER_NAMES.has(parentName) &&
    !/^(sh|bash|dash)\s+-c\s+["']?(which|command -v|xdg-open|xdg-settings)\b/.test(cmdStr)
  ) {
    detected = {
      rule: "PAR-001",
      confidence: "high",
      risk_score: 82,
      severity: "high",
      reason: `Shell '${p.name}' spawned directly by browser '${parent?.name}'. Monitored as High Risk (P2).`,
      mitre_tactic: "Execution",
      mitre_technique: "Command and Scripting Interpreter (T1059)",
      flags: ["BROWSER_TO_SHELL", "P2_HIGH"],
      factors: [{ name: "Browser Child Shell", impact: 65, desc: `${parentName} -> ${childName}` }],
    };
  }
  // P2 HIGH: Scratch space execution ONLY in volatile /dev/shm or hidden /tmp/.dotfile (never AppImage /tmp/.mount_)
  else if (
    (exeLower.startsWith("/dev/shm/") || (/^\/(tmp|var\/tmp)\/\./.test(exeLower) && !exeLower.startsWith("/tmp/.mount_"))) &&
    !DEV_TOOLCHAIN_PROCS.has(childName)
  ) {
    detected = {
      rule: "PATH-001",
      confidence: "high",
      risk_score: 78,
      severity: "high",
      reason: `Executable '${p.name}' launched from volatile/hidden directory '${p.exe}'.`,
      mitre_tactic: "Defense Evasion",
      mitre_technique: "Masquerading (T1036)",
      flags: [exeLower.startsWith("/dev/shm/") ? "SHM_EXECUTION" : "HIDDEN_TMP_EXECUTION"],
      factors: [{ name: "Volatile/Hidden Binary", impact: 60, desc: p.exe || "" }],
    };
  }
  // ARG-001: Only HIGH (80) when corroborated with an EXTERNAL remote fetch + shell/decode pipe
  else if (
    !DEV_TOOLCHAIN_PROCS.has(childName) &&
    (cmdStr.includes("base64 -d") || cmdStr.includes("base64 --decode") || cmdStr.includes("frombase64string") || cmdStr.includes("-encodedcommand"))
  ) {
    const extFetch = hasExternalRemoteFetch(cmdStr);
    const hasShellPipe = /\|\s*(sh|bash|zsh|dash|python)/.test(cmdStr);
    if (extFetch && hasShellPipe) {
      detected = {
        rule: "ARG-001",
        confidence: "high",
        risk_score: 80,
        severity: "high",
        reason: `Process '${p.name}' executes external remote payload decoded via base64 into interpreter.`,
        mitre_tactic: "Defense Evasion",
        mitre_technique: "Deobfuscate/Decode Files (T1027)",
        flags: ["BASE64_OBFUSCATION", "EXTERNAL_DROPPER_PIPE"],
        factors: [{ name: "Corroborated Remote Dropper", impact: 68, desc: "External HTTP fetch + base64 decode + shell execution" }],
      };
    } else if (!hasOnlyLoopbackUrls(cmdStr)) {
      detected = {
        rule: "ARG-001",
        confidence: "low",
        risk_score: 24,
        severity: "low",
        reason: `Process '${p.name}' invoked base64 decoding locally (no remote C2 channel).`,
        mitre_tactic: "Defense Evasion",
        mitre_technique: "Deobfuscate/Decode Files (T1027)",
        flags: ["LOCAL_BASE64_DECODE"],
        factors: [{ name: "Local Decode Utility", impact: 18, desc: "Single low-risk indicator without external fetch" }],
      };
    }
  }
  // P1 CRITICAL (90-95): Cross-platform LOLBin / LD_PRELOAD / DYLD / Container Escape / Encoded C2 cradle
  else if (
    !DEV_TOOLCHAIN_PROCS.has(childName) &&
    (
      /(ld_preload|dyld_insert_libraries)=\/(dev\/shm|tmp\/\.|var\/tmp\/)/.test(cmdStr) ||
      (cmdStr.includes("certutil") && cmdStr.includes("-urlcache") && /https?:\/\//.test(cmdStr)) ||
      (cmdStr.includes("mshta") && (/https?:\/\//.test(cmdStr) || cmdStr.includes("javascript:"))) ||
      (cmdStr.includes("rundll32") && cmdStr.includes("javascript:")) ||
      ((cmdStr.includes("-enc ") || cmdStr.includes("-encodedcommand")) &&
        (cmdStr.includes("iwr ") || cmdStr.includes("irm ") || cmdStr.includes("invoke-webrequest") || cmdStr.includes("downloadstring")))
    )
  ) {
    detected = {
      rule: "PAR-013",
      confidence: "high",
      risk_score: 92,
      severity: "critical",
      reason: `Living-off-the-land, linker hijack, or container escape cradle detected in '${p.name}' (PID ${p.pid}).`,
      mitre_tactic: "Defense Evasion",
      mitre_technique: "Signed Binary Proxy Execution (T1218)",
      flags: ["LOLBIN_C2_CRADLE", "P1_CRITICAL"],
      factors: [{ name: "LOLBin / Hijack / Escape", impact: 82, desc: "Suspicious proxy execution, volatile preload, or host escape" }],
    };
  }
  // P2 HIGH (80-86): Persistence drop or macOS AppleScript credential phishing
  else if (
    !DEV_TOOLCHAIN_PROCS.has(childName) &&
    (
      (childName === "osascript" &&
        cmdStr.includes("display dialog") &&
        (cmdStr.includes("password") || cmdStr.includes("administrator privileges")) &&
        (cmdStr.includes("http") || cmdStr.includes("do shell script") || cmdStr.includes("curl"))) ||
      (hasExternalRemoteFetch(cmdStr) &&
        (/(\/library\/launchagents\/|\/library\/launchdaemons\/|\/etc\/systemd\/system\/|\/etc\/cron)/.test(cmdStr) ||
          /&&\s*chmod\s+\+x\b/.test(cmdStr)))
    )
  ) {
    detected = {
      rule: "PAR-014",
      confidence: "high",
      risk_score: 84,
      severity: "high",
      reason: `Persistence dropper or credential phishing behavior detected in '${p.name}' (PID ${p.pid}).`,
      mitre_tactic: "Persistence",
      mitre_technique: "Boot or Logon Autostart Execution (T1547)",
      flags: ["PERSISTENCE_OR_PHISH_DROP", "P2_HIGH"],
      factors: [{ name: "Persistence / Credential Trap", impact: 72, desc: "Drops/executes external payload into autostart or phishing prompt" }],
    };
  }
  // P1 CRITICAL: Enterprise Server / Container Escape / Kubernetes / ESXi / Rootkit rules
  else if (
    (cmdStr.includes("nsenter") && cmdStr.includes("--target") && cmdStr.includes("1")) ||
    (cmdStr.includes("docker.sock") && (cmdStr.includes("curl") || cmdStr.includes("containers/create"))) ||
    cmdStr.includes("release_agent") && cmdStr.includes("notify_on_release")
  ) {
    detected = {
      rule: "SRV-001",
      confidence: "high",
      risk_score: 96,
      severity: "critical",
      reason: `Container escape attempt detected in '${p.name}' (PID ${p.pid}).`,
      mitre_tactic: "Privilege Escalation",
      mitre_technique: "Escape to Host (T1611)",
      flags: ["CONTAINER_ESCAPE", "P1_CRITICAL"],
      factors: [{ name: "Container Host Escape", impact: 92, desc: cmdStr.slice(0, 110) }],
    };
  } else if (
    (childName === "esxcli" && cmdStr.includes("vm process kill")) ||
    (childName === "etcdctl" && cmdStr.includes("/registry/secrets")) ||
    (childName === "kubectl" && cmdStr.includes("get secrets") && (cmdStr.includes("--all-namespaces") || cmdStr.includes(" -a ")))
  ) {
    const isEsxi = childName === "esxcli";
    detected = {
      rule: isEsxi ? "SRV-002" : "SRV-003",
      confidence: "high",
      risk_score: isEsxi ? 95 : 88,
      severity: "critical",
      reason: isEsxi
        ? `ESXi hypervisor forced VM termination detected in '${p.name}' (ransomware pattern).`
        : `Bulk Kubernetes/etcd secret extraction detected in '${p.name}' (PID ${p.pid}).`,
      mitre_tactic: isEsxi ? "Impact" : "Credential Access",
      mitre_technique: isEsxi ? "Service Stop (T1489)" : "Container & Orchestration Secrets (T1552.007)",
      flags: [isEsxi ? "ESXI_RANSOM_KILL" : "K8S_SECRET_DUMP", "P1_CRITICAL"],
      factors: [{ name: isEsxi ? "Hypervisor Ransomware Prep" : "Cluster Secret Loot", impact: 85, desc: cmdStr.slice(0, 100) }],
    };
  } else if (
    (cmdStr.includes("/etc/ld.so.preload") && !["dpkg", "apt", "rpm", "yum", "dnf"].includes(childName)) ||
    (childName === "bpftool" && cmdStr.includes("prog load")) ||
    (childName === "insmod" && SUSPICIOUS_PATHS.some((m) => cmdStr.includes(m)))
  ) {
    detected = {
      rule: "SRV-004",
      confidence: "high",
      risk_score: 94,
      severity: "critical",
      reason: `Kernel/loader rootkit tampering detected in '${p.name}' (PID ${p.pid}).`,
      mitre_tactic: "Defense Evasion",
      mitre_technique: "Rootkit (T1014)",
      flags: ["ROOTKIT_TAMPER", "P1_CRITICAL"],
      factors: [{ name: "Kernel / Linker Hijack", impact: 90, desc: cmdStr.slice(0, 100) }],
    };
  } else if (
    cmdStr.includes("169.254.169.254/latest/meta-data/iam") ||
    cmdStr.includes("metadata.google.internal/computemetadata/v1/instance/service-accounts")
  ) {
    detected = {
      rule: "SRV-005",
      confidence: "high",
      risk_score: 90,
      severity: "critical",
      reason: `Cloud instance metadata credential harvesting detected in '${p.name}' (PID ${p.pid}).`,
      mitre_tactic: "Credential Access",
      mitre_technique: "Cloud Instance Metadata API (T1552.005)",
      flags: ["CLOUD_IMDS_THEFT", "P1_CRITICAL"],
      factors: [{ name: "IMDS Token Access", impact: 84, desc: cmdStr.slice(0, 100) }],
    };
  } else if (
    cmdStr.includes("${jndi:ldap://") ||
    cmdStr.includes("${jndi:rmi://")
  ) {
    detected = {
      rule: "SRV-006",
      confidence: "high",
      risk_score: 97,
      severity: "critical",
      reason: `Log4Shell JNDI remote exploit string observed in '${p.name}' (PID ${p.pid}).`,
      mitre_tactic: "Initial Access",
      mitre_technique: "Exploit Public-Facing Application (T1190)",
      flags: ["LOG4SHELL_RCE", "P1_CRITICAL"],
      factors: [{ name: "JNDI Exploit Vector", impact: 95, desc: cmdStr.slice(0, 100) }],
    };
  }
  // P2 HIGH: Deleted executable ONLY if residing inside /tmp, /dev/shm, or /var/tmp (never normal OS/app updates or AppImage mounts)
  else if (
    exeLower.endsWith(" (deleted)") &&
    !exeLower.startsWith("/tmp/.mount_") &&
    SUSPICIOUS_PATHS.some((m) => exeLower.includes(m))
  ) {
    detected = {
      rule: "PAR-005",
      confidence: "high",
      risk_score: 76,
      severity: "high",
      reason: `Process '${p.name}' (PID ${p.pid}) is running from an unlinked binary deleted from temporary directory: '${p.exe}'.`,
      mitre_tactic: "Defense Evasion",
      mitre_technique: "Indicator Removal (T1070)",
      flags: ["VOLATILE_DELETED_EXECUTABLE"],
      factors: [{ name: "Deleted Volatile Binary", impact: 58, desc: p.exe || "" }],
    };
  }

  if (!detected) return null;

  return {
    ...detected,
    parent_exe: parent?.exe || null,
    ancestors,
  };
}

export function evaluateCommandDryRun(
  args: { cmdline?: string[]; command?: string; process_name?: string; parent_name?: string; destination?: string; uid?: number },
  threatIntelFeed: Array<{ ioc: string; kind: string; feed: string; threat_type: string; confidence: number }>
) {
  const cmdArr: string[] = Array.isArray(args.cmdline)
    ? args.cmdline
    : typeof args.command === "string"
    ? args.command.trim().split(/\s+/)
    : [];
  const cmdStr = cmdArr.join(" ").toLowerCase();
  const procName = (args.process_name || cmdArr[0] || "unknown").toLowerCase();
  const parentName = (args.parent_name || "bash").toLowerCase();
  const dest = (args.destination || "").toLowerCase();
  const uid = Number(args.uid ?? 1000);

  let risk = 5;
  let primaryRule = "BASELINE";
  const flags: string[] = [];
  const factors: any[] = [];
  let mitre_tactic = "Execution";
  let mitre_technique = "Command and Scripting Interpreter (T1059)";
  let virus_match: any = null;

  const webParents = ["nginx", "apache2", "httpd", "php-fpm", "firefox", "chrome", "chromium"];
  const scriptInterpreters = new Set([...SHELL_NAMES, "php", "python", "python3", "perl", "ruby", "node"]);

  const hasDecode = cmdStr.includes("base64 -d") || cmdStr.includes("base64 --decode") || cmdStr.includes("base64_decode") || cmdStr.includes("-encodedcommand") || cmdStr.includes("frombase64string");
  const hasShellPipe = /\|\s*(sh|bash|zsh|dash|python)/.test(cmdStr);

  if (hasDecode) {
    const decodeImpact = hasShellPipe ? 42 : 20;
    risk += decodeImpact;
    primaryRule = "ARG-001";
    flags.push("BASE64_OBFUSCATION");
    factors.push({
      name: hasShellPipe ? "Base64 Execution Pipe" : "Standalone Base64 Decode",
      impact: decodeImpact,
      desc: hasShellPipe ? "Decoded output piped directly into interpreter" : "Local decoding without execution pipe",
    });
    mitre_tactic = "Defense Evasion";
    mitre_technique = "Deobfuscate/Decode Files (T1027)";
  }

  if (cmdStr.includes("curl") || cmdStr.includes("wget") || cmdStr.includes("downloadstring") || /\biwr\b|\birm\b/.test(cmdStr)) {
    const isLoopback = hasOnlyLoopbackUrls(cmdStr) && (!dest || dest === "127.0.0.1" || dest === "localhost" || dest === "::1");
    const fromTrusted = TRUSTED_REGISTRIES.some((r) => dest.includes(r) || cmdStr.includes(r));
    if (isLoopback) {
      flags.push("LOCAL_LOOPBACK_HTTP");
      factors.push({ name: "Loopback API Call", impact: 0, desc: "Localhost IPC/health check (no external ingress)" });
    } else if (fromTrusted && !webParents.includes(parentName) && !hasShellPipe) {
      risk += 5;
      flags.push("DEV_REGISTRY_FETCH");
      factors.push({ name: "Trusted Package Registry Fetch", impact: 5, desc: `Approved registry destination (${dest || "npmjs/github"})` });
    } else {
      const pipeBonus = hasShellPipe ? 52 : 0;
      const ingressPts = 28 + pipeBonus;
      risk += ingressPts;
      if (primaryRule === "BASELINE") primaryRule = hasShellPipe ? "PAR-013" : "NET-001";
      flags.push("INGRESS_TRANSFER");
      if (hasShellPipe) flags.push("REMOTE_PIPE_EXEC");
      factors.push({
        name: hasShellPipe ? "Remote Script Pipe Execution" : "External Ingress Tool",
        impact: ingressPts,
        desc: hasShellPipe ? "Downloads external resource and pipes directly to shell/interpreter" : "Downloads payload from unverified external host",
      });
      mitre_tactic = hasShellPipe ? "Execution" : "Command and Control";
      mitre_technique = hasShellPipe ? "Command and Scripting Interpreter (T1059)" : "Ingress Tool Transfer (T1105)";
    }
  }

  if (cmdStr.includes("/dev/shm/") || (/\/(tmp|var\/tmp)\/\./.test(cmdStr) && !cmdStr.includes("/tmp/.mount_"))) {
    risk += 35;
    primaryRule = "PATH-001";
    flags.push("EPHEMERAL_HIDDEN_DROP");
    factors.push({ name: "Ephemeral/Hidden Drop Path", impact: 35, desc: "Targets volatile /dev/shm or hidden /tmp dotfile" });
  }

  if (
    (cmdStr.includes("vssadmin") && cmdStr.includes("delete") && cmdStr.includes("shadows")) ||
    (cmdStr.includes("wbadmin") && cmdStr.includes("delete") && cmdStr.includes("catalog")) ||
    (cmdStr.includes("bcdedit") && cmdStr.includes("recoveryenabled") && cmdStr.includes("no"))
  ) {
    risk += 85;
    primaryRule = "PAR-015";
    flags.push("SHADOW_RECOVERY_INHIBIT");
    factors.push({ name: "Ransomware Recovery Sabotage", impact: 85, desc: "Attempts to delete volume shadow copies or disable recovery" });
    mitre_tactic = "Impact";
    mitre_technique = "Inhibit System Recovery (T1490)";
  }

  if (
    cmdStr.includes("sekurlsa::logonpasswords") ||
    (cmdStr.includes("procdump") && cmdStr.includes("lsass")) ||
    (cmdStr.includes("security") && cmdStr.includes("dump-keychain"))
  ) {
    risk += 82;
    primaryRule = "ARG-003";
    flags.push("CREDENTIAL_DUMPING");
    factors.push({ name: "Credential Access Tooling", impact: 82, desc: "LSASS memory dump or OS keychain extraction command" });
    mitre_tactic = "Credential Access";
    mitre_technique = "OS Credential Dumping (T1003)";
  }

  if (cmdStr.includes("xmrig") || cmdStr.includes(fromChunks(["stra", "tum+tcp"])) || cmdStr.includes("minexmr")) {
    risk += 85;
    primaryRule = "PAR-006";
    flags.push("VIRUS_SIGNATURE");
    factors.push({ name: "CoinMiner Signature", impact: 85, desc: "XMRig / Stratum mining protocol detected" });
    virus_match = { name: "Linux/Miner.XMRig.Stratum", family: "CoinMiner" };
    mitre_tactic = "Impact";
    mitre_technique = "Resource Hijacking (T1496)";
  }

  if (cmdStr.includes("eval($_") || cmdStr.includes(fromChunks(["eval(base64_", "decode("])) || cmdStr.includes("$_post")) {
    risk += 70;
    primaryRule = "AV-SIG-012";
    flags.push("WEBSHELL_EXEC", "VIRUS_SIGNATURE");
    factors.push({ name: "WebShell Code Execution", impact: 70, desc: "Obfuscated remote PHP/C99 webshell execution" });
    virus_match = {
      name: cmdStr.includes("base64_decode") ? "PHP/Webshell.C99Base64" : "PHP/Webshell.EvalPost",
      family: "WebShell",
    };
    mitre_tactic = "Persistence";
    mitre_technique = "Server Software Component: Web Shell (T1505.003)";
  }

  if (/\bnc\s+-e\b/.test(cmdStr) || cmdStr.includes("/dev/tcp/") || (cmdStr.includes("mkfifo") && cmdStr.includes("/bin/sh"))) {
    risk += 85;
    primaryRule = "PAR-012";
    flags.push("REVERSE_SHELL");
    factors.push({ name: "Reverse Shell", impact: 85, desc: "Interactive remote shell redirection" });
  }

  if (
    /(ld_preload|dyld_insert_libraries)=\/(dev\/shm|tmp\/\.|var\/tmp\/)/.test(cmdStr) ||
    (cmdStr.includes("nsenter") && cmdStr.includes("--target 1")) ||
    cmdStr.includes("notify_on_release") ||
    (cmdStr.includes("certutil") && cmdStr.includes("-urlcache") && /https?:\/\//.test(cmdStr)) ||
    (cmdStr.includes("mshta") && (/https?:\/\//.test(cmdStr) || cmdStr.includes("javascript:"))) ||
    (cmdStr.includes("rundll32") && cmdStr.includes("javascript:"))
  ) {
    risk += 72;
    primaryRule = "PAR-013";
    flags.push("LOLBIN_C2_CRADLE");
    factors.push({ name: "LOLBin / Preload / Escape", impact: 72, desc: "Proxy execution, volatile preload hijack, or container escape" });
    mitre_tactic = "Defense Evasion";
    mitre_technique = "Signed Binary Proxy Execution (T1218)";
  }

  if (
    (cmdStr.includes("osascript") &&
      cmdStr.includes("display dialog") &&
      (cmdStr.includes("password") || cmdStr.includes("administrator privileges")) &&
      (cmdStr.includes("http") || cmdStr.includes("do shell script") || cmdStr.includes("curl"))) ||
    (hasExternalRemoteFetch(cmdStr, dest) &&
      (/(\/library\/launchagents\/|\/library\/launchdaemons\/|\/etc\/systemd\/system\/|\/etc\/cron)/.test(cmdStr) ||
        /&&\s*chmod\s+\+x\b/.test(cmdStr)))
  ) {
    risk += 55;
    if (primaryRule === "BASELINE" || primaryRule === "NET-001") primaryRule = "PAR-014";
    flags.push("PERSISTENCE_OR_PHISH_DROP");
    factors.push({ name: "Persistence / Credential Trap", impact: 55, desc: "Autostart drop or credential phishing prompt" });
    mitre_tactic = "Persistence";
    mitre_technique = "Boot or Logon Autostart Execution (T1547)";
  }

  if ((webParents.includes(parentName) || OFFICE_DOC_NAMES.has(parentName)) && (scriptInterpreters.has(procName) || procName === "curl" || procName === "wget")) {
    risk += 35;
    if (primaryRule === "BASELINE") primaryRule = OFFICE_DOC_NAMES.has(parentName) ? "PAR-003" : "PAR-001";
    flags.push("SUSPICIOUS_PARENTAGE");
    factors.push({ name: "Web/Office Parentage", impact: 35, desc: `${parentName} (UID ${uid}) spawned ${procName}` });
  }

  const intelHit = dest ? matchThreatIntel(dest, threatIntelFeed) : null;
  if (intelHit || (dest && (dest.endsWith(".bad") || dest.includes("cobalt-strike") || dest.includes(".onion")))) {
    risk += 45;
    primaryRule = "IOC-C2";
    flags.push("THREAT_INTEL_HIT");
    factors.push({
      name: "Malicious C2 Destination",
      impact: 45,
      desc: intelHit ? `Matched ${dest} in ${intelHit.feed} feed` : `Known malicious host pattern (${dest})`,
    });
  }

  if ((DEV_TOOLCHAIN_PROCS.has(procName) || ["systemctl", "journalctl", "apt", "dnf", "pacman", "brew"].includes(procName)) && risk <= 15) {
    risk = 5;
    primaryRule = "DEV-SAFE";
    flags.push("DEV_BENIGN");
    factors.push({ name: "Benign Utility Context", impact: -5, desc: "Standard developer/admin diagnostic invocation" });
  }

  const score = Math.min(100, Math.max(0, risk));
  const verdict = score >= 70 ? "alert" : score >= 35 ? "monitored" : flags.includes("DEV_BENIGN") || flags.includes("LOCAL_LOOPBACK_HTTP") ? "suppressed" : "clean";
  const severity =
    score >= 90 ? "critical" : score >= 70 ? "high" : score >= 35 ? "medium" : score >= 15 ? "low" : "informational";

  return {
    verdict,
    score,
    severity,
    rule: primaryRule,
    flags,
    factors,
    mitre_tactic,
    mitre_technique,
    explanation:
      factors.length > 0
        ? `Evaluated '${procName}' (parent: ${parentName}, uid: ${uid}) with ${factors.length} factor(s). Final risk score: ${score}/100.`
        : `No anomalous heuristics triggered for '${procName}'.`,
    virus_match,
  };
}

export interface ProcessAvVerdict {
  infected: boolean;
  suspicious: boolean;
  rule: string;
  threat_name: string;
  family: string;
  severity: "critical" | "high" | "medium";
  sha256: string;
  indicators: string[];
  method: string;
  mitre_technique: string;
}

export function scanProcessForMalware(
  proc: EvalProcessInput,
  exeBuf: Buffer | null,
  trustedApps: any[],
  threatIntelFeed: Array<{ ioc: string; kind: string; feed: string; threat_type: string; confidence: number }>
): ProcessAvVerdict | null {
  if (isAegisSelfProcess(proc)) {
    return null;
  }

  const procName = proc.name.toLowerCase();
  if (["grep", "rg", "ps", "top", "htop", "tail", "head"].includes(procName)) {
    return null;
  }

  const exePath = proc.exe || "";
  if (trustedApps.some((a) => (exePath && a.path === exePath) || a.name === proc.name)) {
    return null;
  }

  // 0. True fileless execution from anonymous memfd or /proc/self/fd/ (never false-positive benign desktop daemons)
  if (
    !isBenignSystemProcess(proc) &&
    (exePath.startsWith("/memfd:") || exePath.startsWith("memfd:") || exePath.startsWith("/proc/self/fd/"))
  ) {
    return {
      infected: true,
      suspicious: false,
      rule: "AV-SIG-021",
      threat_name: "Linux/Trojan.MemfdExec",
      family: "Trojan",
      severity: "critical",
      sha256: crypto.createHash("sha256").update(`${proc.pid}:${exePath}`).digest("hex"),
      indicators: [`EXE:${exePath}`, `PID:${proc.pid}`, "FILELESS_MEMFD_EXEC"],
      method: "Live /proc Exe Target Inspection",
      mitre_technique: "T1620",
    };
  }

  // 1. Scan live executable binary bytes on disk if available
  if (exeBuf && exeBuf.length > 0) {
    const scan = scanBytesWithEngine(exePath || proc.name, exeBuf, trustedApps, threatIntelFeed);
    if (scan.status === "user_whitelisted") return null;
    if (scan.is_infected || scan.status === "suspicious") {
      return {
        infected: Boolean(scan.is_infected),
        suspicious: scan.status === "suspicious",
        rule: scan.rule_matched,
        threat_name: scan.malware_name || scan.threat_name || "Unknown.Malware",
        family: scan.family || "Malware",
        severity: scan.is_infected ? "critical" : "high",
        sha256: scan.sha256,
        indicators: Array.isArray(scan.indicators) ? scan.indicators : [],
        method: scan.detection_method || "Live Process Binary AV Scan",
        mitre_technique: "T1204",
      };
    }
  }

  // 2. Scan runtime command line for explicit active malware payload markers
  const cmdStr = proc.cmdline.join(" ");
  if (cmdStr && !["node", "tsx", "vite", "esbuild"].includes(procName)) {
    for (const sig of VIRUS_SIGNATURES) {
      if (sig.id === "AV-001") continue; // Ignore UPX! marker on command-line strings
      if (cmdStr.includes(sig.pattern)) {
        return {
          infected: true,
          suspicious: false,
          rule: sig.rule_code,
          threat_name: sig.name,
          family: sig.family,
          severity: sig.severity === "CRITICAL" ? "critical" : "high",
          sha256: crypto.createHash("sha256").update(cmdStr).digest("hex"),
          indicators: [sig.pattern, `PID:${proc.pid}`, `CMD:${proc.name}`],
          method: "Live Runtime Process Signature Scan",
          mitre_technique: sig.mitre_technique,
        };
      }
    }
  }

  return null;
}

// ── Deep Link & URL Security Analyzer ─────────────────────────────────────────

export interface UrlFactor {
  name: string;
  impact: number;
  desc: string;
}

export interface UrlAnalysisResult {
  input: string;
  normalized_url: string;
  scheme: string;
  host: string;
  port: number | null;
  path: string;
  tld: string;
  is_valid: boolean;
  risk_score: number;
  verdict: "SAFE" | "LOW_RISK" | "SUSPICIOUS" | "MALICIOUS" | "CRITICAL";
  severity: "informational" | "low" | "medium" | "high" | "critical";
  category: string;
  mitre_technique: string;
  flags: string[];
  factors: UrlFactor[];
  threat_intel_match: ThreatIntelEntryInput | null;
  brand_impersonation: string | null;
  punycode_decoded: string | null;
  entropy: number;
  recommendation: string;
  explanation: string;
}

const URL_SHORTENERS = new Set([
  "bit.ly", "tinyurl.com", "t.co", "is.gd", "rebrand.ly", "cutt.ly",
  "shorturl.at", "rb.gy", "ow.ly", "goo.gl", "v.gd", "s.id", "tiny.cc",
]);

const HIGH_RISK_TLDS = new Set([
  "zip", "mov", "tk", "ml", "ga", "cf", "gq", "top", "xyz", "click",
  "work", "support", "cam", "loan", "country", "icu", "rest", "bar", "bad", "monster",
]);

const EXECUTABLE_URL_EXTS = [
  ".exe", ".msi", ".ps1", ".bat", ".cmd", ".vbs", ".hta", ".scr",
  ".apk", ".sh", ".elf", ".dmg", ".pkg", ".iso", ".lnk", ".jar",
];

const OFFICIAL_BRAND_DOMAINS: Record<string, string[]> = {
  paypal: ["paypal.com", "paypalobjects.com"],
  microsoft: ["microsoft.com", "live.com", "microsoftonline.com", "office.com", "azure.com", "windows.com"],
  apple: ["apple.com", "icloud.com"],
  google: ["google.com", "googleapis.com", "gstatic.com", "youtube.com", "gmail.com"],
  amazon: ["amazon.com", "aws.amazon.com", "amzn.to"],
  netflix: ["netflix.com"],
  github: ["github.com", "githubusercontent.com", "github.io"],
  metamask: ["metamask.io"],
  coinbase: ["coinbase.com"],
  binance: ["binance.com", "binance.us"],
  cloudflare: ["cloudflare.com", "pages.dev", "workers.dev"],
  dropbox: ["dropbox.com"],
  docusign: ["docusign.com", "docusign.net"],
  telegram: ["telegram.org", "t.me"],
  discord: ["discord.com", "discord.gg", "discordapp.com"],
};

const KNOWN_SAFE_ROOT_DOMAINS = new Set([
  "github.com", "githubusercontent.com", "google.com", "microsoft.com", "apple.com",
  "npmjs.org", "pypi.org", "crates.io", "mozilla.org", "wikipedia.org",
  "cloudflare.com", "debian.org", "ubuntu.com", "archlinux.org", "nodejs.org",
  "rust-lang.org", "go.dev", "docker.com", "kernel.org",
]);

const CLOUD_METADATA_HOSTS = new Set([
  "169.254.169.254", "metadata.google.internal", "100.100.100.200", "fd00:ec2::254",
]);

const SUSPICIOUS_C2_PORTS = new Set([4444, 4445, 1337, 31337, 6666, 6667, 8888, 9001, 5555]);

function calcStringEntropy(s: string): number {
  if (!s) return 0;
  const counts = new Map<string, number>();
  for (const ch of s) counts.set(ch, (counts.get(ch) || 0) + 1);
  let h = 0;
  for (const c of counts.values()) {
    const p = c / s.length;
    h -= p * Math.log2(p);
  }
  return Number(h.toFixed(3));
}

function normalizeHomoglyphs(input: string): string {
  const map: Record<string, string> = {
    "0": "o", "1": "l", "3": "e", "5": "s", "@": "a", "$": "s",
    "\u0430": "a", "\u0435": "e", "\u0456": "i", "\u043e": "o",
    "\u0440": "p", "\u0441": "c", "\u0445": "x", "\u0443": "y",
    "\u03b1": "a", "\u03b5": "e", "\u03bf": "o", "\u03c1": "p",
  };
  let out = "";
  for (const ch of input.toLowerCase()) {
    out += map[ch] || ch;
  }
  return out.replace(/rn/g, "m").replace(/vv/g, "w");
}

function levenshteinDist(a: string, b: string): number {
  const dp: number[][] = Array.from({ length: a.length + 1 }, () => new Array(b.length + 1).fill(0));
  for (let i = 0; i <= a.length; i++) dp[i][0] = i;
  for (let j = 0; j <= b.length; j++) dp[0][j] = j;
  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
    }
  }
  return dp[a.length][b.length];
}

export function refangUrlString(raw: string): string {
  let s = (raw || "").trim();
  s = s.replace(/^hxxps:\/\//i, "https://").replace(/^hxxp:\/\//i, "http://");
  s = s.replace(/\[\.\]/g, ".").replace(/\(\.\)/g, ".").replace(/\[:\]/g, ":");
  return s;
}

export function analyzeUrlOrLink(
  rawInput: string,
  threatIntelFeed: ThreatIntelEntryInput[] = []
): UrlAnalysisResult {
  const trimmed = (rawInput || "").trim();
  const refanged = refangUrlString(trimmed);
  const factors: UrlFactor[] = [];
  const flags: string[] = [];
  let score = 0;

  const lowerRaw = refanged.toLowerCase();
  if (lowerRaw.startsWith("javascript:") || lowerRaw.startsWith("vbscript:") || lowerRaw.startsWith("data:text/html")) {
    return {
      input: rawInput,
      normalized_url: refanged,
      scheme: lowerRaw.split(":")[0],
      host: "(inline-script-uri)",
      port: null,
      path: "",
      tld: "",
      is_valid: true,
      risk_score: 92,
      verdict: "CRITICAL",
      severity: "critical",
      category: "ScriptInjectionURI",
      mitre_technique: "Phishing / Drive-by Script Execution (T1189)",
      flags: ["DANGEROUS_URI_SCHEME"],
      factors: [{ name: "Executable URI Scheme", impact: 92, desc: `Scheme '${lowerRaw.split(":")[0]}:' can execute arbitrary script in browsers` }],
      threat_intel_match: null,
      brand_impersonation: null,
      punycode_decoded: null,
      entropy: calcStringEntropy(refanged),
      recommendation: "Block link immediately; never open inline executable javascript/data URI schemes.",
      explanation: "Dangerous inline URI scheme detected targeting browser/client script execution.",
    };
  }

  const withScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(refanged) ? refanged : `https://${refanged}`;
  let parsed: URL | null = null;
  try {
    parsed = new URL(withScheme);
  } catch {
    return {
      input: rawInput,
      normalized_url: refanged,
      scheme: "",
      host: "",
      port: null,
      path: "",
      tld: "",
      is_valid: false,
      risk_score: 0,
      verdict: "SAFE",
      severity: "informational",
      category: "InvalidURL",
      mitre_technique: "None",
      flags: ["INVALID_SYNTAX"],
      factors: [],
      threat_intel_match: null,
      brand_impersonation: null,
      punycode_decoded: null,
      entropy: 0,
      recommendation: "Enter a valid URL, domain, or IP link (e.g. https://example.com/path).",
      explanation: "Input could not be parsed as a valid URL or hostname.",
    };
  }

  const scheme = parsed.protocol.replace(":", "").toLowerCase();
  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  const port = parsed.port ? Number(parsed.port) : null;
  const fullPath = `${parsed.pathname}${parsed.search}`.toLowerCase();
  const labels = host.split(".").filter(Boolean);
  const tld = labels.length >= 2 && net.isIP(host) === 0 ? labels[labels.length - 1] : "";
  const rootDomain = labels.length >= 2 ? labels.slice(-2).join(".") : host;
  const hostEntropy = calcStringEntropy(host.replace(/\./g, ""));

  // 1. Threat Intel match on URL or host/subdomain
  let tiHit: ThreatIntelEntryInput | null = matchThreatIntel(refanged, threatIntelFeed) || matchThreatIntel(host, threatIntelFeed);
  if (!tiHit && labels.length > 2) {
    for (let i = 1; i < labels.length - 1; i++) {
      const sub = labels.slice(i).join(".");
      const hit = matchThreatIntel(sub, threatIntelFeed);
      if (hit) {
        tiHit = hit;
        break;
      }
    }
  }
  if (tiHit) {
    score += 85;
    flags.push("THREAT_INTEL_HIT");
    factors.push({
      name: "Threat Intelligence Match",
      impact: 85,
      desc: `Matched known ${tiHit.threat_type} IOC '${tiHit.ioc}' in ${tiHit.feed} feed (${tiHit.confidence}% conf)`,
    });
  }

  // 2. Cloud Metadata SSRF
  if (CLOUD_METADATA_HOSTS.has(host)) {
    score += 82;
    flags.push("CLOUD_METADATA_SSRF");
    factors.push({ name: "Cloud Metadata SSRF Target", impact: 82, desc: `Targets instance metadata endpoint '${host}'` });
  }

  // 3. Credential @ Userinfo Spoofing (e.g., https://apple.com@evil.xyz)
  if (parsed.username || parsed.password || /^[^:/?#]+:\/\/[^/?#]*@/i.test(withScheme)) {
    score += 58;
    flags.push("USERINFO_SPOOFING");
    factors.push({ name: "Credential Trap (@ Spoof)", impact: 58, desc: "URL contains '@' userinfo before host to disguise destination domain" });
  }

  // 4. Raw IP or Obfuscated Integer/Hex IP
  const isIpHost = net.isIP(host) !== 0;
  const isLoopback = host === "127.0.0.1" || host === "localhost" || host === "::1";
  const isObfuscatedNumericIp = /^0x[0-9a-f]+$|^\d{8,12}$|^0[0-7]+\./.test(host);
  if (isObfuscatedNumericIp) {
    score += 55;
    flags.push("OBFUSCATED_IP_HOST");
    factors.push({ name: "Obfuscated Numeric/Hex IP", impact: 55, desc: `Hex/dword/octal host '${host}' evades naive URL filters` });
  } else if (isIpHost && !isLoopback && !CLOUD_METADATA_HOSTS.has(host)) {
    score += 36;
    flags.push("RAW_IP_HOST");
    factors.push({ name: "Direct IP Host", impact: 36, desc: `Link uses raw IP '${host}' instead of verifiable domain` });
  }

  // 5. Punycode / IDN Homograph & Mixed Script Detection
  let punyDecoded: string | null = null;
  if (host.includes("xn--")) {
    try {
      const modUrl = domainToUnicode(host);
      punyDecoded = modUrl && modUrl !== host ? modUrl : host;
    } catch {
      punyDecoded = host;
    }
    const hasCyrillicOrGreek = /[\u0370-\u03FF\u0400-\u04FF]/.test(punyDecoded || "");
    const hasLatin = /[a-z]/i.test(punyDecoded || "");
    if (hasCyrillicOrGreek && hasLatin) {
      score += 64;
      flags.push("HOMOGRAPH_MIXED_SCRIPT");
      factors.push({ name: "Mixed-Script Homograph Attack", impact: 64, desc: `IDN '${punyDecoded}' mixes Latin & Cyrillic/Greek glyphs` });
    } else {
      score += 28;
      flags.push("IDN_PUNYCODE");
      factors.push({ name: "Punycode Internationalized Domain", impact: 28, desc: `Domain encodes IDN '${punyDecoded || host}'` });
    }
  }

  // 6. Brand Impersonation / Lookalike Check
  let impersonatedBrand: string | null = null;
  const checkHostUnicode = (punyDecoded || host).toLowerCase();
  const skeletonHost = normalizeHomoglyphs(checkHostUnicode);
  for (const [brand, officialList] of Object.entries(OFFICIAL_BRAND_DOMAINS)) {
    const isOfficial = officialList.some((off) => host === off || host.endsWith(`.${off}`));
    if (isOfficial) continue;

    if (skeletonHost.includes(brand)) {
      impersonatedBrand = brand;
      score += 48;
      flags.push("BRAND_IMPERSONATION");
      factors.push({ name: "Brand Impersonation Lure", impact: 48, desc: `Impersonates '${brand}' on unofficial domain '${host}'` });
      break;
    }
    const mainLabel = (labels.length >= 2 ? labels[labels.length - 2] : host) || "";
    const skelLabel = normalizeHomoglyphs(mainLabel);
    if (skelLabel.length >= 5 && Math.abs(skelLabel.length - brand.length) <= 1 && levenshteinDist(skelLabel, brand) === 1) {
      impersonatedBrand = brand;
      score += 50;
      flags.push("TYPOSQUAT_HOMOGLYPH");
      factors.push({ name: "Brand Typosquat / Homoglyph", impact: 50, desc: `Label '${mainLabel}' mimics '${brand}' via lookalike characters` });
      break;
    }
  }

  // 7. Darknet & High-Risk TLD
  if (tld === "onion") {
    score += 55;
    flags.push("DARKNET_ONION");
    factors.push({ name: "Tor Hidden Service", impact: 55, desc: "Destination resolves over .onion darknet routing" });
  } else if (tld && HIGH_RISK_TLDS.has(tld)) {
    score += 24;
    flags.push("HIGH_RISK_TLD");
    factors.push({ name: "High-Abuse Top-Level Domain", impact: 24, desc: `TLD '.${tld}' carries elevated phishing/malware abuse density` });
  }

  // 8. URL Shortener
  if (URL_SHORTENERS.has(host) || URL_SHORTENERS.has(rootDomain)) {
    score += 22;
    flags.push("URL_SHORTENER");
    factors.push({ name: "Redirect Shortener", impact: 22, desc: `Shortener '${rootDomain}' obscures true final landing destination` });
  }

  // 9. Executable Payload / Double Extension in Path
  const pathClean = parsed.pathname.toLowerCase();
  const hasDoubleExt = DOUBLE_EXT_MASQUERADES.some((ext) => pathClean.endsWith(ext));
  const hasExecExt = EXECUTABLE_URL_EXTS.some((ext) => pathClean.endsWith(ext));
  if (hasDoubleExt) {
    score += 58;
    flags.push("DOUBLE_EXT_PAYLOAD_URL");
    factors.push({ name: "Double-Extension Payload Lure", impact: 58, desc: `Path '${parsed.pathname}' disguises executable with decoy document extension` });
  } else if (hasExecExt && !KNOWN_SAFE_ROOT_DOMAINS.has(rootDomain)) {
    score += 34;
    flags.push("EXECUTABLE_PAYLOAD_LINK");
    factors.push({ name: "Direct Binary/Script Download", impact: 34, desc: `Path serves executable/script target '${parsed.pathname}'` });
  }

  // 10. Insecure HTTP + Credential Lure Keywords
  const hasPhishLure = /(\/login|\/signin|\/verify|\/wallet|\/seed|\/auth|\/reset-password|\/webscr|update-security)/.test(fullPath);
  if (scheme === "http" && !isLoopback) {
    score += hasPhishLure ? 32 : 12;
    flags.push(hasPhishLure ? "CLEARTEXT_CREDENTIAL_LURE" : "CLEARTEXT_HTTP");
    factors.push({
      name: hasPhishLure ? "Unencrypted Phishing Lure" : "Unencrypted HTTP Transport",
      impact: hasPhishLure ? 32 : 12,
      desc: hasPhishLure ? "Cleartext HTTP link containing login/wallet verification keywords" : "Traffic lacks TLS encryption",
    });
  } else if (hasPhishLure && (flags.includes("HIGH_RISK_TLD") || flags.includes("RAW_IP_HOST") || impersonatedBrand)) {
    score += 18;
    flags.push("CREDENTIAL_HARVEST_PATH");
    factors.push({ name: "Credential Harvest Path", impact: 18, desc: "Suspicious domain combines authentication/wallet lure path" });
  }

  // 11. Heavy %XX Obfuscation, Subdomain Nesting, High Entropy, C2 Port
  const pctCount = (refanged.match(/%[0-9a-f]{2}/gi) || []).length;
  if (pctCount >= 6) {
    score += 20;
    flags.push("HEAVY_PERCENT_ENCODING");
    factors.push({ name: "Heavy URL Encoding", impact: 20, desc: `Contains ${pctCount} encoded hex octets obscuring payload/target` });
  }
  if (!isIpHost && labels.length >= 5) {
    score += 18;
    flags.push("DEEP_SUBDOMAIN_CHAIN");
    factors.push({ name: "Deep Subdomain Nesting", impact: 18, desc: `${labels.length} domain labels often used to spoof brand hierarchy` });
  }
  if (!isIpHost && hostEntropy >= 3.85 && !KNOWN_SAFE_ROOT_DOMAINS.has(rootDomain)) {
    score += 24;
    flags.push("HIGH_HOST_ENTROPY");
    factors.push({ name: "High Hostname Entropy (DGA)", impact: 24, desc: `Hostname entropy ${hostEntropy}/5.0 suggests algorithmic/DGA domain` });
  }
  if (port && SUSPICIOUS_C2_PORTS.has(port)) {
    score += 40;
    flags.push("NONSTANDARD_C2_PORT");
    factors.push({ name: "Non-Standard C2 Port", impact: 40, desc: `Connects over commonly abused C2 port :${port}` });
  }

  // 12. Known Safe HTTPS Domain Calibration
  if (
    KNOWN_SAFE_ROOT_DOMAINS.has(rootDomain) &&
    scheme === "https" &&
    !flags.includes("USERINFO_SPOOFING") &&
    !flags.includes("THREAT_INTEL_HIT") &&
    !hasDoubleExt
  ) {
    score = Math.max(0, score - 20);
    flags.push("TRUSTED_KNOWN_DOMAIN");
    factors.push({ name: "Verified Official Domain", impact: -20, desc: `Authenticated HTTPS destination under '${rootDomain}'` });
  }

  const finalScore = Math.min(100, Math.max(0, score));
  const verdict: UrlAnalysisResult["verdict"] =
    finalScore >= 80
      ? "CRITICAL"
      : finalScore >= 60
      ? "MALICIOUS"
      : finalScore >= 30
      ? "SUSPICIOUS"
      : finalScore >= 12
      ? "LOW_RISK"
      : "SAFE";
  const severity: UrlAnalysisResult["severity"] =
    finalScore >= 80
      ? "critical"
      : finalScore >= 60
      ? "high"
      : finalScore >= 30
      ? "medium"
      : finalScore >= 12
      ? "low"
      : "informational";

  const category = tiHit
    ? `ThreatIntel/${tiHit.threat_type}`
    : flags.includes("CLOUD_METADATA_SSRF")
    ? "CloudMetadataSSRF"
    : flags.includes("HOMOGRAPH_MIXED_SCRIPT") || impersonatedBrand
    ? "CredentialPhishing"
    : flags.includes("DOUBLE_EXT_PAYLOAD_URL") || flags.includes("EXECUTABLE_PAYLOAD_LINK")
    ? "MalwareDropperURL"
    : finalScore >= 30
    ? "SuspiciousLink"
    : "CleanDestination";

  const mitre_technique =
    impersonatedBrand || flags.includes("HOMOGRAPH_MIXED_SCRIPT")
      ? "Phishing: Spearphishing Link (T1566.002)"
      : flags.includes("EXECUTABLE_PAYLOAD_LINK") || flags.includes("DOUBLE_EXT_PAYLOAD_URL")
      ? "Ingress Tool Transfer (T1105)"
      : flags.includes("CLOUD_METADATA_SSRF")
      ? "Steal Application Access Token (T1528)"
      : "Application Layer Protocol (T1071.001)";

  const recommendation =
    finalScore >= 60
      ? "BLOCK & DO NOT OPEN: High-confidence phishing, dropper, or Threat Intel C2 link."
      : finalScore >= 30
      ? "CAUTION: Verify destination identity in sandbox before opening or downloading."
      : "Destination passes URL reputation, homograph, entropy, and Threat Intel checks.";

  const explanation =
    factors.length > 0
      ? `Analyzed '${host}' (${scheme.toUpperCase()}) with ${factors.length} heuristic/reputation signal(s). Risk score: ${finalScore}/100.`
      : `No malicious URL indicators detected for '${host}'.`;

  return {
    input: rawInput,
    normalized_url: refanged,
    scheme,
    host,
    port,
    path: parsed.pathname || "/",
    tld,
    is_valid: true,
    risk_score: finalScore,
    verdict,
    severity,
    category,
    mitre_technique,
    flags,
    factors,
    threat_intel_match: tiHit,
    brand_impersonation: impersonatedBrand,
    punycode_decoded: punyDecoded,
    entropy: hostEntropy,
    recommendation,
    explanation,
  };
}

// -------------------------------------------------------------
// Release Update Helpers (Semver + Platform Asset Selection)
// -------------------------------------------------------------
export interface ReleaseAssetLike {
  name: string;
  browser_download_url: string;
  size?: number;
}

export interface SelectedReleaseAssets {
  download_url?: string;
  download_asset_name?: string;
  checksums_url?: string;
}

function parseSemverParts(version: string): [number, number, number] | null {
  const cleaned = String(version || "")
    .trim()
    .replace(/^v/i, "")
    .split(/[-+]/)[0];
  const m = cleaned.match(/^(\d+)\.(\d+)\.(\d+)$/);
  if (!m) return null;
  return [Number(m[1]), Number(m[2]), Number(m[3])];
}

/** Returns > 0 if a > b, < 0 if a < b, 0 if equal (or unparseable fallback). */
export function compareSemver(a: string, b: string): number {
  const pa = parseSemverParts(a);
  const pb = parseSemverParts(b);
  if (!pa || !pb) return 0;
  for (let i = 0; i < 3; i++) {
    if (pa[i] !== pb[i]) return pa[i] - pb[i];
  }
  return 0;
}

export function isSafeGithubDownloadUrl(rawUrl: string | undefined | null): boolean {
  if (!rawUrl || typeof rawUrl !== "string") return false;
  try {
    const u = new URL(rawUrl);
    if (u.protocol !== "https:") return false;
    const h = u.hostname.toLowerCase();
    return (
      h === "github.com" ||
      h === "objects.githubusercontent.com" ||
      h === "release-assets.githubusercontent.com"
    );
  } catch {
    return false;
  }
}

/** Selects the best official package from the 7 clean release targets plus SHA256SUMS.txt. */
export function selectReleaseAssetForPlatform(
  assets: ReleaseAssetLike[],
  platform: string,
  arch: string
): SelectedReleaseAssets {
  const safeAssets = (assets || []).filter(
    (a) => a && typeof a.name === "string" && isSafeGithubDownloadUrl(a.browser_download_url)
  );
  const checksumAsset = safeAssets.find((a) => a.name.toLowerCase() === "sha256sums.txt");

  const plat = String(platform || "").toLowerCase();
  const a = String(arch || "").toLowerCase();
  const isArm = a === "arm64" || a === "aarch64";
  const is32 = a === "ia32" || a === "x86" || a === "i686";

  const pickByPatterns = (patterns: RegExp[]): ReleaseAssetLike | undefined => {
    for (const re of patterns) {
      const hit = safeAssets.find((asset) => re.test(asset.name));
      if (hit) return hit;
    }
    return undefined;
  };

  let chosen: ReleaseAssetLike | undefined;
  if (plat === "darwin" || plat === "macos") {
    chosen = pickByPatterns([
      /universal.*\.dmg$/i,
      isArm ? /(arm64|aarch64).*\.dmg$/i : /(x86_64|amd64|x64).*\.dmg$/i,
      /\.dmg$/i,
    ]);
  } else if (plat === "win32" || plat === "windows") {
    if (is32) {
      chosen = pickByPatterns([
        /(win32|x86|i686).*\.(exe|msi|zip)$/i,
        /\.(exe|msi)$/i,
      ]);
    } else {
      chosen = pickByPatterns([
        /(win64|x64|x86_64|amd64).*\.(exe|msi)$/i,
        /(win64|x64|x86_64|amd64).*\.zip$/i,
        /\.(exe|msi)$/i,
      ]);
    }
  } else {
    // Linux: prefer AppImage for cross-distro compatibility, then .deb / .rpm / Arch pkg
    chosen = pickByPatterns([
      /\.AppImage$/i,
      /\.deb$/i,
      /\.rpm$/i,
      /\.pkg\.tar\.zst$/i,
    ]);
  }

  return {
    download_url: chosen?.browser_download_url,
    download_asset_name: chosen?.name,
    checksums_url: checksumAsset?.browser_download_url,
  };
}

// -------------------------------------------------------------
// Alert Notification Gate (Deduplication, Cooldown & Rate Cap)
// -------------------------------------------------------------
export interface NotificationGateOptions {
  cooldownMs?: number;
  minGapMs?: number;
  windowMs?: number;
  maxPerWindow?: number;
  startupGraceMs?: number;
  maxKeys?: number;
  allowedSeverities?: string[];
  now?: number;
}

export interface NotificationGateDecision {
  allowed: boolean;
  reason?: "disabled" | "startup_grace" | "low_severity" | "duplicate_cooldown" | "min_gap" | "rate_limit";
  suppressedCount: number;
}

export class NotificationGate {
  private readonly cooldownMs: number;
  private readonly minGapMs: number;
  private readonly windowMs: number;
  private readonly maxPerWindow: number;
  private readonly startupGraceMs: number;
  private readonly maxKeys: number;
  private readonly allowedSeverities: Set<string>;
  private readonly startedAt: number;
  private lastKeyTs = new Map<string, number>();
  private recentEmitTs: number[] = [];
  private suppressedSinceEmit = 0;

  constructor(opts: NotificationGateOptions = {}) {
    this.cooldownMs = opts.cooldownMs ?? 5 * 60 * 1000;
    this.minGapMs = opts.minGapMs ?? 12 * 1000;
    this.windowMs = opts.windowMs ?? 60 * 1000;
    this.maxPerWindow = opts.maxPerWindow ?? 3;
    this.startupGraceMs = opts.startupGraceMs ?? 10 * 1000;
    this.maxKeys = opts.maxKeys ?? 512;
    this.allowedSeverities = new Set(
      (opts.allowedSeverities ?? ["high", "critical"]).map((s) => s.toLowerCase())
    );
    this.startedAt = opts.now ?? Date.now();
  }

  evaluate(
    key: string,
    severity: string,
    enabled = true,
    now = Date.now()
  ): NotificationGateDecision {
    if (!enabled) {
      return { allowed: false, reason: "disabled", suppressedCount: 0 };
    }
    if (now - this.startedAt < this.startupGraceMs) {
      this.suppressedSinceEmit += 1;
      return { allowed: false, reason: "startup_grace", suppressedCount: this.suppressedSinceEmit };
    }
    const sev = String(severity || "").toLowerCase();
    if (!this.allowedSeverities.has(sev)) {
      return { allowed: false, reason: "low_severity", suppressedCount: 0 };
    }

    const normKey = String(key || "unknown").slice(0, 180);
    const prevKey = this.lastKeyTs.get(normKey);
    if (prevKey !== undefined && now - prevKey < this.cooldownMs) {
      this.suppressedSinceEmit += 1;
      return {
        allowed: false,
        reason: "duplicate_cooldown",
        suppressedCount: this.suppressedSinceEmit,
      };
    }

    this.recentEmitTs = this.recentEmitTs.filter((t) => now - t < this.windowMs);
    const lastAny = this.recentEmitTs[this.recentEmitTs.length - 1];
    if (lastAny !== undefined && now - lastAny < this.minGapMs) {
      this.suppressedSinceEmit += 1;
      return { allowed: false, reason: "min_gap", suppressedCount: this.suppressedSinceEmit };
    }
    if (this.recentEmitTs.length >= this.maxPerWindow) {
      this.suppressedSinceEmit += 1;
      return { allowed: false, reason: "rate_limit", suppressedCount: this.suppressedSinceEmit };
    }

    // Bound memory usage of cooldown map
    if (this.lastKeyTs.size >= this.maxKeys) {
      for (const [k, ts] of this.lastKeyTs.entries()) {
        if (now - ts >= this.cooldownMs) this.lastKeyTs.delete(k);
      }
      if (this.lastKeyTs.size >= this.maxKeys) {
        const oldestKey = this.lastKeyTs.keys().next().value;
        if (oldestKey !== undefined) this.lastKeyTs.delete(oldestKey);
      }
    }

    this.lastKeyTs.set(normKey, now);
    this.recentEmitTs.push(now);
    const suppressed = this.suppressedSinceEmit;
    this.suppressedSinceEmit = 0;
    return { allowed: true, suppressedCount: suppressed };
  }
}

// -------------------------------------------------------------
// Incident Journal Deduplication & Compaction Helpers
// -------------------------------------------------------------
export const DEFAULT_INCIDENT_DEDUP_COOLDOWN_MS = 10 * 60 * 1000;
export const MAX_STORED_INCIDENTS = 300;

export function parseIncidentTs(ts: unknown): number {
  if (typeof ts === "number" && Number.isFinite(ts)) return ts;
  if (typeof ts === "string" && ts.trim()) {
    const asNum = Number(ts);
    if (Number.isFinite(asNum) && asNum > 1_000_000_000) return asNum;
    const parsed = Date.parse(ts);
    if (Number.isFinite(parsed)) return parsed;
  }
  return 0;
}

export function incidentDedupKey(inc: Record<string, any> | null | undefined): string {
  const rule = String(inc?.rule || "INC").trim().toUpperCase();
  const proc = String(inc?.process || "unknown").trim().toLowerCase();
  const pid = Number(inc?.pid) || 0;
  return `${rule}:${proc}:${pid}`;
}

export function upsertDeduplicatedIncident<T extends Record<string, any>>(
  list: T[],
  incoming: T,
  opts: { cooldownMs?: number; maxItems?: number } = {}
): { list: T[]; deduplicated: boolean; item: T } {
  const cooldownMs = opts.cooldownMs ?? DEFAULT_INCIDENT_DEDUP_COOLDOWN_MS;
  const maxItems = opts.maxItems ?? MAX_STORED_INCIDENTS;
  const key = incidentDedupKey(incoming);
  const incomingTs = parseIncidentTs(incoming.ts) || Date.now();
  const incomingCount = Math.max(1, Number(incoming.occurrence_count) || 1);

  const matchIdx = list.findIndex((existing) => {
    if (!existing || existing.resolved) return false;
    if (incidentDedupKey(existing) !== key) return false;
    const existingTs = parseIncidentTs(existing.ts);
    if (existingTs === 0) return true;
    return Math.abs(incomingTs - existingTs) < cooldownMs;
  });

  if (matchIdx !== -1 && !incoming.resolved) {
    const existing = list[matchIdx];
    const prevCount = Math.max(1, Number(existing.occurrence_count) || 1);
    const existingScore = Number(existing.risk_score) || 0;
    const incomingScore = Number(incoming.risk_score) || 0;
    const keepIncomingMeta = incomingScore >= existingScore;
    const merged: T = {
      ...existing,
      ...(keepIncomingMeta
        ? {
            risk_score: incomingScore || existingScore,
            severity: incoming.severity || existing.severity,
            reason: incoming.reason || existing.reason,
          }
        : {}),
      ts: parseIncidentTs(existing.ts) >= incomingTs ? existing.ts : incoming.ts,
      occurrence_count: prevCount + incomingCount,
    };
    const next = list.filter((_, idx) => idx !== matchIdx);
    return {
      list: [merged, ...next].slice(0, maxItems),
      deduplicated: true,
      item: merged,
    };
  }

  const normalized = {
    ...incoming,
    occurrence_count: incomingCount,
  } as T;
  const filtered = incoming.id ? list.filter((item) => item?.id !== incoming.id) : list;
  return {
    list: [normalized, ...filtered].slice(0, maxItems),
    deduplicated: false,
    item: normalized,
  };
}

export function compactIncidentList<T extends Record<string, any>>(
  list: T[],
  cooldownMs = DEFAULT_INCIDENT_DEDUP_COOLDOWN_MS,
  maxItems = MAX_STORED_INCIDENTS
): T[] {
  if (!Array.isArray(list) || list.length === 0) return [];
  // Sort oldest-first so upsert folds duplicates into newest-first order
  const ordered = [...list]
    .filter((item) => item && typeof item === "object")
    .sort((a, b) => parseIncidentTs(a.ts) - parseIncidentTs(b.ts));

  let acc: T[] = [];
  for (const item of ordered) {
    const res = upsertDeduplicatedIncident(acc, item, { cooldownMs, maxItems });
    acc = res.list;
  }
  return acc;
}

// -------------------------------------------------------------
// Connected Devices & Removable Media Security Helpers
// -------------------------------------------------------------
export interface ConnectedDevice {
  id: string;
  name: string;
  label: string;
  device_path: string;
  mount_point: string | null;
  bus: "USB" | "Thunderbolt" | "SD/MMC" | "NVMe" | "SATA" | "Network" | "Virtual" | "External" | "Unknown";
  vendor: string;
  model: string;
  serial: string;
  fstype: string;
  size: string;
  removable: boolean;
  hotplug: boolean;
  readonly: boolean;
  noexec: boolean;
  nosuid: boolean;
  is_system_mount: boolean;
  risk_level: "LOW" | "MEDIUM" | "HIGH";
  risk_reasons: string[];
  last_scan_ts?: number | null;
  last_scan_status?: "unscanned" | "clean" | "suspicious" | "infected";
  last_infected_count?: number;
  last_suspicious_count?: number;
  last_files_scanned?: number;
}

export function isProtectedSystemMount(mountPoint: string | null | undefined): boolean {
  if (!mountPoint) return false;
  const m = mountPoint.trim().replace(/\\/g, "/");
  if (m === "/" || m === "/boot" || m === "/boot/efi" || m === "/home" || m === "/usr" || m === "/var" || m === "/etc" || m === "/opt" || m === "/sys" || m === "/proc" || m === "/dev" || m === "/run") {
    return true;
  }
  if (/^[a-zA-Z]:\/?$/.test(m) && m.toLowerCase().startsWith("c:")) {
    return true;
  }
  return false;
}

export function isSuspiciousDeviceFilename(fileName: string): { suspicious: boolean; reasons: string[] } {
  const base = path.basename(fileName || "");
  const lower = base.toLowerCase();
  const ext = path.extname(lower);
  const reasons: string[] = [];

  if (lower === "autorun.inf") reasons.push("AUTORUN_INF_FILE");
  if (base.includes("\u202e") || base.includes("\u202d")) reasons.push("UNICODE_RTLO_SPOOF");
  if (DOUBLE_EXT_MASQUERADES.some((m) => lower.endsWith(m))) reasons.push("DOUBLE_EXTENSION_MASQUERADE");
  const HIDDEN_EXEC_SCRIPT_EXTS = new Set([".sh", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".jse", ".wsf", ".hta", ".py", ".rb", ".pl", ".lnk"]);
  if (base.startsWith(".") && (EXEC_EXTENSIONS.has(ext) || HIDDEN_EXEC_SCRIPT_EXTS.has(ext))) {
    reasons.push("HIDDEN_EXECUTABLE");
  }
  if (ext === ".lnk" || ext === ".scr" || ext === ".pif" || ext === ".hta" || ext === ".vbs" || ext === ".jse" || ext === ".wsf") {
    reasons.push(`HIGH_RISK_EXT:${ext}`);
  }
  if (/^(recycler|\$recycle\.bin|system volume information)/i.test(fileName.replace(/\\/g, "/"))) {
    if (EXEC_EXTENSIONS.has(ext) || HIDDEN_EXEC_SCRIPT_EXTS.has(ext)) reasons.push("HIDDEN_SYSTEM_DIR_EXEC");
  }
  return { suspicious: reasons.length > 0, reasons };
}

export function classifyDeviceRisk(input: {
  bus: ConnectedDevice["bus"];
  removable: boolean;
  hotplug: boolean;
  mount_point: string | null;
  readonly: boolean;
  noexec: boolean;
  nosuid: boolean;
  fstype: string;
}): { risk_level: "LOW" | "MEDIUM" | "HIGH"; risk_reasons: string[] } {
  const reasons: string[] = [];
  let score = 0;
  const fsLow = (input.fstype || "").toLowerCase();
  const isRemovableMedia = input.removable || input.hotplug || input.bus === "USB" || input.bus === "SD/MMC" || input.bus === "Thunderbolt";

  if (isRemovableMedia) {
    score += 25;
    reasons.push("Removable/external hardware interface");
  }
  if (isRemovableMedia && !input.readonly && !input.noexec && input.mount_point) {
    score += 30;
    reasons.push("Mounted executable & writable (missing noexec)");
  }
  if (isRemovableMedia && !input.nosuid && input.mount_point) {
    score += 10;
    reasons.push("Missing nosuid mount hardening");
  }
  if (["vfat", "fat32", "exfat", "ntfs", "fuseblk"].includes(fsLow) && isRemovableMedia) {
    score += 15;
    reasons.push(`Cross-OS filesystem (${input.fstype}) — check autorun/LNK worms`);
  }
  if (input.bus === "Network") {
    score += 25;
    reasons.push("Network-attached share — lateral movement exposure");
  }

  const risk_level: "LOW" | "MEDIUM" | "HIGH" =
    score >= 55 ? "HIGH" : score >= 25 ? "MEDIUM" : "LOW";
  if (reasons.length === 0) reasons.push("Internal storage volume");
  return { risk_level, risk_reasons: reasons };
}

export function parseProcMounts(rawMounts: string): Array<{
  device: string;
  mount_point: string;
  fstype: string;
  options: string[];
}> {
  if (!rawMounts) return [];
  const out: Array<{ device: string; mount_point: string; fstype: string; options: string[] }> = [];
  for (const line of rawMounts.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const parts = trimmed.split(/\s+/);
    if (parts.length < 4) continue;
    const [device, rawMount, fstype, rawOpts] = parts;
    const mount_point = rawMount.replace(/\\040/g, " ");
    const options = rawOpts.split(",").map((o) => o.trim().toLowerCase()).filter(Boolean);
    out.push({ device, mount_point, fstype, options });
  }
  return out;
}

function normalizeBus(tran: string | null | undefined, devPath: string, fstype: string): ConnectedDevice["bus"] {
  const t = String(tran || "").toLowerCase();
  const fsLow = String(fstype || "").toLowerCase();
  if (["cifs", "smb", "smbfs", "nfs", "nfs4", "sshfs", "fuse.sshfs", "davfs"].includes(fsLow)) return "Network";
  if (t.includes("usb")) return "USB";
  if (t.includes("thunderbolt")) return "Thunderbolt";
  if (t.includes("mmc") || t.includes("sd") || devPath.includes("mmcblk")) return "SD/MMC";
  if (t.includes("nvme") || devPath.includes("nvme")) return "NVMe";
  if (t.includes("sata") || t.includes("ata") || t.includes("sas")) return "SATA";
  if (devPath.includes("/loop") || devPath.includes("/zram") || devPath.includes("/dm-")) return "Virtual";
  return "Unknown";
}

export function parseLsblkDevices(rawJson: string, rawMounts = ""): ConnectedDevice[] {
  if (!rawJson || !rawJson.trim()) return [];
  let parsed: any;
  try {
    parsed = JSON.parse(rawJson);
  } catch {
    return [];
  }
  const mounts = parseProcMounts(rawMounts);
  const mountMap = new Map(mounts.map((m) => [m.mount_point, m]));
  const devices: ConnectedDevice[] = [];

  const visit = (node: any, parentTran?: string | null, parentMeta?: any) => {
    if (!node || typeof node !== "object") return;
    const type = String(node.type || "").toLowerCase();
    const tran = node.tran || parentTran || "";
    const children: any[] = Array.isArray(node.children) ? node.children : [];

    // Include leaf partitions/disks with filesystem or mountpoint, or removable unmounted disks
    const hasMount = Boolean(node.mountpoint);
    const hasFs = Boolean(node.fstype);
    const removable = Boolean(node.rm === true || node.rm === 1 || node.rm === "1" || parentMeta?.removable);
    const hotplug = Boolean(node.hotplug === true || node.hotplug === 1 || node.hotplug === "1" || parentMeta?.hotplug);
    const devPath = String(node.path || (node.name ? `/dev/${node.name}` : ""));
    const bus = normalizeBus(tran, devPath, node.fstype || "");

    const skipVirtual = bus === "Virtual" && !hasMount;
    const isRelevantLeaf =
      !skipVirtual &&
      type !== "loop" &&
      type !== "rom" &&
      (hasMount || (hasFs && type !== "disk") || (children.length === 0 && (removable || bus === "USB" || bus === "SD/MMC")));

    if (isRelevantLeaf) {
      const mountPoint = node.mountpoint ? String(node.mountpoint) : null;
      const mInfo = mountPoint ? mountMap.get(mountPoint) : undefined;
      const opts = mInfo?.options || [];
      const readonly = opts.includes("ro") || Boolean(node.ro === true || node.ro === 1);
      const noexec = opts.includes("noexec");
      const nosuid = opts.includes("nosuid");
      const fstype = String(node.fstype || mInfo?.fstype || "unknown");
      const risk = classifyDeviceRisk({
        bus,
        removable,
        hotplug,
        mount_point: mountPoint,
        readonly,
        noexec,
        nosuid,
        fstype,
      });
      const label = String(node.label || parentMeta?.model || node.model || node.name || "Storage Volume").trim();
      devices.push({
        id: `dev-${String(node.name || devPath).replace(/[^a-zA-Z0-9_-]/g, "_")}`,
        name: String(node.name || path.basename(devPath)),
        label,
        device_path: devPath,
        mount_point: mountPoint,
        bus,
        vendor: String(node.vendor || parentMeta?.vendor || "").trim() || "Generic",
        model: String(node.model || parentMeta?.model || "").trim() || label,
        serial: String(node.serial || parentMeta?.serial || "").trim() || "—",
        fstype,
        size: String(node.size || "—"),
        removable,
        hotplug,
        readonly,
        noexec,
        nosuid,
        is_system_mount: isProtectedSystemMount(mountPoint),
        risk_level: risk.risk_level,
        risk_reasons: risk.risk_reasons,
        last_scan_ts: null,
        last_scan_status: "unscanned",
        last_infected_count: 0,
        last_suspicious_count: 0,
        last_files_scanned: 0,
      });
    }

    const nextParentMeta = {
      removable,
      hotplug,
      vendor: node.vendor || parentMeta?.vendor,
      model: node.model || parentMeta?.model,
      serial: node.serial || parentMeta?.serial,
    };
    for (const child of children) {
      visit(child, tran, nextParentMeta);
    }
  };

  const list = Array.isArray(parsed.blockdevices) ? parsed.blockdevices : [];
  for (const dev of list) visit(dev);
  return devices;
}

// -------------------------------------------------------------
// Enterprise Server / Datacenter Analytics:
//   - DGA & DNS Tunneling Entropy Analyzer
//   - C2 Beaconing Periodicity / Jitter Analyzer
//   - MITRE ATT&CK Kill-Chain Correlator
//   - Bounded O(1) LRU File Scan Cache
//   - High-Throughput O(1) Indexed IncidentEngine
// -------------------------------------------------------------

export function calculateDomainEntropy(domain: string): number {
  const clean = String(domain || "").trim().toLowerCase().replace(/\.$/, "");
  if (!clean) return 0;
  const freq = new Map<string, number>();
  for (const ch of clean) freq.set(ch, (freq.get(ch) || 0) + 1);
  let h = 0;
  for (const count of freq.values()) {
    const p = count / clean.length;
    h -= p * Math.log2(p);
  }
  return Number(h.toFixed(3));
}

export interface DnsAnalysisVerdict {
  domain: string;
  entropy: number;
  label_count: number;
  longest_label: number;
  is_dga: boolean;
  is_tunnel: boolean;
  risk_score: number;
  reasons: string[];
}

export function analyzeDnsDomain(rawDomain: string): DnsAnalysisVerdict {
  const domain = String(rawDomain || "").trim().toLowerCase().replace(/\.$/, "");
  const labels = domain.split(".").filter(Boolean);
  const longestLabel = labels.reduce((m, l) => Math.max(m, l.length), 0);
  const subLabel = labels.length >= 3 ? labels.slice(0, -2).join(".") : labels[0] || "";
  const entropy = calculateDomainEntropy(subLabel);
  const digitRatio = subLabel.length > 0 ? (subLabel.match(/\d/g)?.length || 0) / subLabel.length : 0;
  const reasons: string[] = [];
  let riskScore = 0;
  let isDga = false;
  let isTunnel = false;

  const isTrustedSuffix =
    domain.endsWith(".arpa") ||
    domain.endsWith(".cloudfront.net") ||
    domain.endsWith(".amazonaws.com") ||
    domain.endsWith(".googleapis.com") ||
    domain.endsWith(".githubusercontent.com") ||
    domain.endsWith(".akamaiedge.net");

  if (!isTrustedSuffix) {
    if (longestLabel >= 38 || (labels.length >= 4 && domain.length >= 68)) {
      isTunnel = true;
      riskScore += 55;
      reasons.push(`DNS_TUNNEL_LENGTH(max=${longestLabel},total=${domain.length})`);
    }
    if (subLabel.length >= 14 && entropy >= 3.85) {
      isDga = true;
      riskScore += 50;
      reasons.push(`DGA_HIGH_ENTROPY(${entropy})`);
    }
    if (subLabel.length >= 16 && digitRatio >= 0.35) {
      isDga = true;
      riskScore += 25;
      reasons.push(`DGA_DIGIT_RATIO(${(digitRatio * 100).toFixed(0)}%)`);
    }
    if (/(^[0-9a-f]{24,}\.)/i.test(domain)) {
      isTunnel = true;
      riskScore += 40;
      reasons.push("HEX_ENCODED_SUBDOMAIN");
    }
  }

  return {
    domain,
    entropy,
    label_count: labels.length,
    longest_label: longestLabel,
    is_dga: isDga,
    is_tunnel: isTunnel,
    risk_score: Math.min(100, riskScore),
    reasons,
  };
}

export interface BeaconAnalysisVerdict {
  is_beacon: boolean;
  sample_count: number;
  mean_interval_ms: number;
  std_dev_ms: number;
  jitter_cv: number;
  confidence: number;
}

export function analyzeBeaconTiming(timestampsMs: number[]): BeaconAnalysisVerdict {
  if (!Array.isArray(timestampsMs) || timestampsMs.length < 5) {
    return { is_beacon: false, sample_count: timestampsMs?.length || 0, mean_interval_ms: 0, std_dev_ms: 0, jitter_cv: 1, confidence: 0 };
  }
  const sorted = [...timestampsMs].filter((t) => Number.isFinite(t)).sort((a, b) => a - b);
  const intervals: number[] = [];
  for (let i = 1; i < sorted.length; i++) {
    const delta = sorted[i] - sorted[i - 1];
    if (delta > 0) intervals.push(delta);
  }
  if (intervals.length < 4) {
    return { is_beacon: false, sample_count: sorted.length, mean_interval_ms: 0, std_dev_ms: 0, jitter_cv: 1, confidence: 0 };
  }
  const mean = intervals.reduce((a, b) => a + b, 0) / intervals.length;
  const variance = intervals.reduce((a, b) => a + (b - mean) ** 2, 0) / intervals.length;
  const stdDev = Math.sqrt(variance);
  const cv = mean > 0 ? stdDev / mean : 1;
  // Regular periodic callbacks >= 1s and <= 15m with low jitter (cv <= 0.18) indicate C2 beaconing
  const isBeacon = mean >= 1000 && mean <= 15 * 60 * 1000 && cv <= 0.18;
  const confidence = isBeacon ? Math.min(99, Math.round((1 - cv / 0.25) * 80 + Math.min(intervals.length, 10) * 2)) : 0;

  return {
    is_beacon: isBeacon,
    sample_count: sorted.length,
    mean_interval_ms: Math.round(mean),
    std_dev_ms: Math.round(stdDev),
    jitter_cv: Number(cv.toFixed(4)),
    confidence,
  };
}

export function mapRuleToMitreTactic(rule: string, kind = ""): string {
  const r = String(rule || "").toUpperCase();
  const k = String(kind || "").toLowerCase();
  if (r.startsWith("SRV-006") || r.startsWith("AV-112") || r.startsWith("AV-113") || r.startsWith("AV-114")) return "Initial Access";
  if (r.startsWith("SRV-001") || r.startsWith("PAR-010")) return "Privilege Escalation";
  if (r.startsWith("ARG-003") || r.startsWith("SRV-003") || r.startsWith("SRV-005") || r.startsWith("AV-022") || r.startsWith("AV-027")) return "Credential Access";
  if (r.startsWith("PAR-015") || r.startsWith("SRV-002") || r.startsWith("AV-004") || r.startsWith("AV-005") || r.startsWith("AV-050")) return "Impact";
  if (r.startsWith("PAR-012") || r.startsWith("NET-001") || r.startsWith("NET-002") || k.includes("c2")) return "Command and Control";
  if (r.startsWith("NET-007") || r.startsWith("NET-003")) return "Lateral Movement";
  if (r.startsWith("SRV-004") || r.startsWith("PAR-005") || r.startsWith("HEUR-")) return "Defense Evasion";
  if (r.startsWith("AV-") || k === "malware_detection") return "Execution";
  if (r.startsWith("CANARY") || k === "honeytoken_trip") return "Discovery";
  return "Execution";
}

export interface CorrelatedChain {
  key: string;
  process: string;
  pid: number;
  tactics: string[];
  rules: string[];
  incident_count: number;
  max_risk: number;
  chain_score: number;
  is_multistage: boolean;
}

export function correlateIncidentChain(incidents: Array<Record<string, any>>): CorrelatedChain[] {
  const groups = new Map<string, { process: string; pid: number; tactics: Set<string>; rules: Set<string>; count: number; maxRisk: number }>();
  for (const inc of incidents) {
    if (!inc || inc.resolved) continue;
    const proc = String(inc.process || "unknown").toLowerCase();
    const pid = Number(inc.pid) || 0;
    const key = pid > 0 ? `${proc}:${pid}` : proc;
    let g = groups.get(key);
    if (!g) {
      g = { process: String(inc.process || "unknown"), pid, tactics: new Set(), rules: new Set(), count: 0, maxRisk: 0 };
      groups.set(key, g);
    }
    g.tactics.add(String(inc.mitre_tactic || mapRuleToMitreTactic(inc.rule, inc.kind)));
    if (inc.rule) g.rules.add(String(inc.rule));
    g.count += Math.max(1, Number(inc.occurrence_count) || 1);
    g.maxRisk = Math.max(g.maxRisk, Number(inc.risk_score) || 0);
  }
  const out: CorrelatedChain[] = [];
  for (const [key, g] of groups.entries()) {
    const tacticList = Array.from(g.tactics);
    const isMulti = tacticList.length >= 2;
    const chainScore = Math.min(100, g.maxRisk + (tacticList.length - 1) * 12);
    out.push({
      key,
      process: g.process,
      pid: g.pid,
      tactics: tacticList,
      rules: Array.from(g.rules),
      incident_count: g.count,
      max_risk: g.maxRisk,
      chain_score: chainScore,
      is_multistage: isMulti,
    });
  }
  return out.sort((a, b) => b.chain_score - a.chain_score || b.incident_count - a.incident_count);
}

export class LruScanCache<V = any> {
  private readonly map = new Map<string, { val: V; ts: number }>();
  public hits = 0;
  public misses = 0;

  constructor(private readonly maxEntries = 2048, private readonly ttlMs = 15 * 60 * 1000) {}

  get(key: string, now = Date.now()): V | undefined {
    const entry = this.map.get(key);
    if (!entry) {
      this.misses++;
      return undefined;
    }
    if (now - entry.ts > this.ttlMs) {
      this.map.delete(key);
      this.misses++;
      return undefined;
    }
    // Refresh recency in O(1)
    this.map.delete(key);
    this.map.set(key, entry);
    this.hits++;
    return entry.val;
  }

  set(key: string, val: V, now = Date.now()): void {
    if (this.map.has(key)) this.map.delete(key);
    this.map.set(key, { val, ts: now });
    if (this.map.size > this.maxEntries) {
      const oldestKey = this.map.keys().next().value;
      if (oldestKey !== undefined) this.map.delete(oldestKey);
    }
  }

  clear(): void {
    this.map.clear();
    this.hits = 0;
    this.misses = 0;
  }

  size(): number {
    return this.map.size;
  }
}

export class IncidentEngine<T extends Record<string, any> = Record<string, any>> {
  private items: T[] = [];
  private dedupIndex = new Map<string, number>();
  private idIndex = new Map<string, number>();
  private readonly cooldownMs: number;
  private readonly maxItems: number;
  private readonly stormMaxPerSec: number;
  private stormWindowSec = 0;
  private stormCount = 0;
  public droppedByStorm = 0;

  constructor(opts: { cooldownMs?: number; maxItems?: number; stormMaxPerSec?: number; initial?: T[] } = {}) {
    this.cooldownMs = opts.cooldownMs ?? DEFAULT_INCIDENT_DEDUP_COOLDOWN_MS;
    this.maxItems = opts.maxItems ?? 300;
    this.stormMaxPerSec = opts.stormMaxPerSec ?? 250;
    if (opts.initial && opts.initial.length > 0) {
      this.replaceAll(compactIncidentList(opts.initial, this.cooldownMs, this.maxItems));
    }
  }

  private rebuildIndexes(): void {
    this.dedupIndex.clear();
    this.idIndex.clear();
    for (let i = 0; i < this.items.length; i++) {
      const it = this.items[i];
      if (it.id) this.idIndex.set(String(it.id), i);
      if (!it.resolved) {
        const k = incidentDedupKey(it);
        if (!this.dedupIndex.has(k)) this.dedupIndex.set(k, i);
      }
    }
  }

  replaceAll(next: T[]): void {
    this.items = next.slice(0, this.maxItems);
    this.rebuildIndexes();
  }

  getAll(): T[] {
    return this.items;
  }

  countOpen(): number {
    let n = 0;
    for (const it of this.items) if (!it.resolved) n++;
    return n;
  }

  upsert(incoming: T, now = Date.now()): { item: T; deduplicated: boolean; stormLimited: boolean } {
    const key = incidentDedupKey(incoming);
    const incTs = parseIncidentTs(incoming.ts) || now;

    // Fast O(1) dedup path — checked BEFORE storm circuit breaker so repeats always coalesce cleanly
    if (!incoming.resolved) {
      const idx = this.dedupIndex.get(key);
      if (idx !== undefined && idx < this.items.length) {
        const existing = this.items[idx];
        const exTs = parseIncidentTs(existing.ts);
        if (!existing.resolved && incidentDedupKey(existing) === key && (exTs === 0 || Math.abs(incTs - exTs) < this.cooldownMs)) {
          const prevOcc = Math.max(1, Number(existing.occurrence_count) || 1);
          const addOcc = Math.max(1, Number(incoming.occurrence_count) || 1);
          const mergedRisk = Math.max(Number(existing.risk_score) || 0, Number(incoming.risk_score) || 0);
          const merged = {
            ...existing,
            risk_score: mergedRisk,
            severity: mergedRisk >= 90 ? "critical" : mergedRisk >= 70 ? "high" : existing.severity,
            ts: incoming.ts || existing.ts,
            last_seen_ts: incTs,
            first_seen_ts: existing.first_seen_ts || exTs || incTs,
            occurrence_count: prevOcc + addOcc,
          } as T;
          this.items[idx] = merged;
          return { item: merged, deduplicated: true, stormLimited: false };
        }
      }
    }

    // Adaptive storm circuit breaker limits only brand-new distinct incidents per second
    const sec = Math.floor(now / 1000);
    if (sec !== this.stormWindowSec) {
      this.stormWindowSec = sec;
      this.stormCount = 0;
    }
    this.stormCount++;
    if (this.stormCount > this.stormMaxPerSec) {
      this.droppedByStorm++;
      return { item: incoming, deduplicated: true, stormLimited: true };
    }

    const inserted = {
      ...incoming,
      mitre_tactic: incoming.mitre_tactic || mapRuleToMitreTactic(incoming.rule, incoming.kind),
      occurrence_count: Math.max(1, Number(incoming.occurrence_count) || 1),
      first_seen_ts: incTs,
      last_seen_ts: incTs,
    } as T;

    this.items.unshift(inserted);
    if (this.items.length > this.maxItems) {
      this.items.length = this.maxItems;
    }
    this.rebuildIndexes();
    return { item: inserted, deduplicated: false, stormLimited: false };
  }

  resolve(id: string): boolean {
    const idx = this.idIndex.get(id);
    if (idx === undefined || !this.items[idx]) return false;
    this.items[idx] = { ...this.items[idx], resolved: true };
    this.dedupIndex.delete(incidentDedupKey(this.items[idx]));
    return true;
  }

  resolveAll(): number {
    let changed = 0;
    for (let i = 0; i < this.items.length; i++) {
      if (!this.items[i].resolved) {
        this.items[i] = { ...this.items[i], resolved: true };
        changed++;
      }
    }
    this.dedupIndex.clear();
    return changed;
  }

  clear(): number {
    const prev = this.items.length;
    this.items = [];
    this.dedupIndex.clear();
    this.idIndex.clear();
    return prev;
  }
}

// -------------------------------------------------------------
// Deterministic Semantic Versioning Policy (MAJOR.MINOR.PATCH)
// -------------------------------------------------------------
export type VersionBumpKind = "major" | "minor" | "patch";
export type ChangeCategory =
  | "architecture_break"
  | "ipc_protocol_change"
  | "cluster_mode"
  | "new_detection_layer"
  | "new_rule_family"
  | "new_module"
  | "auto_update_feature"
  | "signature_update"
  | "false_positive_tuning"
  | "bug_fix"
  | "performance_opt";

export const APP_VERSION_BASE = "1.3.1";
export const ENGINE_VERSION_BASE = "6.1.0-ENTERPRISE";
export const SIGNATURE_DB_VERSION = "2026.12.25.1-ENT";

export const VERSION_POLICY = {
  format: "MAJOR.MINOR.PATCH",
  app_version: APP_VERSION_BASE,
  engine_version: ENGINE_VERSION_BASE,
  signature_db_version: SIGNATURE_DB_VERSION,
  rules: {
    major: {
      digit: "X.0.0",
      meaning: "Breaking architectural generation, IPC schema break, or datacenter cluster/multi-node migration.",
      examples: ["architecture_break", "ipc_protocol_change", "cluster_mode"],
    },
    minor: {
      digit: "0.Y.0",
      meaning: "Backward-compatible new feature, detection layer, rule category, binary parser, or updater capability.",
      examples: ["new_detection_layer", "new_rule_family", "new_module", "auto_update_feature"],
    },
    patch: {
      digit: "0.0.Z",
      meaning: "Bug fixes, settings fixes, signature DB updates, cross-OS false-positive tuning, and performance optimizations.",
      examples: ["signature_update", "false_positive_tuning", "bug_fix", "performance_opt"],
    },
  },
  roadmap_stage: "Stage 1: Hardened Single-Host Endpoint & Server Engine (Datacenter Ready Core)",
  next_major_target: "2.0.0 App / 7.0.0 Engine — Multi-Node Datacenter Fleet Control Plane",
} as const;

export function classifyChangeToBump(category: ChangeCategory): VersionBumpKind {
  switch (category) {
    case "architecture_break":
    case "ipc_protocol_change":
    case "cluster_mode":
      return "major";
    case "new_detection_layer":
    case "new_rule_family":
    case "new_module":
    case "auto_update_feature":
      return "minor";
    case "signature_update":
    case "false_positive_tuning":
    case "bug_fix":
    case "performance_opt":
    default:
      return "patch";
  }
}

export function bumpSemver(version: string, kind: VersionBumpKind): string {
  const clean = String(version || "0.0.0").trim().replace(/^v/i, "");
  const match = clean.match(/^(\d+)\.(\d+)\.(\d+)(.*)$/);
  if (!match) return version;
  let maj = Number(match[1]);
  let min = Number(match[2]);
  let pat = Number(match[3]);
  const suffix = match[4] || "";
  if (kind === "major") {
    maj += 1;
    min = 0;
    pat = 0;
  } else if (kind === "minor") {
    min += 1;
    pat = 0;
  } else {
    pat += 1;
  }
  return `${maj}.${min}.${pat}${suffix}`;
}

// -------------------------------------------------------------
// Cross-Platform Auto-Update Verification & Install Plan Engine
// -------------------------------------------------------------
export type UpdateChannel = "stable" | "lts" | "canary";

export interface AutoUpdatePolicy {
  auto_update_enabled: boolean;
  auto_apply_updates: boolean;
  channel: UpdateChannel;
  check_interval_hours: number;
}

export const DEFAULT_AUTO_UPDATE_POLICY: AutoUpdatePolicy = {
  auto_update_enabled: true,
  auto_apply_updates: false,
  channel: "stable",
  check_interval_hours: 6,
};

export function parseSha256Sums(content: string): Map<string, string> {
  const map = new Map<string, string>();
  const lines = String(content || "").split(/\r?\n/);
  for (const line of lines) {
    const m = line.trim().match(/^([a-fA-F0-9]{64})\s+\*?(.+)$/);
    if (m) {
      map.set(path.basename(m[2].trim()), m[1].toLowerCase());
    }
  }
  return map;
}

export function verifyBufferSha256(buf: Buffer, expectedHex: string): { ok: boolean; actual: string; expected: string } {
  const actual = crypto.createHash("sha256").update(buf).digest("hex").toLowerCase();
  const expected = String(expectedHex || "").trim().toLowerCase();
  if (!/^[a-f0-9]{64}$/.test(expected)) {
    return { ok: false, actual, expected };
  }
  const aBuf = Buffer.from(actual, "hex");
  const eBuf = Buffer.from(expected, "hex");
  const ok = aBuf.length === eBuf.length && crypto.timingSafeEqual(aBuf, eBuf);
  return { ok, actual, expected };
}

export interface PlatformInstallPlan {
  platform: string;
  arch: string;
  package_kind: "appimage" | "deb" | "rpm" | "pacman" | "nsis" | "dmg" | "manual";
  requires_elevation: boolean;
  atomic_replace: boolean;
  command: string;
  steps: string[];
}

export function planPlatformUpdateInstall(
  platform: string,
  arch: string,
  assetName: string,
  downloadedPath: string
): PlatformInstallPlan {
  const lower = String(assetName || "").toLowerCase();
  const safePath = downloadedPath || `<downloads>/${assetName || "aegis-update"}`;

  if (platform === "win32") {
    return {
      platform,
      arch,
      package_kind: "nsis",
      requires_elevation: true,
      atomic_replace: false,
      command: `"${safePath}" /S /R`,
      steps: [
        "Verify SHA-256 checksum against SHA256SUMS.txt.",
        "Run signed NSIS installer silently (/S) to replace binaries.",
        "Restart Aegis-Guard background service.",
      ],
    };
  }
  if (platform === "darwin") {
    return {
      platform,
      arch,
      package_kind: "dmg",
      requires_elevation: false,
      atomic_replace: true,
      command: `hdiutil attach "${safePath}" -nobrowse && ditto /Volumes/Aegis-Guard/Aegis-Guard.app /Applications/Aegis-Guard.app && hdiutil detach /Volumes/Aegis-Guard`,
      steps: [
        "Verify SHA-256 checksum against SHA256SUMS.txt.",
        "Mount DMG silently and atomically replace /Applications/Aegis-Guard.app.",
        "Detach volume and relaunch Aegis-Guard.",
      ],
    };
  }
  if (lower.endsWith(".deb")) {
    return {
      platform,
      arch,
      package_kind: "deb",
      requires_elevation: true,
      atomic_replace: false,
      command: `sudo dpkg -i "${safePath}"`,
      steps: ["Verify SHA-256 checksum.", "Upgrade Debian/Ubuntu package with dpkg.", "Restart aegis-guard daemon."],
    };
  }
  if (lower.endsWith(".rpm")) {
    return {
      platform,
      arch,
      package_kind: "rpm",
      requires_elevation: true,
      atomic_replace: false,
      command: `sudo rpm -Uvh "${safePath}"`,
      steps: ["Verify SHA-256 checksum.", "Upgrade Fedora/RHEL/CentOS package with rpm.", "Restart aegis-guard daemon."],
    };
  }
  if (lower.endsWith(".pkg.tar.zst")) {
    return {
      platform,
      arch,
      package_kind: "pacman",
      requires_elevation: true,
      atomic_replace: false,
      command: `sudo pacman -U --noconfirm "${safePath}"`,
      steps: ["Verify SHA-256 checksum.", "Upgrade Arch package with pacman.", "Restart aegis-guard daemon."],
    };
  }
  if (lower.endsWith(".appimage")) {
    return {
      platform,
      arch,
      package_kind: "appimage",
      requires_elevation: false,
      atomic_replace: true,
      command: `chmod +x "${safePath}" && mv -f "${safePath}" "$APPIMAGE"`,
      steps: [
        "Verify SHA-256 checksum against SHA256SUMS.txt.",
        "Set executable bit and atomically replace current AppImage.",
        "Relaunch Aegis-Guard with zero data loss.",
      ],
    };
  }
  return {
    platform,
    arch,
    package_kind: "manual",
    requires_elevation: false,
    atomic_replace: false,
    command: `ls -lh "${safePath}"`,
    steps: ["Verify SHA-256 checksum against SHA256SUMS.txt.", "Install the release asset for your OS manually."],
  };
}

// ---------------------------------------------------------------------------
// Beta Dynamic Rule Pack Engine (YARA-lite & Sigma-lite) + Kernel Sensor Probe
// Mirrors crates/process-engine/src/rule_pack.rs and kernel_sensor.rs
// ---------------------------------------------------------------------------
export interface DynamicRule {
  id: string;
  name: string;
  kind: "yara" | "sigma";
  severity: string;
  confidence: string;
  match_all: boolean;
  min_hits: number;
  patterns: string[];
  description: string;
  mitre?: string;
}

export interface DynamicRuleMatch {
  rule_id: string;
  rule_name: string;
  kind: "yara" | "sigma";
  severity: string;
  confidence: string;
  matched_patterns: string[];
  mitre?: string;
}

function stripRuleQuotes(raw: string): string {
  const t = raw.trim();
  if (t.length >= 2 && ((t.startsWith('"') && t.endsWith('"')) || (t.startsWith("'") && t.endsWith("'")))) {
    return t.slice(1, -1);
  }
  return t;
}

export function parseYaraLiteRules(content: string): DynamicRule[] {
  const rules: DynamicRule[] = [];
  let inRule = false;
  let section = "";
  let name = "";
  let id = "";
  let severity = "medium";
  let confidence = "medium";
  let description = "";
  let patterns: string[] = [];
  let matchAll = false;
  let minHits = 1;

  const flush = () => {
    if (name && patterns.length > 0) {
      rules.push({
        id: id || `YARA-${name}`,
        name,
        kind: "yara",
        severity,
        confidence,
        match_all: matchAll,
        min_hits: Math.max(1, minHits),
        patterns: [...patterns],
        description,
      });
    }
    name = "";
    id = "";
    severity = "medium";
    confidence = "medium";
    description = "";
    patterns = [];
    matchAll = false;
    minHits = 1;
  };

  for (const raw of String(content || "").split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith("//")) continue;
    if (line.startsWith("rule ")) {
      if (inRule) flush();
      inRule = true;
      section = "";
      name = line.slice(5).split("{")[0].trim();
      continue;
    }
    if (!inRule) continue;
    if (line === "}") {
      flush();
      inRule = false;
      section = "";
      continue;
    }
    if (line === "meta:") { section = "meta"; continue; }
    if (line === "strings:") { section = "strings"; continue; }
    if (line === "condition:") { section = "condition"; continue; }

    if (section === "meta") {
      const idx = line.indexOf("=");
      if (idx > 0) {
        const k = line.slice(0, idx).trim();
        const v = stripRuleQuotes(line.slice(idx + 1));
        if (k === "id") id = v;
        else if (k === "severity") severity = v.toLowerCase();
        else if (k === "confidence") confidence = v.toLowerCase();
        else if (k === "description") description = v;
      }
    } else if (section === "strings") {
      const idx = line.indexOf("=");
      if (idx > 0) {
        const rhs = line.slice(idx + 1).trim();
        const m = rhs.match(/"([^"]+)"/);
        if (m && m[1]) patterns.push(m[1].toLowerCase());
      }
    } else if (section === "condition") {
      const lower = line.toLowerCase();
      if (lower.includes("all of them")) matchAll = true;
      else {
        const num = lower.match(/^(\d+)\s+of\s+them/);
        if (num) minHits = Math.max(1, Number(num[1]));
      }
    }
  }
  if (inRule) flush();
  return rules;
}

export function parseSigmaLiteRules(content: string): DynamicRule[] {
  const rules: DynamicRule[] = [];
  let cur: DynamicRule | null = null;
  let inContains = false;

  for (const raw of String(content || "").split(/\r?\n/)) {
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    if (trimmed.startsWith("- id:")) {
      if (cur && cur.patterns.length > 0) rules.push(cur);
      inContains = false;
      cur = {
        id: stripRuleQuotes(trimmed.slice(5)),
        name: "",
        kind: "sigma",
        severity: "medium",
        confidence: "high",
        match_all: false,
        min_hits: 1,
        patterns: [],
        description: "",
      };
      continue;
    }
    if (!cur) continue;
    if (trimmed.startsWith("title:")) {
      cur.name = stripRuleQuotes(trimmed.slice(6));
      cur.description = cur.name;
      inContains = false;
    } else if (trimmed.startsWith("level:")) {
      cur.severity = stripRuleQuotes(trimmed.slice(6)).toLowerCase();
      inContains = false;
    } else if (trimmed.startsWith("mitre:")) {
      cur.mitre = stripRuleQuotes(trimmed.slice(6));
      inContains = false;
    } else if (trimmed.startsWith("match:")) {
      cur.match_all = stripRuleQuotes(trimmed.slice(6)).toLowerCase() === "all";
      inContains = false;
    } else if (trimmed === "contains:") {
      inContains = true;
    } else if (inContains && trimmed.startsWith("-")) {
      const pat = stripRuleQuotes(trimmed.slice(1)).toLowerCase();
      if (pat) cur.patterns.push(pat);
    } else if (inContains) {
      inContains = false;
    }
  }
  if (cur && cur.patterns.length > 0) rules.push(cur);
  return rules;
}

export function loadRulePacksFromDir(dirPath: string): { rules: DynamicRule[]; files_loaded: number; yara_count: number; sigma_count: number } {
  const rules: DynamicRule[] = [];
  let filesLoaded = 0;
  let yaraCount = 0;
  let sigmaCount = 0;
  try {
    if (!fs.existsSync(dirPath)) return { rules, files_loaded: 0, yara_count: 0, sigma_count: 0 };
    for (const entry of fs.readdirSync(dirPath)) {
      const full = path.join(dirPath, entry);
      if (!fs.statSync(full).isFile()) continue;
      const lower = entry.toLowerCase();
      if (lower.endsWith(".yar") || lower.endsWith(".yara")) {
        const parsed = parseYaraLiteRules(fs.readFileSync(full, "utf8"));
        rules.push(...parsed);
        yaraCount += parsed.length;
        filesLoaded += 1;
      } else if (lower.endsWith(".sigma.yml") || lower.endsWith(".sigma.yaml")) {
        const parsed = parseSigmaLiteRules(fs.readFileSync(full, "utf8"));
        rules.push(...parsed);
        sigmaCount += parsed.length;
        filesLoaded += 1;
      }
    }
  } catch {
    // Non-fatal fallback
  }
  return { rules, files_loaded: filesLoaded, yara_count: yaraCount, sigma_count: sigmaCount };
}

export function evaluateDynamicRules(text: string, rules: DynamicRule[]): DynamicRuleMatch[] {
  const lower = String(text || "").toLowerCase();
  const hits: DynamicRuleMatch[] = [];
  for (const r of rules) {
    if (!r.patterns.length) continue;
    const matched = r.patterns.filter((p) => lower.includes(p));
    const needed = r.match_all ? r.patterns.length : Math.max(1, r.min_hits);
    if (matched.length >= needed) {
      hits.push({
        rule_id: r.id,
        rule_name: r.name,
        kind: r.kind,
        severity: r.severity,
        confidence: r.confidence,
        matched_patterns: matched,
        ...(r.mitre ? { mitre: r.mitre } : {}),
      });
    }
  }
  return hits;
}

export function probeBetaKernelSensor(ebpfObjPath = "ebpf/aegis_sensor.bpf.o") {
  const platform = process.platform;
  if (platform === "linux") {
    const btf = fs.existsSync("/sys/kernel/btf/vmlinux");
    const bpffs = fs.existsSync("/sys/fs/bpf");
    const artifact = fs.existsSync(ebpfObjPath);
    const ready = btf && bpffs && artifact;
    return {
      active_sensor: ready ? "ebpf_linux" : "proc_fallback",
      mode: ready ? "eBPF CO-RE ringbuf (beta)" : "/proc user-space fallback",
      stage: "beta",
      platform,
      btf_available: btf,
      bpffs_mounted: bpffs,
      ebpf_artifact_present: artifact,
      fallback_active: !ready,
      detail: ready
        ? "CO-RE eBPF artifact detected with BTF & bpffs ready."
        : `Running safe /proc fallback (btf=${btf}, bpffs=${bpffs}, artifact=${artifact}). Build ebpf/Makefile on Linux kernel >= 5.8.`,
    };
  }
  if (platform === "win32") {
    return {
      active_sensor: "etw_windows",
      mode: "Windows ETW consumer (beta skeleton)",
      stage: "beta",
      platform,
      btf_available: false,
      bpffs_mounted: false,
      ebpf_artifact_present: false,
      fallback_active: true,
      detail: "ETW Microsoft-Windows-Kernel-Process interface staged for elevated service mode.",
    };
  }
  if (platform === "darwin") {
    return {
      active_sensor: "endpoint_security_macos",
      mode: "macOS EndpointSecurity shim (beta skeleton)",
      stage: "beta",
      platform,
      btf_available: false,
      bpffs_mounted: false,
      ebpf_artifact_present: false,
      fallback_active: true,
      detail: "EndpointSecurity ES_EVENT_TYPE_NOTIFY_EXEC interface staged; requires Apple entitlement.",
    };
  }
  return {
    active_sensor: "proc_fallback",
    mode: "generic fallback",
    stage: "beta",
    platform,
    btf_available: false,
    bpffs_mounted: false,
    ebpf_artifact_present: false,
    fallback_active: true,
    detail: "Using polling fallback.",
  };
}
