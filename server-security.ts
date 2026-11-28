import crypto from "crypto";
import net from "net";
import path from "path";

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
];

const PE_INJECTION_APIS = [
  fromChunks(["Virtual", "AllocEx"]),
  fromChunks(["WriteProcess", "Memory"]),
  fromChunks(["CreateRemote", "Thread"]),
  fromChunks(["NtUnmapView", "OfSection"]),
];

const DOUBLE_EXT_MASQUERADES = [
  ".pdf.exe", ".doc.exe", ".docx.exe", ".xls.exe", ".jpg.exe", ".png.exe",
  ".doc.scr", ".pdf.scr", ".txt.sh", ".pdf.sh", ".jpg.sh", ".png.elf", ".pdf.bat",
];

const SYSTEM_TRUSTED_EXE_PREFIXES = [
  "/usr/bin/", "/usr/sbin/", "/usr/lib/", "/usr/libexec/", "/lib/", "/lib64/",
  "/bin/", "/sbin/", "/opt/", "/snap/", "/tmp/.mount_", "/app/", "/system/",
];

export const BENIGN_DESKTOP_DAEMONS = new Set([
  "gnome-shell", "gnome-session", "gnome-session-binary", "gnome-session-ctl",
  "gnome-keyring-daemon", "gnome-terminal-server", "gsd-xsettings", "gsd-power",
  "gsd-media-keys", "gsd-color", "gsd-keyboard", "gsd-sound", "gsd-wacom",
  "gsd-sharing", "gsd-rfkill", "gsd-screensaver-proxy", "gsd-datetime", "mutter",
  "xwayland", "xorg", "kwin_x11", "kwin_wayland", "plasmashell", "kded5", "kded6",
  "systemd", "systemd-journald", "systemd-udevd", "systemd-logind", "systemd-resolved",
  "dbus-daemon", "dbus-broker", "dbus-launch", "pipewire", "pipewire-pulse",
  "wireplumber", "pulseaudio", "gdm", "gdm3", "gdm-session-worker", "sddm",
  "lightdm", "polkitd", "at-spi-bus-launcher", "at-spi2-registryd", "gvfsd",
  "gvfsd-fuse", "xdg-desktop-portal", "xdg-desktop-portal-gtk", "xdg-desktop-portal-gnome",
  "xdg-document-portal", "xdg-permission-store", "tracker-miner-fs-3", "dconf-service",
  "evolution-source-registry", "evolution-alarm-notify", "goa-daemon", "ibus-daemon",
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
    cmdJoined.includes("server.ts") && cmdJoined.includes("tsx") ||
    cmdJoined.includes("aegis-process-engine") ||
    cmdJoined.includes("aegis-network-observer")
  ) {
    return true;
  }
  return false;
}

export function isBenignSystemProcess(proc: { name?: string; exe?: string | null }): boolean {
  const nameLower = (proc.name || "").toLowerCase();
  const exeLower = (proc.exe || "").toLowerCase();
  if (BENIGN_DESKTOP_DAEMONS.has(nameLower) || nameLower.startsWith("gsd-") || nameLower.startsWith("gvfs") || nameLower.startsWith("xdg-")) {
    return true;
  }
  if (exeLower.startsWith("/tmp/.mount_")) {
    // Legitimate AppImage FUSE mount point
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
  elfClass?: "32-bit" | "64-bit";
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
    return { format: "Mach-O Executable", isBenignCompressed: false, isExecutable: true, isElf: false, isPe: false };
  }
  if (b.length >= 4 && b[0] === 0x50 && b[1] === 0x4b && (b[2] === 0x03 || b[2] === 0x05)) {
    return { format: "ZIP/OpenXML Archive", isBenignCompressed: true, isExecutable: false, isElf: false, isPe: false };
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
    return { format: "PDF Document", isBenignCompressed: true, isExecutable: false, isElf: false, isPe: false };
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

export function scanBytesWithEngine(
  targetLabel: string,
  buf: Buffer,
  trustedApps: any[],
  threatIntelFeed: Array<{ ioc: string; kind: string; feed: string; threat_type: string; confidence: number }>
): any {
  const sha256 = crypto.createHash("sha256").update(buf).digest("hex");
  const md5 = crypto.createHash("md5").update(buf).digest("hex");
  const entropy = calculateShannonEntropy(buf);
  const format = detectFileFormat(buf, targetLabel);
  const latin1Content = buf.toString("latin1");
  const targetLower = targetLabel.toLowerCase();

  // Never flag Aegis-Guard's own binary or security definition files
  if (
    targetLower.includes("aegis-guard") ||
    targetLower.includes("aegis-process-engine") ||
    targetLower.includes("aegis-network-observer") ||
    targetLower.includes("aegis-installer") ||
    isAegisOwnSourceFile(targetLabel)
  ) {
    return {
      id: `res-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
      target_path: targetLabel,
      file_path: targetLabel,
      is_infected: false,
      rule_matched: "AEGIS_SELF_PROTECTED",
      detection_method: "Self-Integrity Exclusion",
      family: "Trusted",
      category: "Clean",
      confidence: "HIGH",
      entropy,
      file_size: buf.length,
      is_quarantined: false,
      quarantined: false,
      hash_sha256: sha256,
      sha256,
      indicators: [`SELF_COMPONENT`, `FORMAT:${format.format}`],
      remediation_status: "CLEAN",
      scanned_at: Date.now(),
      status: "clean",
    };
  }

  const wl = trustedApps.find((a) => a.path === targetLabel || a.sha256 === sha256);
  if (wl) {
    return {
      id: `res-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
      target_path: targetLabel,
      file_path: targetLabel,
      is_infected: false,
      rule_matched: "USER_SAFEGUARD_WHITELIST",
      detection_method: "Developer Safeguard Exclusion",
      user_verdict: "trusted_user_app",
      family: "Trusted",
      category: "Whitelisted",
      confidence: "HIGH",
      entropy,
      file_size: buf.length,
      is_quarantined: false,
      quarantined: false,
      hash_sha256: sha256,
      sha256,
      indicators: [`WHITELISTED:${wl.name || wl.path}`, `FORMAT:${format.format}`],
      remediation_status: "SAFEGUARDED",
      scanned_at: Date.now(),
      status: "user_whitelisted",
    };
  }

  // 1. Threat Intel Cryptographic Hashes (MD5/SHA256)
  const hashHit = threatIntelFeed.find((e) => (e.kind === "sha256" && e.ioc === sha256) || (e.kind === "md5" && e.ioc === md5));
  if (hashHit) {
    return {
      id: `res-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
      target_path: targetLabel,
      file_path: targetLabel,
      is_infected: true,
      threat_name: `ThreatIntel/${hashHit.threat_type}`,
      malware_name: `ThreatIntel/${hashHit.threat_type}`,
      rule_matched: `IOC-HASH-${hashHit.kind.toUpperCase()}`,
      detection_method: "Cryptographic Hash Feed Match",
      family: hashHit.threat_type,
      category: hashHit.threat_type,
      confidence: "HIGH",
      entropy,
      file_size: buf.length,
      is_quarantined: false,
      quarantined: false,
      hash_sha256: sha256,
      sha256,
      indicators: [`${hashHit.kind.toUpperCase()}:${hashHit.ioc}`, `FEED:${hashHit.feed}`],
      remediation_status: "UNREMEDIATED",
      scanned_at: Date.now(),
      status: "infected",
    };
  }

  const isSystemTrustedPath = SYSTEM_TRUSTED_EXE_PREFIXES.some((p) => targetLower.startsWith(p));

  // 2. Binary & String Signature Inspection (skip false hits inside benign compressed containers and system libs for generic APIs)
  for (const sig of VIRUS_SIGNATURES) {
    if (sig.id === "AV-001" && format.isBenignCompressed) continue;
    // Generic libc symbols (e.g. memfd_create in ELF GOT/symtab of gnome-shell/systemd/chromium) should not trigger on OS system binaries
    if (sig.id === "AV-021" && format.isElf && isSystemTrustedPath) continue;
    if (format.isBenignCompressed && sig.id !== "AV-000") continue;

    if (buf.includes(Buffer.from(sig.pattern, "utf8")) || latin1Content.includes(sig.pattern)) {
      return {
        id: `res-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
        target_path: targetLabel,
        file_path: targetLabel,
        is_infected: true,
        threat_name: sig.name,
        malware_name: sig.name,
        rule_matched: `${sig.rule_code}: ${sig.name}`,
        detection_method: "Deep Byte Signature Scan",
        family: sig.family,
        category: sig.category,
        confidence: "HIGH",
        entropy,
        file_size: buf.length,
        is_quarantined: false,
        quarantined: false,
        hash_sha256: sha256,
        sha256,
        indicators: [sig.pattern, `FORMAT:${format.format}`, `SHA256:${sha256.substring(0, 12)}...`, `ENTROPY:${entropy}`],
        remediation_status: "UNREMEDIATED",
        scanned_at: Date.now(),
        status: "infected",
      };
    }
  }

  // 3a. Masqueraded double extension detection (e.g. invoice.pdf.exe / photo.png.elf)
  if (DOUBLE_EXT_MASQUERADES.some((ext) => targetLower.endsWith(ext))) {
    return {
      id: `res-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
      target_path: targetLabel,
      file_path: targetLabel,
      is_infected: false,
      threat_name: "Heuristic/Masquerade.DoubleExt",
      malware_name: "Heuristic/Masquerade.DoubleExt",
      rule_matched: "HEUR-EXT-001",
      detection_method: "Filename Extension Masquerade Check",
      family: "Trojan",
      category: "Masquerade",
      confidence: "HIGH",
      entropy,
      file_size: buf.length,
      is_quarantined: false,
      quarantined: false,
      hash_sha256: sha256,
      sha256,
      indicators: [`DOUBLE_EXTENSION:${path.basename(targetLabel)}`, `FORMAT:${format.format}`],
      remediation_status: "REVIEW_REQUIRED",
      scanned_at: Date.now(),
      status: "suspicious",
    };
  }

  // 3b. PE Multi-Indicator Process Injection Heuristic
  if (format.isPe) {
    const matchedPeApis = PE_INJECTION_APIS.filter((api) => latin1Content.includes(api));
    if (matchedPeApis.length >= 2) {
      return {
        id: `res-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
        target_path: targetLabel,
        file_path: targetLabel,
        is_infected: false,
        threat_name: "Heuristic/PE.ProcessInjection",
        malware_name: "Heuristic/PE.ProcessInjection",
        rule_matched: "HEUR-PE-001",
        detection_method: "PE Import & Injection Heuristic",
        family: "Trojan",
        category: "ProcessInjection",
        confidence: "HIGH",
        entropy,
        file_size: buf.length,
        is_quarantined: false,
        quarantined: false,
        hash_sha256: sha256,
        sha256,
        indicators: [...matchedPeApis.map((a) => `API:${a}`), `ENTROPY:${entropy}/8.0`],
        remediation_status: "REVIEW_REQUIRED",
        scanned_at: Date.now(),
        status: "suspicious",
      };
    }
  }

  // 3c. Script / Shell Staged Dropper Heuristic (external remote fetch + decode/pipe)
  if (!format.isBenignCompressed && !format.isElf && buf.length < 512 * 1024) {
    const lowerText = latin1Content.toLowerCase();
    const hasNet = hasExternalRemoteFetch(lowerText);
    const hasDecodeStage =
      lowerText.includes("base64 -d") ||
      lowerText.includes("base64 --decode") ||
      lowerText.includes("frombase64string") ||
      lowerText.includes("invoke-expression");
    const hasPipeExec = /\|\s*(sh|bash|zsh|dash|python|pwsh)/.test(lowerText);
    if (hasNet && hasDecodeStage && hasPipeExec) {
      return {
        id: `res-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
        target_path: targetLabel,
        file_path: targetLabel,
        is_infected: false,
        threat_name: "Heuristic/Script.StagedDropper",
        malware_name: "Heuristic/Script.StagedDropper",
        rule_matched: "HEUR-SCRIPT-001",
        detection_method: "Multi-Stage Dropper Script Analysis",
        family: "Dropper",
        category: "StagedDropper",
        confidence: "HIGH",
        entropy,
        file_size: buf.length,
        is_quarantined: false,
        quarantined: false,
        hash_sha256: sha256,
        sha256,
        indicators: ["EXTERNAL_FETCH", "BASE64_OR_IEX_STAGE", "PIPE_TO_INTERPRETER"],
        remediation_status: "REVIEW_REQUIRED",
        scanned_at: Date.now(),
        status: "suspicious",
      };
    }
  }

  // 3d. ELF Multi-Signal Heuristic Check (volatile temp packed binary or multi-indicator volatile ELF)
  if (format.isElf && !isSystemTrustedPath) {
    const hasMemfd = latin1Content.includes(fromChunks(["memfd_", "create"]));
    const hasPtrace = latin1Content.includes(fromChunks(["pt", "race"]));
    const hasLdPreload = latin1Content.includes("LD_PRELOAD=");
    const inVolatilePath = /^\/(tmp|dev\/shm|var\/tmp)\//.test(targetLabel) && !targetLabel.startsWith("/tmp/.mount_");
    const elfSignals = [hasMemfd, hasPtrace, hasLdPreload, inVolatilePath].filter(Boolean).length;

    if (elfSignals >= 2 || (entropy >= 7.8 && buf.length > 2048)) {
      const reasons: string[] = [`FORMAT:ELF-${format.elfClass}`, `ENTROPY:${entropy}/8.0`];
      if (hasMemfd) reasons.push("API:memfd_create");
      if (hasPtrace) reasons.push("API:ptrace");
      if (hasLdPreload) reasons.push("ENV:LD_PRELOAD");
      if (inVolatilePath) reasons.push("PATH:TEMP_VOLATILE");

      return {
        id: `res-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
        target_path: targetLabel,
        file_path: targetLabel,
        is_infected: false,
        malware_name: entropy >= 7.8 ? "Heuristic/PackedELF.Dropper" : "Heuristic/ELF.MultiIndicator",
        rule_matched: "HEUR-ELF-001",
        detection_method: "ELF Binary Structure & Entropy Inspection",
        family: "Suspicious",
        category: entropy >= 7.8 ? "PackedExecutable" : "SuspiciousELF",
        confidence: elfSignals >= 2 ? "HIGH" : "MEDIUM",
        entropy,
        file_size: buf.length,
        is_quarantined: false,
        quarantined: false,
        hash_sha256: sha256,
        sha256,
        indicators: reasons,
        remediation_status: "REVIEW_REQUIRED",
        scanned_at: Date.now(),
        status: "suspicious",
      };
    }
  }

  // 4. Legitimate high-entropy compressed formats (PNG/ZIP/GZIP/PDF/WASM) are CLEAN, never false-positived!
  return {
    id: `res-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
    target_path: targetLabel,
    file_path: targetLabel,
    is_infected: false,
    rule_matched: format.isBenignCompressed
      ? `CLEAN (${format.format} verified · ${VIRUS_SIGNATURES.length} signatures checked)`
      : `CLEAN (${VIRUS_SIGNATURES.length} signatures checked)`,
    detection_method: "Deep Byte, Magic Header & Hash Verification",
    family: "Benign",
    category: format.isBenignCompressed ? "CompressedVerified" : "Clean",
    confidence: "HIGH",
    entropy,
    file_size: buf.length,
    is_quarantined: false,
    quarantined: false,
    hash_sha256: sha256,
    sha256,
    indicators: [`FORMAT:${format.format}`, `SHA256:${sha256.substring(0, 12)}...`, `ENTROPY:${entropy}`],
    remediation_status: "CLEAN",
    scanned_at: Date.now(),
    status: "clean",
  };
}

export const BROWSER_NAMES = new Set(["firefox", "firefox-bin", "chromium", "chromium-browser", "chrome", "brave", "msedge", "opera"]);
export const SHELL_NAMES = new Set(["bash", "sh", "dash", "zsh", "fish", "ksh", "ash", "pwsh"]);
export const DEV_TOOLCHAIN_PROCS = new Set([
  "npm", "npx", "yarn", "pnpm", "bun", "node", "nodejs", "tsx", "vite", "esbuild",
  "tsc", "eslint", "jest", "vitest", "cargo", "rustc", "go", "git", "pip", "pip3",
  "ps", "ls", "cat", "head", "tail", "grep", "rg", "find", "awk", "sed", "ss", "ip", "top", "htop",
]);
export const SUSPICIOUS_PATHS = ["/tmp/", "/dev/shm/", "/var/tmp/"];
export const TRUSTED_REGISTRIES = ["registry.npmjs.org", "pypi.org", "github.com", "crates.io", "nodejs.org"];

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

  const childName = p.name.toLowerCase();
  const parent = procByPid.get(p.ppid);
  const parentName = parent ? parent.name.toLowerCase() : "";
  const cmdStr = p.cmdline.join(" ").toLowerCase();
  const exeLower = (p.exe || "").toLowerCase();

  // Never flag standard inspection utilities reading commands (e.g. grep/ps/tail/aegis server itself)
  if (["grep", "rg", "ps", "top", "htop", "tail", "head"].includes(childName)) {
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
  // P2 HIGH (70-89): Browser spawning interactive shell
  else if (SHELL_NAMES.has(childName) && BROWSER_NAMES.has(parentName)) {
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

  if (cmdStr.includes("curl") || cmdStr.includes("wget") || cmdStr.includes("downloadstring")) {
    const isLoopback = hasOnlyLoopbackUrls(cmdStr) && (!dest || dest === "127.0.0.1" || dest === "localhost" || dest === "::1");
    const fromTrusted = TRUSTED_REGISTRIES.some((r) => dest.includes(r) || cmdStr.includes(r));
    if (isLoopback) {
      flags.push("LOCAL_LOOPBACK_HTTP");
      factors.push({ name: "Loopback API Call", impact: 0, desc: "Localhost IPC/health check (no external ingress)" });
    } else if (fromTrusted && !webParents.includes(parentName)) {
      risk += 5;
      flags.push("DEV_REGISTRY_FETCH");
      factors.push({ name: "Trusted Package Registry Fetch", impact: 5, desc: `Approved registry destination (${dest || "npmjs/github"})` });
    } else {
      risk += 28;
      if (primaryRule === "BASELINE") primaryRule = "NET-001";
      flags.push("INGRESS_TRANSFER");
      factors.push({ name: "External Ingress Tool", impact: 28, desc: "Downloads payload from unverified external host" });
      mitre_tactic = "Command and Control";
      mitre_technique = "Ingress Tool Transfer (T1105)";
    }
  }

  if (cmdStr.includes("/dev/shm/") || (/\/(tmp|var\/tmp)\/\./.test(cmdStr) && !cmdStr.includes("/tmp/.mount_"))) {
    risk += 35;
    primaryRule = "PATH-001";
    flags.push("EPHEMERAL_HIDDEN_DROP");
    factors.push({ name: "Ephemeral/Hidden Drop Path", impact: 35, desc: "Targets volatile /dev/shm or hidden /tmp dotfile" });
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

  if (webParents.includes(parentName) && (scriptInterpreters.has(procName) || procName === "curl" || procName === "wget")) {
    risk += 35;
    if (primaryRule === "BASELINE") primaryRule = "PAR-001";
    flags.push("SUSPICIOUS_PARENTAGE");
    factors.push({ name: "Web/Browser Parentage", impact: 35, desc: `${parentName} (UID ${uid}) spawned ${procName}` });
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

  if (DEV_TOOLCHAIN_PROCS.has(procName) && risk <= 15) {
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
