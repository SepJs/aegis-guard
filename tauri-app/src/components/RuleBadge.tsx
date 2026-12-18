export default function RuleBadge({ rule }: { rule: string }) {
  const cls = rule.startsWith("PAR")
    ? "rule-badge--par"
    : rule.startsWith("PATH")
    ? "rule-badge--path"
    : rule.startsWith("ARG")
    ? "rule-badge--arg"
    : rule.startsWith("ENV")
    ? "rule-badge--env"
    : rule.startsWith("AV-")
    ? "rule-badge--av"
    : rule.startsWith("HEUR-")
    ? "rule-badge--heur"
    : rule.startsWith("IOC-")
    ? "rule-badge--ioc"
    : rule.startsWith("CANARY")
    ? "rule-badge--canary"
    : rule.startsWith("NET-")
    ? "rule-badge--net"
    : rule.startsWith("PKT-")
    ? "rule-badge--pkt"
    : "rule-badge--unk";
  const title = rule.startsWith("PAR")
    ? "Suspicious parentage"
    : rule.startsWith("PATH")
    ? "Anomalous exec path"
    : rule.startsWith("ARG")
    ? "Cmdline obfuscation"
    : rule.startsWith("ENV")
    ? "Env manipulation"
    : rule.startsWith("AV-")
    ? "Antivirus signature hit"
    : rule.startsWith("HEUR-")
    ? "Heuristic binary/script detection"
    : rule.startsWith("IOC-")
    ? "Threat intelligence IOC match"
    : rule.startsWith("CANARY")
    ? "Honeytoken tripwire alert"
    : rule.startsWith("NET-") || rule.startsWith("PKT-")
    ? "Network & packet IDS rule"
    : rule;
  return <span className={`rule-badge ${cls}`} title={title}>{rule}</span>;
}
