import type { Confidence } from "../types";
export default function ConfidenceBadge({ confidence }: { confidence: Confidence }) {
  const norm = String(confidence || "low").toLowerCase();
  const cls = norm === "high" || norm === "critical" ? "badge--high" : norm === "medium" ? "badge--medium" : "badge--low";
  return <span className={`badge ${cls}`}>{norm.toUpperCase()}</span>;
}
