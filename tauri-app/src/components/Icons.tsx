import type { View } from "./Sidebar";

interface IconProps {
  size?: number;
  className?: string;
}

export function NavIcon({ view, size = 15 }: { view: View; size?: number }) {
  const props = {
    width: size,
    height: size,
    viewBox: "0 0 16 16",
    fill: "none",
    stroke: "currentColor",
    strokeWidth: 1.5,
    strokeLinecap: "round" as const,
    strokeLinejoin: "round" as const,
    "aria-hidden": true as const,
  };

  switch (view) {
    case "processes":
      return (
        <svg {...props}>
          <rect x="2" y="2.5" width="12" height="11" rx="2" />
          <path d="M4.5 9.5L6.5 6.5L8.5 10L10.5 6L11.5 8" />
        </svg>
      );
    case "telemetry":
      return (
        <svg {...props}>
          <path d="M2.5 4h11M2.5 8h7.5M2.5 12h11" />
          <circle cx="12.5" cy="8" r="1.2" fill="currentColor" stroke="none" />
        </svg>
      );
    case "network":
      return (
        <svg {...props}>
          <circle cx="8" cy="8" r="5.5" />
          <path d="M2.5 8h11M8 2.5a8.5 8.5 0 0 1 0 11M8 2.5a8.5 8.5 0 0 0 0 11" />
        </svg>
      );
    case "forensics":
      return (
        <svg {...props}>
          <path d="M8 2L13 4.2V7.8C13 11 10.9 13.4 8 14.3C5.1 13.4 3 11 3 7.8V4.2L8 2Z" />
          <path d="M5.8 8.2L7.3 9.7L10.4 6.6" />
        </svg>
      );
    case "devices":
      return (
        <svg {...props}>
          <rect x="4" y="6.5" width="8" height="7" rx="1.5" />
          <path d="M5.7 6.5V3.5h4.6v3M7.2 4.8v.6M8.8 4.8v.6" />
          <path d="M8 9.2v2.2" />
        </svg>
      );
    case "journal":
      return (
        <svg {...props}>
          <path d="M8 2.5L13.5 12.5H2.5L8 2.5Z" />
          <path d="M8 6.5V9.3" />
          <circle cx="8" cy="11" r=".6" fill="currentColor" stroke="none" />
        </svg>
      );
    case "intel":
      return (
        <svg {...props}>
          <circle cx="7.2" cy="7.2" r="4.5" />
          <path d="M10.5 10.5L13.5 13.5" />
          <circle cx="7.2" cy="7.2" r="1.5" />
        </svg>
      );
    case "canary":
      return (
        <svg {...props}>
          <path d="M8 2.2V5.5M5 4L8 7L11 4M3.5 11.5L12.5 11.5M5 11.5L8 8.5L11 11.5" />
        </svg>
      );
    case "audit":
      return (
        <svg {...props}>
          <rect x="4" y="2.2" width="8" height="11.6" rx="1.5" />
          <path d="M6.2 5.5H9.8M6.2 8H9.8M6.2 10.5H8.5" />
        </svg>
      );
    case "debug":
      return (
        <svg {...props}>
          <circle cx="8" cy="8" r="5.5" />
          <path d="M4.2 11.8L11.8 4.2" />
        </svg>
      );
    case "settings":
      return (
        <svg {...props}>
          <circle cx="8" cy="8" r="2.2" />
          <path d="M8 2V3.6M8 12.4V14M2 8H3.6M12.4 8H14M3.8 3.8L4.9 4.9M11.1 11.1L12.2 12.2M12.2 3.8L11.1 4.9M4.9 11.1L3.8 12.2" />
        </svg>
      );
  }
}

export function ChevronDownIcon({ size = 14, className = "" }: IconProps) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 16 16"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.75}
      strokeLinecap="round"
      strokeLinejoin="round"
      className={className}
      aria-hidden="true"
    >
      <path d="M4 6L8 10L12 6" />
    </svg>
  );
}

export function ChevronRightIcon({ size = 12, className = "" }: IconProps) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 16 16"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.75}
      strokeLinecap="round"
      strokeLinejoin="round"
      className={className}
      aria-hidden="true"
    >
      <path d="M6 4L10 8L6 12" />
    </svg>
  );
}

export function CheckIcon({ size = 13, className = "" }: IconProps) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 16 16"
      fill="none"
      stroke="currentColor"
      strokeWidth={2}
      strokeLinecap="round"
      strokeLinejoin="round"
      className={className}
      aria-hidden="true"
    >
      <path d="M3.5 8.5L6.5 11.5L12.5 5" />
    </svg>
  );
}

export function DownloadIcon({ size = 14, className = "" }: IconProps) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 16 16"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.6}
      strokeLinecap="round"
      strokeLinejoin="round"
      className={className}
      aria-hidden="true"
    >
      <path d="M8 2.5V10.5M4.8 7.5L8 10.7L11.2 7.5M3 13.5H13" />
    </svg>
  );
}
