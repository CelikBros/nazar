import type { ReactNode } from "react";

export type IconName =
  | "activity"
  | "alert"
  | "check"
  | "chevron"
  | "database"
  | "exclamation"
  | "firewall"
  | "home"
  | "lock"
  | "menu"
  | "neutral"
  | "planned"
  | "progress"
  | "quarantine"
  | "roadmap"
  | "scan"
  | "shield"
  | "sparkles"
  | "vpn";

export type Tone = "ready" | "warning" | "error" | "neutral";

export function Icon({
  className = "",
  name,
  size = 20,
}: {
  className?: string;
  name: IconName;
  size?: number;
}) {
  const paths: Record<IconName, ReactNode> = {
    activity: <path d="M4 18V9m6 9V5m6 13v-6m6 6V3" />,
    alert: <path d="M12 4 2.8 20h18.4L12 4Zm0 6v4.5m0 2.7v.1" />,
    check: (
      <>
        <circle cx="12" cy="12" r="9" />
        <path d="m8 12.3 2.7 2.7L16 9.6" />
      </>
    ),
    chevron: <path d="m9 18 6-6-6-6" />,
    database: (
      <>
        <ellipse cx="12" cy="5" rx="8" ry="3" />
        <path d="M4 5v6c0 1.66 3.58 3 8 3s8-1.34 8-3V5M4 11v6c0 1.66 3.58 3 8 3s8-1.34 8-3v-6" />
      </>
    ),
    exclamation: (
      <>
        <circle cx="12" cy="12" r="9" />
        <path d="M12 7.5v5m0 3.4v.1" />
      </>
    ),
    firewall: (
      <>
        <path d="M4 4h16v16H4zM4 9h16M4 15h16M9 4v5m6 0v6m-6 0v5m11-8h-5M9 12H4" />
      </>
    ),
    home: <path d="m3 11 9-8 9 8M5 10v10h14V10M9 20v-6h6v6" />,
    lock: (
      <>
        <rect x="5" y="10" width="14" height="11" rx="2" />
        <path d="M8 10V7a4 4 0 0 1 8 0v3" />
      </>
    ),
    menu: <path d="M4 7h16M4 12h16M4 17h16" />,
    neutral: (
      <>
        <circle cx="12" cy="12" r="9" />
        <path d="M8.5 12h7" />
      </>
    ),
    planned: <circle cx="12" cy="12" r="9" strokeDasharray="3 3.28" />,
    progress: (
      <>
        <circle cx="12" cy="12" r="9" />
        <path d="M12 7v5l3.2 2" />
      </>
    ),
    quarantine: <path d="M4 7h16M6 7V4h12v3M7 7l1 14h8l1-14M10 11v6m4-6v6" />,
    roadmap: <path d="M5 6h14M5 12h9M5 18h12" />,
    scan: (
      <>
        <path d="M4 8V4h4m8 0h4v4M4 16v4h4m8 0h4v-4" />
        <circle cx="11" cy="11" r="4" />
        <path d="m14 14 4 4" />
      </>
    ),
    shield: <path d="M12 3 4.5 6v5.5c0 4.6 3.2 8 7.5 9.5 4.3-1.5 7.5-4.9 7.5-9.5V6L12 3Zm-3 9h6" />,
    sparkles: (
      <>
        <path d="m12 3 1.25 3.35L16.6 7.6l-3.35 1.25L12 12.2l-1.25-3.35L7.4 7.6l3.35-1.25L12 3Z" />
        <path d="m18.2 13.2.8 2.05 2.05.8-2.05.8-.8 2.05-.8-2.05-2.05-.8 2.05-.8.8-2.05Z" />
        <path d="m5.3 13.8.65 1.65 1.65.65-1.65.65-.65 1.65-.65-1.65-1.65-.65 1.65-.65.65-1.65Z" />
      </>
    ),
    vpn: (
      <>
        <circle cx="12" cy="12" r="9" />
        <path d="M3 12h18M12 3c2.3 2.5 3.5 5.5 3.5 9s-1.2 6.5-3.5 9c-2.3-2.5-3.5-5.5-3.5-9S9.7 5.5 12 3Z" />
      </>
    ),
  };

  return (
    <svg aria-hidden="true" className={`icon ${className}`} fill="none" height={size} viewBox="0 0 24 24" width={size}>
      <g stroke="currentColor" strokeLinecap="round" strokeLinejoin="round" strokeWidth="1.7">
        {paths[name]}
      </g>
    </svg>
  );
}

const toneIcons: Record<Tone, IconName> = {
  ready: "check",
  warning: "exclamation",
  error: "alert",
  neutral: "neutral",
};

/** Colour and shape repeat a condition that the text beside the icon states. */
export function ToneIcon({ name, size = 16, tone }: { name?: IconName; size?: number; tone: Tone }) {
  return (
    <Icon className={`tone-icon tone-icon--${tone}`} name={name ?? toneIcons[tone]} size={size} />
  );
}
