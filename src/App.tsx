import { useEffect, useState, type ReactNode } from "react";
import { invoke } from "@tauri-apps/api/core";
import { detectLanguage, translate, type Language, type TranslationKey } from "./i18n";
import "./App.css";

type ModuleId = "scanner" | "realtime" | "firewall" | "vpn";
type ModuleState = "foundation" | "planned";

type DashboardSnapshot = {
  productName: string;
  appVersion: string;
  platform: string;
  protectionState: "setup_required";
  threatDatabase: {
    state: "not_installed";
    version: string | null;
    signatureCount: number;
  };
  modules: Array<{ id: ModuleId; state: ModuleState }>;
  activities: Array<{ id: "foundation_ready"; level: "info" }>;
};

type IconName =
  | "activity"
  | "chevron"
  | "database"
  | "firewall"
  | "home"
  | "lock"
  | "menu"
  | "quarantine"
  | "scan"
  | "settings"
  | "shield"
  | "vpn";

const navigation: Array<{
  labelKey: TranslationKey;
  icon: IconName;
  available: boolean;
}> = [
  { labelKey: "navHome", icon: "home", available: true },
  { labelKey: "navScan", icon: "scan", available: false },
  { labelKey: "navProtection", icon: "shield", available: false },
  { labelKey: "navFirewall", icon: "firewall", available: false },
  { labelKey: "navVpn", icon: "vpn", available: false },
  { labelKey: "navQuarantine", icon: "quarantine", available: false },
  { labelKey: "navActivity", icon: "activity", available: false },
];

const moduleContent: Record<
  ModuleId,
  { icon: IconName; nameKey: TranslationKey; descriptionKey: TranslationKey }
> = {
  scanner: {
    icon: "scan",
    nameKey: "moduleScannerName",
    descriptionKey: "moduleScannerDescription",
  },
  realtime: {
    icon: "shield",
    nameKey: "moduleRealtimeName",
    descriptionKey: "moduleRealtimeDescription",
  },
  firewall: {
    icon: "firewall",
    nameKey: "moduleFirewallName",
    descriptionKey: "moduleFirewallDescription",
  },
  vpn: {
    icon: "vpn",
    nameKey: "moduleVpnName",
    descriptionKey: "moduleVpnDescription",
  },
};

function Icon({ name, size = 20 }: { name: IconName; size?: number }) {
  const paths: Record<IconName, ReactNode> = {
    activity: <path d="M4 18V9m6 9V5m6 13v-6m6 6V3" />,
    chevron: <path d="m9 18 6-6-6-6" />,
    database: (
      <>
        <ellipse cx="12" cy="5" rx="8" ry="3" />
        <path d="M4 5v6c0 1.66 3.58 3 8 3s8-1.34 8-3V5M4 11v6c0 1.66 3.58 3 8 3s8-1.34 8-3v-6" />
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
    quarantine: <path d="M4 7h16M6 7V4h12v3M7 7l1 14h8l1-14M10 11v6m4-6v6" />,
    scan: (
      <>
        <path d="M4 8V4h4m8 0h4v4M4 16v4h4m8 0h4v-4" />
        <circle cx="11" cy="11" r="4" />
        <path d="m14 14 4 4" />
      </>
    ),
    settings: (
      <>
        <circle cx="12" cy="12" r="3" />
        <path d="M19 12a7 7 0 0 0-.1-1l2-1.5-2-3.4-2.4 1A7 7 0 0 0 15 6l-.3-2.6h-4L10.4 6A7 7 0 0 0 9 7.1l-2.4-1-2 3.4 2 1.5a7 7 0 0 0 0 2l-2 1.5 2 3.4 2.4-1a7 7 0 0 0 1.4 1.1l.3 2.6h4L15 18a7 7 0 0 0 1.5-1.1l2.4 1 2-3.4-2-1.5c.1-.3.1-.7.1-1Z" />
      </>
    ),
    shield: <path d="M12 3 4.5 6v5.5c0 4.6 3.2 8 7.5 9.5 4.3-1.5 7.5-4.9 7.5-9.5V6L12 3Zm-3 9h6" />,
    vpn: (
      <>
        <circle cx="12" cy="12" r="9" />
        <path d="M3 12h18M12 3c2.3 2.5 3.5 5.5 3.5 9s-1.2 6.5-3.5 9c-2.3-2.5-3.5-5.5-3.5-9S9.7 5.5 12 3Z" />
      </>
    ),
  };

  return (
    <svg aria-hidden="true" className="icon" fill="none" height={size} viewBox="0 0 24 24" width={size}>
      <g stroke="currentColor" strokeLinecap="round" strokeLinejoin="round" strokeWidth="1.7">
        {paths[name]}
      </g>
    </svg>
  );
}

function BrandMark({ large = false }: { large?: boolean }) {
  return (
    <div className={`brand-mark ${large ? "brand-mark--large" : ""}`}>
      <Icon name="shield" size={large ? 30 : 22} />
    </div>
  );
}

function App() {
  const [language, setLanguage] = useState<Language>(detectLanguage);
  const [snapshot, setSnapshot] = useState<DashboardSnapshot | null>(null);
  const [loadError, setLoadError] = useState(false);
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const t = (key: TranslationKey, variables?: Record<string, string | number>) =>
    translate(language, key, variables);

  useEffect(() => {
    let active = true;
    invoke<DashboardSnapshot>("get_dashboard_snapshot")
      .then((result) => active && setSnapshot(result))
      .catch(() => active && setLoadError(true));
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    document.documentElement.lang = language;
    window.localStorage.setItem("ergenekon.language", language);
  }, [language]);

  if (loadError) {
    return (
      <main className="center-screen">
        <BrandMark large />
        <h1>{t("startupErrorTitle")}</h1>
        <p>{t("startupError")}</p>
        <small>{t("startupErrorHint")}</small>
      </main>
    );
  }

  if (!snapshot) {
    return (
      <main className="center-screen">
        <BrandMark large />
        <p className="loading-label">{t("loading")}</p>
        <div className="loading-line" aria-hidden="true" />
      </main>
    );
  }

  return (
    <div className="app-shell">
      <aside className={`sidebar ${sidebarOpen ? "sidebar--open" : ""}`}>
        <div className="brand">
          <BrandMark />
          <div>
            <strong>{snapshot.productName}</strong>
            <span>{t("appSubtitle")}</span>
          </div>
        </div>

        <nav aria-label={t("securityCenter")} className="navigation">
          {navigation.map((item) => (
            <button
              aria-current={item.available ? "page" : undefined}
              className={`navigation__item ${item.available ? "navigation__item--active" : ""}`}
              disabled={!item.available}
              key={item.labelKey}
              type="button"
            >
              <Icon name={item.icon} />
              <span>{t(item.labelKey)}</span>
              {!item.available && <small>{t("comingSoon")}</small>}
            </button>
          ))}
        </nav>

        <div className="sidebar__footer">
          <div className="secure-runtime">
            <Icon name="lock" size={16} />
            <span>{t("unprivilegedInterface")}</span>
          </div>
          <span>v{snapshot.appVersion} · {snapshot.platform}</span>
        </div>
      </aside>

      {sidebarOpen && (
        <button
          aria-label={t("closeMenu")}
          className="sidebar-backdrop"
          onClick={() => setSidebarOpen(false)}
          type="button"
        />
      )}

      <main className="workspace">
        <header className="topbar">
          <button
            aria-label={t("openMenu")}
            className="icon-button menu-button"
            onClick={() => setSidebarOpen((open) => !open)}
            type="button"
          >
            <Icon name="menu" />
          </button>
          <div className="topbar__copy">
            <span>{t("securityCenter")}</span>
            <strong>{t("overview")}</strong>
          </div>
          <div className="language-switch" aria-label="Language / Dil">
            {(["tr", "en"] as const).map((option) => (
              <button
                aria-pressed={language === option}
                className={language === option ? "language-switch__active" : ""}
                key={option}
                onClick={() => setLanguage(option)}
                type="button"
              >
                {option.toUpperCase()}
              </button>
            ))}
          </div>
          <button aria-label={t("settingsComingSoon")} className="icon-button" disabled type="button">
            <Icon name="settings" />
          </button>
        </header>

        <div className="dashboard">
          <section className="hero" aria-labelledby="protection-title">
            <div className="hero__content">
              <div className="hero__eyebrow">
                <span className="status-dot" />
                {t("developmentEnvironment")}
              </div>
              <h1 id="protection-title">{t("protectionTitle")}</h1>
              <p>{t("protectionDescription")}</p>
              <div className="hero__actions">
                <button className="primary-button" disabled type="button">
                  <Icon name="scan" size={18} />
                  {t("quickScan")}
                </button>
                <span>{t("scanUnavailable")}</span>
              </div>
            </div>
            <div className="hero-shield" aria-hidden="true">
              <div className="hero-shield__ring hero-shield__ring--outer" />
              <div className="hero-shield__ring hero-shield__ring--inner" />
              <div className="hero-shield__core"><Icon name="shield" size={48} /></div>
            </div>
          </section>

          <section className="section" aria-labelledby="modules-title">
            <div className="section-heading">
              <div>
                <span>{t("productLayers")}</span>
                <h2 id="modules-title">{t("protectionModules")}</h2>
              </div>
              <span className="section-heading__meta">{t("moduleCount", { count: snapshot.modules.length })}</span>
            </div>

            <div className="module-grid">
              {snapshot.modules.map((module) => {
                const content = moduleContent[module.id];
                return (
                  <article className="module-card" key={module.id}>
                    <div className={`module-card__icon module-card__icon--${module.state}`}>
                      <Icon name={content.icon} size={22} />
                    </div>
                    <div className="module-card__body">
                      <h3>{t(content.nameKey)}</h3>
                      <p>{t(content.descriptionKey)}</p>
                    </div>
                    <span className={`state-badge state-badge--${module.state}`}>
                      {t(module.state === "foundation" ? "stateFoundation" : "statePlanned")}
                    </span>
                  </article>
                );
              })}
            </div>
          </section>

          <div className="lower-grid">
            <section className="panel database-panel" aria-labelledby="database-title">
              <div className="panel__icon"><Icon name="database" size={22} /></div>
              <div className="panel__content">
                <span>{t("threatDatabase")}</span>
                <h2 id="database-title">{t("databaseNotInstalled")}</h2>
                <p>{t("databaseDescription")}</p>
                <div className="database-stats">
                  <div>
                    <strong>{snapshot.threatDatabase.signatureCount.toLocaleString(language)}</strong>
                    <span>{t("activeSignatures")}</span>
                  </div>
                  <div>
                    <strong>{snapshot.threatDatabase.version ?? "—"}</strong>
                    <span>{t("databaseVersion")}</span>
                  </div>
                </div>
              </div>
            </section>

            <section className="panel activity-panel" aria-labelledby="activity-title">
              <div className="panel__header">
                <div>
                  <span>{t("localLog")}</span>
                  <h2 id="activity-title">{t("recentActivity")}</h2>
                </div>
                <Icon name="activity" size={20} />
              </div>
              <div className="activity-list">
                {snapshot.activities.map((activity) => (
                  <article className="activity-item" key={activity.id}>
                    <span className="activity-item__marker" />
                    <div>
                      <strong>{t("activityFoundationTitle")}</strong>
                      <p>{t("activityFoundationDescription")}</p>
                    </div>
                    <Icon name="chevron" size={16} />
                  </article>
                ))}
              </div>
            </section>
          </div>
        </div>
      </main>
    </div>
  );
}

export default App;
