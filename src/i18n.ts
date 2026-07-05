export type Language = "tr" | "en";

const tr = {
  appSubtitle: "Siber Güvenlik",
  navHome: "Ana Sayfa",
  navScan: "Tarama",
  navProtection: "Koruma",
  navFirewall: "Firewall",
  navVpn: "VPN",
  navQuarantine: "Karantina",
  navActivity: "Etkinlik",
  comingSoon: "Yakında",
  unprivilegedInterface: "Ayrıcalıksız arayüz",
  securityCenter: "Güvenlik Merkezi",
  overview: "Genel Bakış",
  settingsComingSoon: "Ayarlar yakında",
  developmentEnvironment: "Altyapı önizlemesi",
  protectionTitle: "Masaüstü altyapısı hazır",
  protectionDescription:
    "Koruma henüz aktif değil. Sıradaki aşama ayrı Agent süreci ve gerçek dosya tarama çekirdeğidir.",
  quickScan: "İlk gerçek işlev",
  scanUnavailable: "Agent + dosya tarama çekirdeği",
  productLayers: "Ürün katmanları",
  protectionModules: "Koruma modülleri",
  moduleCount: "{count} modül",
  moduleScannerName: "Tarama Motoru",
  moduleScannerDescription: "Dosya ve klasör tarama çekirdeği",
  moduleRealtimeName: "Gerçek Zamanlı Koruma",
  moduleRealtimeDescription: "İşletim sistemine özel dosya sensörleri",
  moduleFirewallName: "Firewall",
  moduleFirewallDescription: "Uygulama ve bağlantı politikaları",
  moduleVpnName: "VPN",
  moduleVpnDescription: "Güvenli bağlantı ve ağ gizliliği",
  stateFoundation: "Geliştiriliyor",
  statePlanned: "Planlandı",
  threatDatabase: "Tehdit veritabanı",
  databaseNotInstalled: "Henüz kurulmadı",
  databaseDescription: "İmzalı Ergenekon tehdit veritabanı sonraki aşamada bağlanacak.",
  activeSignatures: "Etkin imza",
  databaseVersion: "Veritabanı sürümü",
  localLog: "Yerel kayıt",
  recentActivity: "Son etkinlik",
  activityFoundationTitle: "Masaüstü temeli hazır",
  activityFoundationDescription:
    "Tauri arayüzü Rust çekirdeğiyle güvenli yerel komut üzerinden iletişim kuruyor.",
  loading: "Ergenekon hazırlanıyor",
  startupErrorTitle: "Ergenekon başlatılamadı",
  startupError: "Rust çekirdeğiyle bağlantı kurulamadı.",
  startupErrorHint: "Uygulamayı Tauri masaüstü kabuğu üzerinden yeniden başlatın.",
  openMenu: "Menüyü aç",
  closeMenu: "Menüyü kapat",
} as const;

const en: Record<keyof typeof tr, string> = {
  appSubtitle: "Cybersecurity",
  navHome: "Home",
  navScan: "Scan",
  navProtection: "Protection",
  navFirewall: "Firewall",
  navVpn: "VPN",
  navQuarantine: "Quarantine",
  navActivity: "Activity",
  comingSoon: "Coming soon",
  unprivilegedInterface: "Unprivileged interface",
  securityCenter: "Security Center",
  overview: "Overview",
  settingsComingSoon: "Settings coming soon",
  developmentEnvironment: "Foundation preview",
  protectionTitle: "Desktop foundation is ready",
  protectionDescription:
    "Protection is not active yet. The next phase is a separate Agent process and a real file-scanning core.",
  quickScan: "First real capability",
  scanUnavailable: "Agent + file-scanning core",
  productLayers: "Product layers",
  protectionModules: "Protection modules",
  moduleCount: "{count} modules",
  moduleScannerName: "Scanning Engine",
  moduleScannerDescription: "File and directory scanning foundation",
  moduleRealtimeName: "Real-Time Protection",
  moduleRealtimeDescription: "Operating-system-specific file sensors",
  moduleFirewallName: "Firewall",
  moduleFirewallDescription: "Application and connection policies",
  moduleVpnName: "VPN",
  moduleVpnDescription: "Secure connectivity and network privacy",
  stateFoundation: "In development",
  statePlanned: "Planned",
  threatDatabase: "Threat database",
  databaseNotInstalled: "Not installed yet",
  databaseDescription: "The signed Ergenekon threat database will be connected in a later phase.",
  activeSignatures: "Active signatures",
  databaseVersion: "Database version",
  localLog: "Local log",
  recentActivity: "Recent activity",
  activityFoundationTitle: "Desktop foundation is ready",
  activityFoundationDescription:
    "The Tauri interface communicates with the Rust core through a safe local command.",
  loading: "Preparing Ergenekon",
  startupErrorTitle: "Ergenekon could not start",
  startupError: "Could not connect to the Rust core.",
  startupErrorHint: "Restart the application through the Tauri desktop shell.",
  openMenu: "Open menu",
  closeMenu: "Close menu",
};

const translations = { tr, en };

export type TranslationKey = keyof typeof tr;

export function detectLanguage(): Language {
  const savedLanguage = window.localStorage.getItem("ergenekon.language");
  if (savedLanguage === "tr" || savedLanguage === "en") return savedLanguage;
  return window.navigator.language.toLowerCase().startsWith("tr") ? "tr" : "en";
}

export function translate(
  language: Language,
  key: TranslationKey,
  variables: Record<string, string | number> = {},
): string {
  return Object.entries(variables).reduce(
    (text, [name, value]) => text.replace(`{${name}}`, String(value)),
    translations[language][key],
  );
}
