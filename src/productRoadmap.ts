import type { TranslationKey } from "./i18n";

/**
 * Mirrors docs/roadmap.tr.md and docs/roadmap.en.md. A roadmap item must not be
 * presented as active protection before its documented gate is satisfied.
 *
 * docs/roadmap.tr.md ve docs/roadmap.en.md dosyalarını yansıtır. Belgelenmiş
 * kapısı geçilmeden hiçbir yol haritası öğesi etkin koruma olarak sunulamaz.
 */

export type RoadmapPhaseId = "M0" | "M1" | "M2" | "M3" | "M4" | "M5" | "M6" | "M7";

export type RoadmapPhaseState = "completed" | "in_progress" | "next" | "planned";

export type RoadmapModuleState =
  | "verified"
  | "available_preview"
  | "in_progress"
  | "next"
  | "planned"
  | "scope";

export type RoadmapModuleId =
  | "trust_boundaries"
  | "core_agent"
  | "on_demand_scan"
  | "threat_database"
  | "desktop_integration"
  | "activity"
  | "detection_depth"
  | "realtime"
  | "quarantine"
  | "firewall"
  | "vpn"
  | "intelligence";

export type RoadmapIcon =
  | "activity"
  | "database"
  | "firewall"
  | "lock"
  | "quarantine"
  | "scan"
  | "shield"
  | "sparkles"
  | "vpn";

export type ProductAreaId = "security" | "network" | "intelligence" | "activity";

export type RoadmapPhase = {
  id: RoadmapPhaseId;
  state: RoadmapPhaseState;
  titleKey: TranslationKey;
  summaryKey: TranslationKey;
  gateKey: TranslationKey;
  dependencyKey: TranslationKey;
  moduleIds: readonly RoadmapModuleId[];
};

export type RoadmapModule = {
  id: RoadmapModuleId;
  phaseId: RoadmapPhaseId | null;
  state: RoadmapModuleState;
  icon: RoadmapIcon;
  nameKey: TranslationKey;
  descriptionKey: TranslationKey;
};

type ProductAreaDefinition<Id extends ProductAreaId = ProductAreaId> = {
  id: Id;
  icon: RoadmapIcon;
  nameKey: TranslationKey;
  descriptionKey: TranslationKey;
  moduleIds: readonly RoadmapModuleId[];
};

export const roadmapPhases = [
  {
    id: "M0",
    state: "completed",
    titleKey: "roadmapM0Title",
    summaryKey: "roadmapM0Summary",
    gateKey: "roadmapM0Gate",
    dependencyKey: "roadmapNoDependency",
    moduleIds: ["trust_boundaries"],
  },
  {
    id: "M1",
    state: "completed",
    titleKey: "roadmapM1Title",
    summaryKey: "roadmapM1Summary",
    gateKey: "roadmapM1Gate",
    dependencyKey: "roadmapDependsM0",
    moduleIds: ["core_agent"],
  },
  {
    id: "M2",
    state: "completed",
    titleKey: "roadmapM2Title",
    summaryKey: "roadmapM2Summary",
    gateKey: "roadmapM2Gate",
    dependencyKey: "roadmapDependsM1",
    moduleIds: ["on_demand_scan"],
  },
  {
    id: "M3",
    state: "in_progress",
    titleKey: "roadmapM3Title",
    summaryKey: "roadmapM3Summary",
    gateKey: "roadmapM3Gate",
    dependencyKey: "roadmapDependsM0M2",
    moduleIds: ["threat_database"],
  },
  {
    id: "M4",
    state: "in_progress",
    titleKey: "roadmapM4Title",
    summaryKey: "roadmapM4Summary",
    gateKey: "roadmapM4Gate",
    dependencyKey: "roadmapDependsM1M3",
    moduleIds: ["desktop_integration", "activity"],
  },
  {
    id: "M5",
    // Nazar's own engine is deferred by the direction decision of 30 December 2026.
    // Nazar'ın kendi motoru 30 Aralık 2026 yön kararıyla ertelendi.
    state: "planned",
    titleKey: "roadmapM5Title",
    summaryKey: "roadmapM5Summary",
    gateKey: "roadmapM5Gate",
    dependencyKey: "roadmapDependsM0M4",
    moduleIds: ["detection_depth"],
  },
  {
    id: "M6",
    state: "planned",
    titleKey: "roadmapM6Title",
    summaryKey: "roadmapM6Summary",
    gateKey: "roadmapM6Gate",
    dependencyKey: "roadmapDependsM0M5",
    moduleIds: ["realtime", "quarantine", "firewall", "vpn"],
  },
  {
    id: "M7",
    state: "planned",
    titleKey: "roadmapM7Title",
    summaryKey: "roadmapM7Summary",
    gateKey: "roadmapM7Gate",
    dependencyKey: "roadmapDependsM5M6",
    moduleIds: ["intelligence"],
  },
] as const satisfies readonly RoadmapPhase[];

export const roadmapModules = [
  {
    id: "trust_boundaries",
    phaseId: "M0",
    state: "verified",
    icon: "lock",
    nameKey: "roadmapTrustBoundariesName",
    descriptionKey: "roadmapTrustBoundariesDescription",
  },
  {
    id: "core_agent",
    phaseId: "M1",
    state: "verified",
    icon: "activity",
    nameKey: "roadmapCoreAgentName",
    descriptionKey: "roadmapCoreAgentDescription",
  },
  {
    id: "on_demand_scan",
    phaseId: "M2",
    state: "available_preview",
    icon: "scan",
    nameKey: "moduleScannerName",
    descriptionKey: "roadmapOnDemandDescription",
  },
  {
    id: "threat_database",
    phaseId: "M3",
    state: "in_progress",
    icon: "database",
    nameKey: "roadmapThreatDatabaseName",
    descriptionKey: "roadmapThreatDatabaseDescription",
  },
  {
    id: "desktop_integration",
    phaseId: "M4",
    state: "in_progress",
    icon: "shield",
    nameKey: "roadmapDesktopName",
    descriptionKey: "roadmapDesktopDescription",
  },
  {
    id: "activity",
    phaseId: null,
    state: "scope",
    icon: "activity",
    nameKey: "roadmapActivityName",
    descriptionKey: "roadmapActivityDescription",
  },
  {
    id: "detection_depth",
    phaseId: "M5",
    state: "planned",
    icon: "scan",
    nameKey: "roadmapDetectionName",
    descriptionKey: "roadmapDetectionDescription",
  },
  {
    id: "realtime",
    phaseId: "M6",
    state: "planned",
    icon: "shield",
    nameKey: "moduleRealtimeName",
    descriptionKey: "roadmapRealtimeDescription",
  },
  {
    id: "quarantine",
    phaseId: "M6",
    state: "planned",
    icon: "quarantine",
    nameKey: "roadmapQuarantineName",
    descriptionKey: "roadmapQuarantineDescription",
  },
  {
    id: "firewall",
    phaseId: "M6",
    state: "planned",
    icon: "firewall",
    nameKey: "moduleFirewallName",
    descriptionKey: "roadmapFirewallDescription",
  },
  {
    id: "vpn",
    phaseId: "M6",
    state: "planned",
    icon: "vpn",
    nameKey: "moduleVpnName",
    descriptionKey: "roadmapVpnDescription",
  },
  {
    id: "intelligence",
    phaseId: "M7",
    state: "planned",
    icon: "sparkles",
    nameKey: "roadmapIntelligenceName",
    descriptionKey: "roadmapIntelligenceDescription",
  },
] as const satisfies readonly RoadmapModule[];

export const productAreas = [
  {
    id: "security",
    icon: "shield",
    nameKey: "productAreaSecurityName",
    descriptionKey: "productAreaSecurityDescription",
    moduleIds: [
      "on_demand_scan",
      "threat_database",
      "detection_depth",
      "realtime",
      "quarantine",
    ],
  },
  {
    id: "network",
    icon: "vpn",
    nameKey: "productAreaNetworkName",
    descriptionKey: "productAreaNetworkDescription",
    moduleIds: ["firewall", "vpn"],
  },
  {
    id: "intelligence",
    icon: "sparkles",
    nameKey: "roadmapIntelligenceName",
    descriptionKey: "productAreaIntelligenceDescription",
    moduleIds: ["intelligence"],
  },
  {
    id: "activity",
    icon: "activity",
    nameKey: "productAreaActivityName",
    descriptionKey: "productAreaActivityDescription",
    moduleIds: ["activity"],
  },
] as const satisfies readonly [
  ProductAreaDefinition<"security">,
  ProductAreaDefinition<"network">,
  ProductAreaDefinition<"intelligence">,
  ProductAreaDefinition<"activity">,
];

export const roadmapShortcuts = [
  { moduleId: "threat_database", phaseId: "M3", labelKey: "roadmapThreatDatabaseName", icon: "database", milestone: "M3" },
  { moduleId: "detection_depth", phaseId: "M5", labelKey: "roadmapDetectionName", icon: "scan", milestone: "M5" },
  { moduleId: "realtime", phaseId: "M6", labelKey: "navProtection", icon: "shield", milestone: "M6" },
  { moduleId: "quarantine", phaseId: "M6", labelKey: "navQuarantine", icon: "quarantine", milestone: "M6" },
  { moduleId: "firewall", phaseId: "M6", labelKey: "navFirewall", icon: "firewall", milestone: "M6" },
  { moduleId: "vpn", phaseId: "M6", labelKey: "navVpn", icon: "vpn", milestone: "M6" },
  { moduleId: "activity", phaseId: "M4", labelKey: "navActivity", icon: "activity", milestone: "—" },
  { moduleId: "intelligence", phaseId: "M7", labelKey: "roadmapIntelligenceName", icon: "activity", milestone: "M7" },
] as const satisfies readonly {
  moduleId: RoadmapModuleId;
  phaseId: RoadmapPhaseId;
  labelKey: TranslationKey;
  icon: RoadmapIcon;
  milestone: string;
}[];

type DefinedRoadmapPhaseId = (typeof roadmapPhases)[number]["id"];
type DefinedRoadmapModuleId = (typeof roadmapModules)[number]["id"];
type DefinedProductAreaId = (typeof productAreas)[number]["id"];

/** Build-time guards: deleting any promised phase or module breaks TypeScript compilation. */
export const roadmapPhaseCatalogIsComplete:
  Exclude<RoadmapPhaseId, DefinedRoadmapPhaseId> extends never ? true : never = true;
export const roadmapModuleCatalogIsComplete:
  Exclude<RoadmapModuleId, DefinedRoadmapModuleId> extends never ? true : never = true;
export const productAreaIdCatalogIsComplete:
  Exclude<ProductAreaId, DefinedProductAreaId> extends never
    ? Exclude<DefinedProductAreaId, ProductAreaId> extends never
      ? true
      : never
    : never = true;

type UserFacingModuleId =
  | "on_demand_scan"
  | "threat_database"
  | "activity"
  | "detection_depth"
  | "realtime"
  | "quarantine"
  | "firewall"
  | "vpn"
  | "intelligence";
type ProductAreaModuleId = (typeof productAreas)[number]["moduleIds"][number];

/** Build-time guard: every user-facing capability belongs to a visible product area. */
export const productAreaCatalogIsComplete:
  Exclude<UserFacingModuleId, ProductAreaModuleId> extends never
    ? Exclude<ProductAreaModuleId, UserFacingModuleId> extends never
      ? true
      : never
    : never = true;
