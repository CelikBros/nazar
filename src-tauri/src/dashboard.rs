use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DashboardSnapshot {
    product_name: &'static str,
    app_version: &'static str,
    build_id: &'static str,
    release_channel: &'static str,
    /// The trial build has its own words: it is neither a development preview nor a release.
    trial: bool,
    build_profile: &'static str,
    platform: &'static str,
    protection_state: ProtectionState,
    threat_database: ThreatDatabaseSummary,
    modules: Vec<SecurityModule>,
    activities: Vec<ActivityItem>,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ProtectionState {
    SetupRequired,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ThreatDatabaseSummary {
    state: DatabaseState,
    version: Option<&'static str>,
    signature_count: u64,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DatabaseState {
    NotInstalled,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SecurityModule {
    id: ModuleId,
    state: ModuleState,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ModuleId {
    Scanner,
    Realtime,
    Firewall,
    Vpn,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ModuleState {
    InDevelopment,
    Planned,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ActivityItem {
    id: ActivityId,
    level: ActivityLevel,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ActivityId {
    FoundationReady,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ActivityLevel {
    Info,
}

impl DashboardSnapshot {
    pub fn initial() -> Self {
        Self {
            product_name: "Nazar",
            app_version: env!("CARGO_PKG_VERSION"),
            build_id: env!("NAZAR_BUILD_ID"),
            release_channel: env!("NAZAR_RELEASE_CHANNEL"),
            trial: cfg!(feature = "trial"),
            build_profile: if cfg!(debug_assertions) {
                "debug"
            } else {
                "release"
            },
            platform: std::env::consts::OS,
            protection_state: ProtectionState::SetupRequired,
            threat_database: ThreatDatabaseSummary {
                state: DatabaseState::NotInstalled,
                version: None,
                signature_count: 0,
            },
            modules: vec![
                SecurityModule {
                    id: ModuleId::Scanner,
                    state: ModuleState::InDevelopment,
                },
                SecurityModule {
                    id: ModuleId::Realtime,
                    state: ModuleState::Planned,
                },
                SecurityModule {
                    id: ModuleId::Firewall,
                    state: ModuleState::Planned,
                },
                SecurityModule {
                    id: ModuleId::Vpn,
                    state: ModuleState::Planned,
                },
            ],
            activities: vec![ActivityItem {
                id: ActivityId::FoundationReady,
                level: ActivityLevel::Info,
            }],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{DashboardSnapshot, DatabaseState, ModuleState, ProtectionState};

    #[test]
    fn initial_snapshot_never_claims_active_protection() {
        let snapshot = DashboardSnapshot::initial();

        assert_eq!(snapshot.protection_state, ProtectionState::SetupRequired);
        assert_eq!(snapshot.threat_database.state, DatabaseState::NotInstalled);
        assert_eq!(snapshot.threat_database.signature_count, 0);
    }

    #[test]
    fn initial_snapshot_exposes_the_planned_product_modules() {
        let snapshot = DashboardSnapshot::initial();

        assert_eq!(snapshot.modules.len(), 4);
        assert_eq!(snapshot.modules[0].state, ModuleState::InDevelopment);
        assert!(
            snapshot.modules[1..]
                .iter()
                .all(|module| module.state == ModuleState::Planned)
        );
    }

    #[test]
    fn initial_snapshot_exposes_traceable_build_metadata() {
        let snapshot = DashboardSnapshot::initial();

        assert!(!snapshot.app_version.is_empty());
        assert!(!snapshot.build_id.is_empty());
        assert!(matches!(
            snapshot.release_channel,
            "development" | "preview" | "stable"
        ));
        assert!(matches!(snapshot.build_profile, "debug" | "release"));
        assert!(!snapshot.platform.is_empty());
        assert_eq!(snapshot.trial, cfg!(feature = "trial"));
    }
}
