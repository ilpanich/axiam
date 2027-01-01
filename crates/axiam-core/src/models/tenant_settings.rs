//! The settings that apply to a tenant, for the places that mint a credential or
//! decide a sign-in (#1166).
//!
//! The resolution itself is [`SettingsRepository::get_effective_settings`]
//! (organization baseline, tenant override, tighten-only). This is the cheap,
//! type-erased way to ask for it from a service that is not generic over the
//! datastore, plus the bounds applied to what it answers.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use uuid::Uuid;

use crate::error::AxiamResult;
use crate::models::settings::SecuritySettings;
use crate::repository::{SettingsRepository, TenantRepository};

/// The shortest lifetime a setting is enforced as. The settings API accepts any
/// value above zero; a few seconds would leave a tenant unable to use what it
/// was just given.
pub const MIN_LIFETIME_SECS: u64 = 60;

/// A tenant's lifetime setting, as enforced: never above the deployment's
/// value, never under [`MIN_LIFETIME_SECS`] (unless the deployment's is), and
/// the deployment's value where the stored one is zero.
#[must_use]
pub fn bounded_lifetime_secs(setting: u64, deployment: u64) -> u64 {
    if setting == 0 {
        deployment
    } else {
        setting.max(MIN_LIFETIME_SECS).min(deployment)
    }
}

/// A tenant's certificate validity setting, as enforced: never above
/// `ceiling`, and `ceiling` where the stored value is zero.
#[must_use]
pub fn bounded_validity_days(setting: u32, ceiling: u32) -> u32 {
    if setting == 0 {
        ceiling
    } else {
        setting.min(ceiling)
    }
}

/// The effective settings of a tenant. Object-safe, as
/// [`crate::models::tenant::TenantAdmission`] is and for the same reason.
pub trait TenantSettingsSource: Send + Sync {
    /// The tenant's effective settings.
    fn settings(
        &self,
        tenant_id: Uuid,
    ) -> Pin<Box<dyn Future<Output = AxiamResult<Arc<SecuritySettings>>> + Send + '_>>;
}

/// What a service holds: a shared, type-erased [`TenantSettingsSource`].
pub type SharedTenantSettings = Arc<dyn TenantSettingsSource>;

/// [`TenantSettingsSource`] over the tenant and settings repositories.
///
/// An answer is served for `ttl` (the record caches' bound, so a settings
/// change is in force within it on every replica; zero reads every time). A
/// read that fails is answered with the last value read, however old: falling
/// back to the deployment's value would lengthen a lifetime the tenant had
/// shortened. Only a tenant never read since the process started gets the
/// error, and its caller applies the deployment's value.
pub struct CachedTenantSettings<TR, ST> {
    tenants: TR,
    settings: ST,
    ttl: Duration,
    seen: Mutex<HashMap<Uuid, (Arc<SecuritySettings>, Instant)>>,
}

impl<TR, ST> CachedTenantSettings<TR, ST> {
    /// A source over `tenants` and `settings`.
    pub fn new(tenants: TR, settings: ST, ttl: Duration) -> Self {
        Self {
            tenants,
            settings,
            ttl,
            seen: Mutex::default(),
        }
    }

    fn remembered(&self, tenant_id: Uuid) -> Option<(Arc<SecuritySettings>, Instant)> {
        self.seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&tenant_id)
            .cloned()
    }
}

impl<TR, ST> TenantSettingsSource for CachedTenantSettings<TR, ST>
where
    TR: TenantRepository + Send + Sync,
    ST: SettingsRepository + Send + Sync,
{
    fn settings(
        &self,
        tenant_id: Uuid,
    ) -> Pin<Box<dyn Future<Output = AxiamResult<Arc<SecuritySettings>>> + Send + '_>> {
        Box::pin(async move {
            let last = self.remembered(tenant_id);
            if let Some((settings, at)) = &last
                && at.elapsed() < self.ttl
            {
                return Ok(Arc::clone(settings));
            }
            let read = async {
                let tenant = self.tenants.get_by_id_cached(tenant_id).await?;
                self.settings
                    .get_effective_settings(tenant.organization_id, tenant_id)
                    .await
            };
            match read.await {
                Ok(settings) => {
                    let settings = Arc::new(settings);
                    self.seen
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .insert(tenant_id, (Arc::clone(&settings), Instant::now()));
                    Ok(settings)
                }
                Err(e) => last.map(|(settings, _)| settings).ok_or(e),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_lifetime_is_bounded_both_ways() {
        assert_eq!(bounded_lifetime_secs(300, 900), 300, "shorter applies");
        assert_eq!(bounded_lifetime_secs(3600, 900), 900, "never longer");
        assert_eq!(bounded_lifetime_secs(0, 900), 900, "zero is not set");
        assert_eq!(bounded_lifetime_secs(1, 900), MIN_LIFETIME_SECS);
        assert_eq!(bounded_lifetime_secs(1, 30), 30, "the deployment's wins");
        assert_eq!(bounded_lifetime_secs(u64::MAX, 900), 900);
    }

    #[test]
    fn a_validity_is_bounded() {
        assert_eq!(bounded_validity_days(90, 365), 90);
        assert_eq!(bounded_validity_days(730, 365), 365);
        assert_eq!(bounded_validity_days(0, 365), 365);
    }
}
