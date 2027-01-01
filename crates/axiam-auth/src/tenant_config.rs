//! The deployment's [`AuthConfig`] as it applies to one tenant (#1166).

use std::borrow::Cow;
use std::sync::Arc;

use axiam_core::models::settings::{SecuritySettings, SetOrgSettings, system_defaults};
use axiam_core::models::tenant_settings::{SharedTenantSettings, bounded_lifetime_secs};
use uuid::Uuid;

use crate::config::AuthConfig;

/// What an organization that has saved no settings gets: the system defaults,
/// with the deployment's own value wherever `AXIAM__AUTH__*` has one (TA-67).
/// Otherwise a value an operator raised would be shortened to the built-in one.
///
/// The one place these are built; the settings repository serves them to every
/// reader.
#[must_use]
pub fn deployment_defaults(config: &AuthConfig) -> SetOrgSettings {
    SetOrgSettings {
        access_token_lifetime_secs: config.access_token_lifetime_secs,
        refresh_token_lifetime_secs: config.refresh_token_lifetime_secs,
        mfa_challenge_lifetime_secs: config.mfa_challenge_lifetime_secs,
        email_verification_grace_period_hours: config.email_verification_grace_period_hours,
        ..system_defaults()
    }
}

/// The tenant's settings, or `None` without a source (a harness that does not
/// exercise them) and where they cannot be read — the deployment's values then
/// apply (see [`axiam_core::models::tenant_settings::CachedTenantSettings`]).
pub async fn tenant_settings(
    source: Option<&SharedTenantSettings>,
    tenant_id: Uuid,
) -> Option<Arc<SecuritySettings>> {
    match source?.settings(tenant_id).await {
        Ok(settings) => Some(settings),
        Err(error) => {
            tracing::warn!(
                %tenant_id,
                %error,
                "the tenant's settings could not be read; the deployment's values apply"
            );
            None
        }
    }
}

/// `config` with the tenant's access, refresh and MFA challenge lifetimes, each
/// only ever shorter than the deployment's. Every token, cookie and row minted
/// for the tenant reads its lifetime from this one value.
///
/// `Borrowed`, and so free, where the tenant shortens nothing.
pub async fn config_for_tenant<'a>(
    source: Option<&SharedTenantSettings>,
    config: &'a AuthConfig,
    tenant_id: Uuid,
) -> Cow<'a, AuthConfig> {
    let Some(settings) = tenant_settings(source, tenant_id).await else {
        return Cow::Borrowed(config);
    };
    let access = bounded_lifetime_secs(
        settings.token.access_token_lifetime_secs,
        config.access_token_lifetime_secs,
    );
    let refresh = bounded_lifetime_secs(
        settings.token.refresh_token_lifetime_secs,
        config.refresh_token_lifetime_secs,
    );
    let mfa = bounded_lifetime_secs(
        settings.mfa.mfa_challenge_lifetime_secs,
        config.mfa_challenge_lifetime_secs,
    );
    if access == config.access_token_lifetime_secs
        && refresh == config.refresh_token_lifetime_secs
        && mfa == config.mfa_challenge_lifetime_secs
    {
        return Cow::Borrowed(config);
    }
    Cow::Owned(AuthConfig {
        access_token_lifetime_secs: access,
        refresh_token_lifetime_secs: refresh,
        mfa_challenge_lifetime_secs: mfa,
        ..config.clone()
    })
}

#[cfg(test)]
mod tests {
    use axiam_core::error::{AxiamError, AxiamResult};
    use axiam_core::models::settings::settings_from_org_input;
    use axiam_core::models::tenant_settings::TenantSettingsSource;

    use super::*;

    /// `None` stands for settings that cannot be read.
    struct Source(Option<u64>);

    impl TenantSettingsSource for Source {
        fn settings(
            &self,
            _tenant_id: Uuid,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = AxiamResult<Arc<SecuritySettings>>> + Send + '_>,
        > {
            Box::pin(async move {
                let secs = self
                    .0
                    .ok_or_else(|| AxiamError::Internal("unavailable".into()))?;
                let mut input = system_defaults();
                input.access_token_lifetime_secs = secs;
                input.refresh_token_lifetime_secs = secs;
                input.mfa_challenge_lifetime_secs = secs;
                Ok(Arc::new(settings_from_org_input(
                    Uuid::nil(),
                    Uuid::nil(),
                    &input,
                )))
            })
        }
    }

    #[tokio::test]
    async fn lifetimes_are_bounded_and_fall_back_to_the_deployment() {
        let deployment = AuthConfig {
            access_token_lifetime_secs: 900,
            refresh_token_lifetime_secs: 86_400,
            mfa_challenge_lifetime_secs: 300,
            ..AuthConfig::default()
        };
        // (stored, access, refresh, mfa)
        for (stored, access, refresh, mfa) in [
            (Some(120), 120, 120, 120),
            (Some(1), 60, 60, 60),
            (Some(0), 900, 86_400, 300),
            (Some(u64::MAX), 900, 86_400, 300),
            (None, 900, 86_400, 300),
        ] {
            let source: SharedTenantSettings = Arc::new(Source(stored));
            let config = config_for_tenant(Some(&source), &deployment, Uuid::nil()).await;
            assert_eq!(
                (
                    config.access_token_lifetime_secs,
                    config.refresh_token_lifetime_secs,
                    config.mfa_challenge_lifetime_secs,
                ),
                (access, refresh, mfa),
                "stored {stored:?}"
            );
        }
        let config = config_for_tenant(None, &deployment, Uuid::nil()).await;
        assert_eq!(config.access_token_lifetime_secs, 900);
    }
}
