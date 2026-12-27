//! Instant local JWT + stale-while-revalidate disk cache for `hanzo auth whoami`.
//!
//! When the active access token is unexpired and carries its own OIDC claims
//! (`sub`, `email`, `displayName`/`name`), `whoami` resolves locally in <1 ms
//! without blocking on `/v1/iam/oauth/userinfo`. When userinfo is queried and
//! IAM returns a transient `502`/`503`/`504`/timeout, falls back to the last
//! cached profile (or local JWT claims) instead of failing as "session expired".

use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::future::Future;

use crate::dx_cache::{self, CacheLookup, DxCache, DEFAULT_FRESH_TTL, DEFAULT_STALE_TTL};
use crate::iam::identity::{self, Identity};
use crate::iam::oauth::UserInfo;
use crate::iam::store;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct CachedProfile {
    pub sub: Option<String>,
    pub email: Option<String>,
    pub name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ResolvedProfile {
    pub sub: Option<String>,
    pub email: Option<String>,
    pub name: Option<String>,
    pub cached_age_secs: Option<u64>,
    pub fallback_reason: Option<String>,
}

pub(crate) fn cache_key(brand: &str, id: &Identity) -> String {
    DxCache::scope_key("whoami", brand, &id.to_string())
}

pub(crate) fn seed(brand: &str, id: &Identity, who: &UserInfo) {
    let profile = CachedProfile {
        sub: Some(who.sub.clone()),
        email: who.email.clone(),
        name: who.name.clone(),
    };
    let _ = DxCache::default_dir().put(
        &cache_key(brand, id),
        &profile,
        DEFAULT_FRESH_TTL,
        DEFAULT_STALE_TTL,
    );
}

pub(crate) fn invalidate(brand: &str, id: &Identity) {
    DxCache::default_dir().invalidate(&cache_key(brand, id));
}

pub(crate) async fn resolve_live(
    brand: &str,
    id: &Identity,
    access_token: &str,
) -> Result<(Option<String>, Option<String>, Option<String>)> {
    let cache = DxCache::default_dir();
    let resolved = resolve_profile(&cache, brand, id, access_token, || {
        crate::iam::oauth::userinfo(brand, access_token)
    })
    .await?;
    if let Some(reason) = resolved.fallback_reason {
        let age_note = resolved
            .cached_age_secs
            .map(|s| format!("cached {} ago", dx_cache::format_age(s)))
            .unwrap_or_else(|| "from local token claims".to_string());
        crate::warn(&format!(
            "API temporarily unreachable ({reason}) — showing identity ({age_note}); session preserved"
        ));
    }
    Ok((resolved.sub, resolved.email, resolved.name))
}

pub(crate) async fn resolve_profile<F, Fut>(
    cache: &DxCache,
    brand: &str,
    id: &Identity,
    access_token: &str,
    fetch_userinfo: F,
) -> Result<ResolvedProfile>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<UserInfo>>,
{
    let key = cache_key(brand, id);
    let jwt_sub = identity::subject(access_token);
    let jwt_email = identity::email(access_token);
    let jwt_name = identity::display(access_token);
    let token_live = !store::spent(access_token);
    let cached = cache.get::<CachedProfile>(&key);

    // 1. Fresh disk cache hit while token is live: instant, zero network.
    if token_live {
        if let CacheLookup::Fresh { value, age_secs } = cached {
            return Ok(ResolvedProfile {
                sub: value.sub.or(jwt_sub),
                email: value.email.or(jwt_email),
                name: value.name.or(jwt_name),
                cached_age_secs: Some(age_secs),
                fallback_reason: None,
            });
        }
        // 2. Live JWT already carries identity claims: decode locally in <1 ms.
        if jwt_sub.is_some() && (jwt_email.is_some() || jwt_name.is_some()) {
            let stale = cached.into_any().map(|(v, _)| v).unwrap_or_default();
            let merged = CachedProfile {
                sub: jwt_sub.or(stale.sub),
                email: jwt_email.or(stale.email),
                name: jwt_name.or(stale.name),
            };
            let _ = cache.put(&key, &merged, DEFAULT_FRESH_TTL, DEFAULT_STALE_TTL);
            return Ok(ResolvedProfile {
                sub: merged.sub,
                email: merged.email,
                name: merged.name,
                cached_age_secs: None,
                fallback_reason: None,
            });
        }
    }

    // 3. Query IAM userinfo, caching on success and falling back on transient 5xx/timeout.
    match fetch_userinfo().await {
        Ok(who) => {
            let profile = CachedProfile {
                sub: Some(who.sub),
                email: who.email,
                name: who.name,
            };
            let _ = cache.put(&key, &profile, DEFAULT_FRESH_TTL, DEFAULT_STALE_TTL);
            Ok(ResolvedProfile {
                sub: profile.sub,
                email: profile.email,
                name: profile.name,
                cached_age_secs: None,
                fallback_reason: None,
            })
        }
        Err(err) if dx_cache::is_transient_error(&err) => {
            let reason = dx_cache::transient_status_label(&err);
            if let Some((stale, age_secs)) = cached.into_any() {
                return Ok(ResolvedProfile {
                    sub: stale.sub.or(jwt_sub),
                    email: stale.email.or(jwt_email),
                    name: stale.name.or(jwt_name),
                    cached_age_secs: Some(age_secs),
                    fallback_reason: Some(reason),
                });
            }
            if jwt_sub.is_some() || jwt_email.is_some() || jwt_name.is_some() {
                return Ok(ResolvedProfile {
                    sub: jwt_sub,
                    email: jwt_email,
                    name: jwt_name,
                    cached_age_secs: None,
                    fallback_reason: Some(reason),
                });
            }
            Err(err)
        }
        Err(err) => Err(err),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::iam::identity::testjwt::claims_jwt;
    use crate::iam::oauth::{unreachable_message, Transient};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn now_i64() -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    }

    fn id_z() -> Identity {
        Identity {
            owner: "hanzo".into(),
            name: "z".into(),
        }
    }

    #[tokio::test]
    async fn live_jwt_decodes_locally_without_calling_userinfo() {
        let tmp = tempfile::tempdir().unwrap();
        let cache = DxCache::at(tmp.path().join("dx"));
        let exp = now_i64() + 3600;
        let tok = claims_jwt(&format!(
            r#"{{"owner":"hanzo","name":"z","sub":"u-1","email":"z@hanzo.ai","displayName":"Zach","exp":{exp}}}"#
        ));
        let resolved = resolve_profile(&cache, "hanzo", &id_z(), &tok, || async {
            panic!("live JWT with claims must not hit network userinfo");
        })
        .await
        .unwrap();
        assert_eq!(resolved.sub.as_deref(), Some("u-1"));
        assert_eq!(resolved.email.as_deref(), Some("z@hanzo.ai"));
        assert_eq!(resolved.name.as_deref(), Some("Zach"));
        assert!(resolved.fallback_reason.is_none());
    }

    #[tokio::test]
    async fn transient_502_falls_back_to_cached_userinfo_instead_of_crashing() {
        let tmp = tempfile::tempdir().unwrap();
        let cache = DxCache::at(tmp.path().join("dx"));
        let id = id_z();
        let key = cache_key("hanzo", &id);
        let seeded = CachedProfile {
            sub: Some("u-42".into()),
            email: Some("z@hanzo.ai".into()),
            name: Some("Z".into()),
        };
        cache
            .put(&key, &seeded, DEFAULT_FRESH_TTL, DEFAULT_STALE_TTL)
            .unwrap();

        let exp = now_i64() - 120; // expired token forces userinfo path
        let tok = claims_jwt(&format!(r#"{{"owner":"hanzo","name":"z","exp":{exp}}}"#));
        let resolved = resolve_profile(&cache, "hanzo", &id, &tok, || async {
            Err(Transient(unreachable_message("502")).into())
        })
        .await
        .unwrap();

        assert_eq!(resolved.sub.as_deref(), Some("u-42"));
        assert_eq!(resolved.email.as_deref(), Some("z@hanzo.ai"));
        assert_eq!(resolved.fallback_reason.as_deref(), Some("502"));
        assert!(resolved.cached_age_secs.is_some());
    }

    #[tokio::test]
    async fn auth_401_from_userinfo_is_never_masked_by_cache() {
        let tmp = tempfile::tempdir().unwrap();
        let cache = DxCache::at(tmp.path().join("dx"));
        let id = id_z();
        let key = cache_key("hanzo", &id);
        cache
            .put(
                &key,
                &CachedProfile {
                    sub: Some("u-42".into()),
                    email: Some("z@hanzo.ai".into()),
                    name: None,
                },
                DEFAULT_FRESH_TTL,
                DEFAULT_STALE_TTL,
            )
            .unwrap();

        let exp = now_i64() - 120;
        let tok = claims_jwt(&format!(r#"{{"owner":"hanzo","name":"z","exp":{exp}}}"#));
        let err = resolve_profile(&cache, "hanzo", &id, &tok, || async {
            anyhow::bail!("userinfo failed (401 Unauthorized): session may be expired")
        })
        .await
        .unwrap_err();
        assert!(err.to_string().contains("401"));
    }
}
