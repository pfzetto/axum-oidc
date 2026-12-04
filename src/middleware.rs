use std::{
    collections::HashMap,
    marker::PhantomData,
    sync::{Arc, PoisonError},
    task::{Context, Poll},
    time::{Duration, Instant},
};

use axum::{
    extract::OriginalUri,
    response::{IntoResponse, Redirect},
};
use axum_core::{extract::FromRequestParts, response::Response};
use futures_util::future::BoxFuture;
use http::{Request, request::Parts};
use tower_layer::Layer;
use tower_service::Service;

use openidconnect::{
    AccessToken, AccessTokenHash, IdTokenClaims, IdTokenVerifier, Nonce, OAuth2TokenResponse,
    PkceCodeChallenge, RefreshToken,
    RequestTokenError::ServerResponse,
    Scope, TokenResponse, UserInfoClaims,
    core::{CoreAuthenticationFlow, CoreErrorResponseType, CoreGenderClaim, CoreJsonWebKey},
};

use crate::{
    AdditionalClaims, AuthenticatedSession, BoxError, ClearSessionFlag, IdToken, OidcClient,
    OidcSession, OidcSessionInner, PendingOidcSession, Session,
    error::MiddlewareError,
    extractor::{OidcAccessToken, OidcClaims, OidcRpInitiatedLogout, OidcUserInfo},
};

/// Returns `true` if `path` is a safe, same-origin post-login redirect target.
///
/// `http::Uri` parses a protocol-relative target such as `//evil.com`
/// (or the `/\evil.com` form browsers normalize to it) as a path with
/// *no* authority.
///
/// But: a browser resolves a `Location: //evil.com` **off-origin**.
/// To reject those, resolve the target against a fixed throwaway base
/// and then ensure that it stays on that origin; anything protocol-relative or
/// absolute resolves to a different host and is refused. This mirrors how a
/// browser resolves a path-relative `Location` against the current origin, so
/// the two agree on what counts as same-origin.
fn is_safe_redirect_path(path: &str) -> bool {
    const BASE: &str = "http://redirect.invalid/";
    const HOST: &str = "redirect.invalid";

    // Resolve the requested path against a fixed base, the same way a browser
    // resolves a relative `Location` against the current origin.
    // If parsing works, make sure the scheme stays http
    if let Ok(resolved) = openidconnect::url::Url::parse(BASE).and_then(|base| base.join(path)) {
        // A safe redirect path stays on the base's origin/host.
        // Anything protocol-relative (`//host`), backslash (`/\host`), or absolute (`http://host`)
        // resolves to a different scheme or host, and is therefore rejected.
        resolved.scheme() == "http" && resolved.host_str() == Some(HOST)
    } else {
        false
    }
}

/// Layer for the [`OidcLoginMiddleware`].
#[derive(Default)]
pub struct OidcLoginLayer<AC, S>
where
    AC: AdditionalClaims,
    S: Session<AC>,
{
    additional: PhantomData<AC>,
    session: PhantomData<S>,
}

impl<AC: AdditionalClaims, S: Session<AC>> OidcLoginLayer<AC, S> {
    pub fn new() -> Self {
        Self {
            additional: PhantomData,
            session: PhantomData,
        }
    }
}

impl<AC: AdditionalClaims, S: Session<AC>> Clone for OidcLoginLayer<AC, S> {
    fn clone(&self) -> Self {
        Self {
            additional: PhantomData,
            session: PhantomData,
        }
    }
}

impl<I, AC, S> Layer<I> for OidcLoginLayer<AC, S>
where
    AC: AdditionalClaims,
    S: Session<AC>,
{
    type Service = OidcLoginMiddleware<I, AC, S>;

    fn layer(&self, inner: I) -> Self::Service {
        OidcLoginMiddleware {
            inner,
            additional: PhantomData,
            session: PhantomData,
        }
    }
}

/// This middleware forces the user to be authenticated and redirects the user to the OpenID Connect
/// Issuer to authenticate. This Middleware needs to be loaded afer [`OidcAuthMiddleware`].
pub struct OidcLoginMiddleware<I, AC, S>
where
    AC: AdditionalClaims,
    S: Session<AC>,
{
    inner: I,
    additional: PhantomData<AC>,
    session: PhantomData<S>,
}

impl<I: Clone, AC: AdditionalClaims, S: Session<AC>> Clone for OidcLoginMiddleware<I, AC, S> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            additional: PhantomData,
            session: PhantomData,
        }
    }
}

impl<I, AC, B, S> Service<Request<B>> for OidcLoginMiddleware<I, AC, S>
where
    I: Service<Request<B>, Response = Response> + Send + 'static + Clone,
    I::Error: Send + Into<BoxError>,
    I::Future: Send + 'static,
    AC: AdditionalClaims,
    B: Send + 'static,
    S: Session<AC> + Send + FromRequestParts<()>,
    S::Error: Send + 'static,
{
    type Response = I::Response;
    type Error = MiddlewareError;
    type Future = BoxFuture<'static, Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner
            .poll_ready(cx)
            .map_err(|e| MiddlewareError::NextMiddleware(e.into()))
    }

    fn call(&mut self, request: Request<B>) -> Self::Future {
        let inner = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, inner);

        if request.extensions().get::<OidcAccessToken>().is_some() {
            // the OidcAuthMiddleware had a valid id token
            Box::pin(async move {
                let response: Response = inner
                    .call(request)
                    .await
                    .map_err(|e| MiddlewareError::NextMiddleware(e.into()))?;
                Ok(response)
            })
        } else {
            // no valid id token or refresh token was found and the user has to login
            Box::pin(async move {
                let (mut parts, _) = request.into_parts();

                let oidcclient: OidcClient<AC> = parts
                    .extensions
                    .get()
                    .cloned()
                    .ok_or(MiddlewareError::AuthMiddlewareNotFound)?;

                let mut session = S::from_request_parts(&mut parts, &())
                    .await
                    .map_err(|_| MiddlewareError::SessionNotFound)?;

                let original_uri = parts
                    .extensions
                    .get::<OriginalUri>()
                    .ok_or(MiddlewareError::OriginalUrlNotFound)?;

                // The post-login redirect target is attacker-influenceable, so
                // reject anything that is not a local same-origin path (e.g. the
                // protocol-relative `//evil.com`) and fall back to the site root.
                let redirect_url = if is_safe_redirect_path(original_uri.path()) {
                    match original_uri.query() {
                        Some(query) => original_uri.path().to_string() + "?" + query,
                        None => original_uri.path().to_string(),
                    }
                } else {
                    String::from("/")
                };

                // generate a login url and redirect the user to it
                let (pkce_challenge, pkce_verifier) = PkceCodeChallenge::new_random_sha256();
                let (auth_url, csrf_token, nonce) = {
                    let inner_client = oidcclient.client.load();
                    let state_generator = oidcclient.state_generator.clone();
                    let mut auth = inner_client.authorize_url(
                        CoreAuthenticationFlow::AuthorizationCode,
                        move || state_generator(),
                        Nonce::new_random,
                    );

                    for scope in oidcclient.scopes.iter() {
                        auth = auth.add_scope(Scope::new(scope.to_string()));
                    }

                    if let Some(acr) = oidcclient.auth_context_class {
                        auth = auth.add_auth_context_value(acr);
                    }

                    auth.set_pkce_challenge(pkce_challenge).url()
                };

                let oidc_session = OidcSession(OidcSessionInner::Pending(PendingOidcSession {
                    nonce,
                    csrf_token,
                    pkce_verifier,
                    redirect_url: redirect_url.into(),
                }));

                session
                    .set(oidc_session)
                    .await
                    .map_err(|x| MiddlewareError::Session(Box::new(x)))?;

                Ok(Redirect::to(auth_url.as_str()).into_response())
            })
        }
    }
}

/// Layer for the [`OidcAuthMiddleware`].
pub struct OidcAuthLayer<AC, S>
where
    AC: AdditionalClaims,
    S: Session<AC>,
{
    client: OidcClient<AC>,
    session: PhantomData<S>,
}

impl<AC: AdditionalClaims, S: Session<AC>> Clone for OidcAuthLayer<AC, S> {
    fn clone(&self) -> Self {
        Self {
            client: self.client.clone(),
            session: PhantomData,
        }
    }
}

impl<AC: AdditionalClaims, S: Session<AC>> OidcAuthLayer<AC, S> {
    pub fn new(client: OidcClient<AC>) -> Self {
        Self {
            client,
            session: PhantomData,
        }
    }
}
impl<AC: AdditionalClaims, S: Session<AC>> From<OidcClient<AC>> for OidcAuthLayer<AC, S> {
    fn from(value: OidcClient<AC>) -> Self {
        Self::new(value)
    }
}

impl<I, AC, S> Layer<I> for OidcAuthLayer<AC, S>
where
    AC: AdditionalClaims,
    S: Session<AC>,
{
    type Service = OidcAuthMiddleware<I, AC, S>;

    fn layer(&self, inner: I) -> Self::Service {
        OidcAuthMiddleware {
            inner,
            client: self.client.clone(),
            session: PhantomData,
        }
    }
}

/// This middleware checks if the cached session is valid and injects the Claims, the AccessToken
/// and the OidcClient in the request. This middleware needs to be loaded for every handler that is
/// using on of the Extractors. This middleware **doesn't force a user to be
/// authenticated**.
pub struct OidcAuthMiddleware<I, AC, S>
where
    AC: AdditionalClaims,
    S: Session<AC>,
{
    inner: I,
    client: OidcClient<AC>,
    session: PhantomData<S>,
}

impl<I: Clone, AC: AdditionalClaims, S: Session<AC>> Clone for OidcAuthMiddleware<I, AC, S> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            client: self.client.clone(),
            session: PhantomData,
        }
    }
}

impl<I, AC, B, S> Service<Request<B>> for OidcAuthMiddleware<I, AC, S>
where
    I: Service<Request<B>> + Send + 'static + Clone,
    I::Response: IntoResponse + Send,
    I::Error: Send + Into<BoxError>,
    I::Future: Send + 'static,
    AC: AdditionalClaims,
    B: Send + 'static,
    S: Session<AC> + Send + FromRequestParts<()>,
    S::Error: Send + 'static,
{
    type Response = Response;
    type Error = MiddlewareError;
    type Future = BoxFuture<'static, Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner
            .poll_ready(cx)
            .map_err(|e| MiddlewareError::NextMiddleware(e.into()))
    }

    fn call(&mut self, request: Request<B>) -> Self::Future {
        let inner = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, inner);
        let oidcclient = self.client.clone();

        Box::pin(async move {
            let (mut parts, body) = request.into_parts();

            let mut session = S::from_request_parts(&mut parts, &())
                .await
                .map_err(|_| MiddlewareError::SessionNotFound)?;

            let login_session: OidcSession<AC, CoreGenderClaim> = session
                .get()
                .await
                .map_err(|x| MiddlewareError::Session(Box::new(x)))?;

            if let OidcSession(OidcSessionInner::Authenticated(mut login_session)) = login_session {
                let inner_client = oidcclient.client.load();
                let id_token_claims = {
                    login_session
                        .authenticated
                        .id_token
                        .claims(
                            &inner_client
                                .id_token_verifier()
                                .set_other_audience_verifier_fn(|audience| {
                                    // Return false (reject) if audience is in list of untrusted audiences
                                    !oidcclient.untrusted_audiences.contains(audience)
                                }),
                            // nonce was verified when transitioning from `OidcSession::Pending` to `OidcSession::Authenticated`
                            |_: Option<&Nonce>| Ok(()),
                        )
                        .ok()
                        .cloned()
                };

                if let Some(claims) = id_token_claims {
                    // stored id token is valid and can be used
                    insert_extensions(
                        &mut parts,
                        claims.clone(),
                        &oidcclient,
                        &login_session.authenticated,
                    );
                } else if let Some(refresh_token) = login_session.refresh_token.as_ref() {
                    // session is expired but can be refreshed using the refresh_token
                    //
                    // A refused refresh leaves the stored session untouched and
                    // this request unauthenticated: under token rotation a
                    // concurrent request may have just stored a valid new token,
                    // and overwriting it would log that session out.
                    //
                    // The drawback: a session whose refresh token is *really* gone
                    // stays stored and is retried on every request until the
                    // user logs in again (the login middleware replaces it),
                    // logs out, or the session expires.
                    let refresh_res = try_refresh_token(&oidcclient, refresh_token).await?;
                    if let Some((claims, authenticated_session, refresh_token)) = refresh_res {
                        insert_extensions(&mut parts, claims, &oidcclient, &authenticated_session);
                        login_session.authenticated = authenticated_session;

                        if let Some(refresh_token) = refresh_token {
                            login_session.refresh_token = Some(refresh_token);
                        }

                        // save refreshed session
                        session
                            .set(OidcSession(OidcSessionInner::Authenticated(login_session)))
                            .await
                            .map_err(|x| MiddlewareError::Session(Box::new(x)))?;
                    }
                }
            }

            parts.extensions.insert(oidcclient);

            let request = Request::from_parts(parts, body);
            let response: Response = inner
                .call(request)
                .await
                .map_err(|e| MiddlewareError::NextMiddleware(e.into()))?
                .into_response();

            let has_logout_ext = response.extensions().get::<ClearSessionFlag>().is_some();
            if has_logout_ext {
                session
                    .set(OidcSession(OidcSessionInner::Unauthenticated))
                    .await
                    .map_err(|x| MiddlewareError::Session(Box::new(x)))?;
            }

            Ok(response)
        })
    }
}

/// insert all extensions that are used by the extractors
fn insert_extensions<AC: AdditionalClaims>(
    parts: &mut Parts,
    claims: IdTokenClaims<AC, CoreGenderClaim>,
    client: &OidcClient<AC>,
    authenticated_session: &AuthenticatedSession<AC, CoreGenderClaim>,
) {
    parts.extensions.insert(OidcClaims(claims));
    parts
        .extensions
        .insert(OidcUserInfo(authenticated_session.user_info.clone()));
    parts.extensions.insert(OidcAccessToken(
        authenticated_session.access_token.secret().to_string(),
    ));
    let rp_initiated_logout = client
        .end_session_endpoint
        .as_ref()
        .map(|end_session_endpoint| OidcRpInitiatedLogout {
            end_session_endpoint: end_session_endpoint.clone(),
            id_token_hint: authenticated_session.id_token.to_string().into(),
            client_id: client.client_id.clone(),
            post_logout_redirect_uri: None,
            state: None,
        });
    parts.extensions.insert(rp_initiated_logout);
}

/// Verify the access token hash to ensure that the access token hasn't been substituted for
/// another user's.
/// Returns `Ok` when access token is valid
fn validate_access_token_hash<AC: AdditionalClaims>(
    id_token: &IdToken<AC>,
    id_token_verifier: IdTokenVerifier<CoreJsonWebKey>,
    access_token: &AccessToken,
    claims: &IdTokenClaims<AC, CoreGenderClaim>,
) -> Result<(), MiddlewareError> {
    if let Some(expected_access_token_hash) = claims.access_token_hash() {
        let actual_access_token_hash = AccessTokenHash::from_token(
            access_token,
            id_token.signing_alg()?,
            id_token.signing_key(&id_token_verifier)?,
        )?;
        if actual_access_token_hash == *expected_access_token_hash {
            Ok(())
        } else {
            Err(MiddlewareError::AccessTokenHashInvalid)
        }
    } else {
        Ok(())
    }
}

pub(crate) async fn get_user_claims<AC: AdditionalClaims>(
    client: &OidcClient<AC>,
    access_token: AccessToken,
) -> Result<UserInfoClaims<AC, CoreGenderClaim>, MiddlewareError> {
    let inner_client = client.client.load();
    let req = inner_client
        .user_info(access_token, None)
        .map_err(MiddlewareError::Configuration)?;
    req.request_async::<AC, _, CoreGenderClaim>(&client.http_client)
        .await
        .map_err(MiddlewareError::UserInfoRetrieval)
}

/// What refreshing with one refresh token produced: new claims, session and
/// (if rotated) refresh token, or `None` when the provider refused the token.
type RefreshOutcome<AC> = Option<(
    IdTokenClaims<AC, CoreGenderClaim>,
    AuthenticatedSession<AC, CoreGenderClaim>,
    Option<RefreshToken>,
)>;

/// How long the result of a refresh is available for other requests that
/// still carry the already spent refresh token.
const REFRESH_REUSE: Duration = Duration::from_secs(120);

/// An async mutex: it stays locked while the refresh awaits the provider, so
/// other requests with the same token wait for its result. futures-util keeps
/// this runtime-agnostic.
type RefreshSlot<AC> = Arc<futures_util::lock::Mutex<Option<RefreshOutcome<AC>>>>;

/// Coalesces concurrent refreshes of the same refresh token into one.
///
/// With refresh token rotation (Rauthy, Keycloak, ...) a token works only once,
/// so parallel requests that each refreshed would lose the session. Each token
/// gets one slot: an async lock around the refresh result.
///
/// 1. The first request takes the lock, refreshes and stores the result (new
///    tokens, or "refused").
/// 2. Requests with the same token wait on the lock, then reuse that result.
/// 3. Errors aren't stored, so the next request retries. Slots expire after
///    [`REFRESH_REUSE`].
///
/// Per process only: instances behind a load balancer can still race.
pub(crate) struct RefreshCoalescer<AC: AdditionalClaims> {
    /// A sync mutex: held only for a quick lookup, never across an `.await`.
    slots: std::sync::Mutex<HashMap<String, (Instant, RefreshSlot<AC>)>>,
}

impl<AC: AdditionalClaims> Default for RefreshCoalescer<AC> {
    fn default() -> Self {
        Self {
            slots: std::sync::Mutex::new(HashMap::new()),
        }
    }
}

impl<AC: AdditionalClaims> RefreshCoalescer<AC> {
    /// The slot for `token`, created on first use.
    ///
    /// Cleans up expired slots in the process.
    fn slot(&self, token: &RefreshToken) -> RefreshSlot<AC> {
        // A panic elsewhere can't corrupt the map in a problematic way.
        // Worst case would be one extra refresh, so keep using a poisoned lock instead
        // of failing every refresh.
        let mut slots = self.slots.lock().unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();

        // Clean up expired slots
        slots.retain(|_, (created, _)| now.duration_since(*created) < REFRESH_REUSE);

        // Get existing slot or insert new one
        slots
            .entry(token.secret().clone())
            .or_insert_with(|| (now, Arc::default()))
            .1
            .clone()
    }
}

/// Refresh the session with `refresh_token`, at most once per token: requests
/// arriving while a refresh with the same token runs, or shortly after it,
/// get its result instead of trying to spend the token again.
async fn try_refresh_token<AC: AdditionalClaims>(
    client: &OidcClient<AC>,
    refresh_token: &RefreshToken,
) -> Result<RefreshOutcome<AC>, MiddlewareError> {
    let slot = client.refresh_coalescer.slot(refresh_token);
    let mut done = slot.lock().await;

    match done.as_ref() {
        Some(outcome) => Ok(outcome.clone()),
        None => {
            // Do the refresh and update the slot.
            // Errors are not kept: the next request tries again.
            let outcome = request_refresh(client, refresh_token).await?;
            done.replace(outcome.clone());
            Ok(outcome)
        }
    }
}

async fn request_refresh<AC: AdditionalClaims>(
    client: &OidcClient<AC>,
    refresh_token: &RefreshToken,
) -> Result<
    Option<(
        IdTokenClaims<AC, CoreGenderClaim>,
        AuthenticatedSession<AC, CoreGenderClaim>,
        Option<RefreshToken>,
    )>,
    MiddlewareError,
> {
    let inner_client = client.client.load();
    let mut refresh_request = inner_client.exchange_refresh_token(refresh_token)?;

    for scope in client.scopes.iter() {
        refresh_request = refresh_request.add_scope(Scope::new(scope.to_string()));
    }

    match refresh_request.request_async(&client.http_client).await {
        Ok(token_response) => {
            // Extract the ID token claims after verifying its authenticity and nonce.
            let id_token = token_response
                .id_token()
                .ok_or(MiddlewareError::IdTokenMissing)?;
            let id_token_verifier = inner_client
                .id_token_verifier()
                .set_other_audience_verifier_fn(|audience|
                    // Return false (reject) if audience is in list of untrusted audiences
                    !client.untrusted_audiences.contains(audience));
            // nonce validation can be ignored as the token was fetched directly from the issuer.
            let claims = id_token.claims(&id_token_verifier, |_: Option<&Nonce>| Ok(()))?;

            validate_access_token_hash(
                id_token,
                id_token_verifier,
                token_response.access_token(),
                claims,
            )?;

            let access_token = token_response.access_token().clone();

            let user_claims = get_user_claims(client, access_token.clone()).await?;

            let authenticated_session = AuthenticatedSession {
                id_token: id_token.clone(),
                access_token,
                user_info: user_claims.into(),
            };

            Ok(Some((
                claims.clone(),
                authenticated_session,
                token_response.refresh_token().cloned(),
            )))
        }
        // The refresh token is expired, revoked, or was already spent by a
        // concurrent request under token rotation: the session is lost.
        Err(ServerResponse(e)) if is_refused_grant(e.error()) => Ok(None),
        Err(err) => Err(err.into()),
    }
}

/// Whether a token endpoint error means the grant was refused, as opposed to
/// the request or the client being at fault. Only a refused grant is
/// recoverable by logging in again.
fn is_refused_grant(error: &CoreErrorResponseType) -> bool {
    match error {
        CoreErrorResponseType::InvalidGrant => true,
        // Providers disagree on the code for a refresh token they no longer
        // accept: Keycloak answers `JwtToken`, Rauthy `NotFound`. Assume an
        // off-spec code is one of those, except for the two RFC 6749 §4.1.2.1
        // codes that blame the provider, so an outage does not unauthenticate
        // every session. RFC 6749 §5.2 defines no such code for this endpoint
        // and oauth2 discards the HTTP status, so the code is all we have.
        CoreErrorResponseType::Extension(code) => {
            !matches!(code.as_str(), "server_error" | "temporarily_unavailable")
        }
        CoreErrorResponseType::InvalidClient
        | CoreErrorResponseType::InvalidRequest
        | CoreErrorResponseType::InvalidScope
        | CoreErrorResponseType::UnauthorizedClient
        | CoreErrorResponseType::UnsupportedGrantType => false,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use openidconnect::RefreshToken;

    use super::{CoreErrorResponseType, RefreshCoalescer, is_refused_grant, is_safe_redirect_path};
    use crate::EmptyAdditionalClaims;

    #[test]
    fn requests_with_the_same_refresh_token_share_one_slot() {
        let coalescer = RefreshCoalescer::<EmptyAdditionalClaims>::default();
        let token = RefreshToken::new("r1".to_owned());
        let a = coalescer.slot(&token);
        let b = coalescer.slot(&RefreshToken::new("r1".to_owned()));
        assert!(Arc::ptr_eq(&a, &b), "same token, same slot");
        let other = coalescer.slot(&RefreshToken::new("r2".to_owned()));
        assert!(!Arc::ptr_eq(&a, &other), "different token, own slot");
    }

    #[test]
    fn a_waiting_request_sees_the_result_of_the_first() {
        let coalescer = RefreshCoalescer::<EmptyAdditionalClaims>::default();
        let token = RefreshToken::new("r1".to_owned());
        let first = coalescer.slot(&token);
        let mut guard = first.try_lock().expect("first request takes the slot");
        // A second request with the same token has to wait for the first...
        let second = coalescer.slot(&token);
        assert!(second.try_lock().is_none(), "second request waits");
        // ...and then finds its result (here: refused) instead of refreshing.
        *guard = Some(None);
        drop(guard);
        let seen = second.try_lock().expect("slot free again");
        assert!(matches!(*seen, Some(None)));
    }

    #[test]
    fn separates_a_refused_grant_from_a_client_fault() {
        // provider-specific codes for a refresh token that is gone
        for code in ["JwtToken", "NotFound"] {
            assert!(is_refused_grant(&CoreErrorResponseType::Extension(
                code.to_owned()
            )));
        }
        assert!(is_refused_grant(&CoreErrorResponseType::InvalidGrant));
        assert!(!is_refused_grant(&CoreErrorResponseType::InvalidClient));
        assert!(!is_refused_grant(&CoreErrorResponseType::InvalidRequest));
        // a provider outage leaves the session alone
        assert!(!is_refused_grant(&CoreErrorResponseType::Extension(
            "server_error".to_owned()
        )));
    }

    #[test]
    fn accepts_local_paths() {
        assert!(is_safe_redirect_path("/"));
        assert!(is_safe_redirect_path("/dashboard"));
        assert!(is_safe_redirect_path("/a/b/c"));
        // percent-encoded slashes stay inside the path, they do not open a new
        // authority
        assert!(is_safe_redirect_path("/%2F%2Fevil.com"));
        // dot-segments still resolve back to the same origin, exactly as a
        // browser would resolve them against the current origin
        assert!(is_safe_redirect_path("/..//evil.com"));
    }

    #[test]
    fn rejects_off_origin_targets() {
        // protocol-relative -> a browser resolves `Location: //evil.com` to
        // https://evil.com
        assert!(!is_safe_redirect_path("//evil.com"));
        assert!(!is_safe_redirect_path("//evil.com/path"));
        // the backslash form browsers normalize to `//evil.com`
        assert!(!is_safe_redirect_path(r"/\evil.com"));
        // fully-absolute urls
        assert!(!is_safe_redirect_path("http://evil.com"));
        assert!(!is_safe_redirect_path("https://evil.com/x"));
    }
}
