use crate::{
    ApiResult, App, COOKIE, internal, session,
    store::{self, now},
    user,
};
use axum::{
    Json, Router,
    extract::{ConnectInfo, Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{collections::HashMap, future::Future, net::SocketAddr, pin::Pin, sync::Arc};
use tokio::sync::Mutex;
use webauthn_rs::prelude::*;

const PREAUTH: &str = "__Host-portal_preauth";
const TTL: i64 = 300;
pub struct Security {
    webauthn: Webauthn,
    pending: Mutex<HashMap<String, Pending>>,
    limits: Mutex<HashMap<String, (i64, u32)>>,
    mail_slots: Arc<tokio::sync::Semaphore>,
    pub mailer: Option<Arc<dyn ResetMailer>>,
    pub brand: Branding,
}
#[derive(Clone, Serialize)]
pub struct Branding {
    pub name: String,
    pub tagline: String,
}
impl Default for Branding {
    fn default() -> Self {
        Self {
            name: "Model Portal".into(),
            tagline: "One workspace for your models.".into(),
        }
    }
}
enum Ceremony {
    Login(PasskeyAuthentication),
    Register(PasskeyRegistration, String),
}
struct Pending {
    user: i64,
    epoch: i64,
    expires: i64,
    binding: String,
    ceremony: Ceremony,
}
pub type MailFuture<'a> = Pin<Box<dyn Future<Output = store::Result<()>> + Send + 'a>>;
pub trait ResetMailer: Send + Sync {
    fn send<'a>(&'a self, email: &'a str, link: &'a str) -> MailFuture<'a>;
}
pub struct Mailgun {
    client: reqwest::Client,
    endpoint: String,
    key: String,
    from: String,
}
impl Mailgun {
    pub fn new(key: String, domain: String, from: String, eu: bool) -> store::Result<Self> {
        if key.is_empty()
            || domain.is_empty()
            || !domain
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
            || !email_valid(&from)
        {
            return Err("invalid mail configuration".into());
        }
        let host = if eu {
            "api.eu.mailgun.net"
        } else {
            "api.mailgun.net"
        };
        Ok(Self {
            client: reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(std::time::Duration::from_secs(10))
                .build()?,
            endpoint: format!("https://{host}/v3/{domain}/messages"),
            key,
            from,
        })
    }
}
impl ResetMailer for Mailgun {
    fn send<'a>(&'a self, email: &'a str, link: &'a str) -> MailFuture<'a> {
        Box::pin(async move {
            self.client.post(&self.endpoint).basic_auth("api",Some(&self.key)).form(&[("from",self.from.as_str()),("to",email),("subject","Reset your workspace password"),("text",&format!("Use this link within 15 minutes to reset your password:\n{link}\n\nIf you did not request this change, ignore this email. Your passkeys remain required.")),("o:tracking","no"),("o:tracking-clicks","no"),("o:tracking-opens","no")]).send().await?.error_for_status()?;
            Ok(())
        })
    }
}
impl Security {
    pub fn new(origin: &str) -> store::Result<Self> {
        let url = Url::parse(origin)?;
        let webauthn = WebauthnBuilder::new(url.host_str().ok_or("missing host")?, &url)?
            .rp_name("Model Portal")
            .build()?;
        Ok(Self {
            webauthn,
            pending: Mutex::new(HashMap::new()),
            limits: Mutex::new(HashMap::new()),
            mail_slots: Arc::new(tokio::sync::Semaphore::new(2)),
            mailer: None,
            brand: Branding::default(),
        })
    }
    async fn insert(&self, p: Pending) -> ApiResult<String> {
        let mut pending = self.pending.lock().await;
        pending.retain(|_, p| p.expires > now());
        if pending.len() >= 256 {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        let raw = store::token();
        pending.insert(store::digest(&raw), p);
        Ok(raw)
    }
    async fn take(&self, raw: &str, binding: &str) -> ApiResult<Pending> {
        let p = self
            .pending
            .lock()
            .await
            .remove(&store::digest(raw))
            .ok_or(StatusCode::UNAUTHORIZED)?;
        if p.expires <= now() || p.binding != binding {
            return Err(StatusCode::UNAUTHORIZED);
        }
        Ok(p)
    }
    pub(crate) async fn cancel(&self, headers: &HeaderMap) {
        let bindings: Vec<_> = [session(headers), preauth(headers)]
            .into_iter()
            .flatten()
            .map(store::digest)
            .collect();
        self.pending
            .lock()
            .await
            .retain(|_, p| !bindings.contains(&p.binding));
    }
    async fn allow_reset(&self, email: &str, ip: String) -> bool {
        let mut limits = self.limits.lock().await;
        limits.retain(|_, v| now() - v.0 < 900);
        let keys = [
            ("global".to_owned(), 30),
            (format!("email:{}", store::digest(email)), 3),
            (format!("ip:{ip}"), 10),
        ];
        if limits.len() > 4096 {
            return false;
        }
        if keys
            .iter()
            .any(|(k, max)| limits.get(k).is_some_and(|v| v.1 >= *max))
        {
            return false;
        }
        for (k, _) in keys {
            let v = limits.entry(k).or_insert((now(), 0));
            v.1 += 1;
        }
        true
    }
}
impl App {
    pub fn configure_security(
        app: &mut Arc<Self>,
        brand: Branding,
        mailer: Option<Arc<dyn ResetMailer>>,
    ) -> store::Result<()> {
        if brand.name.trim().is_empty() || brand.name.len() > 80 || brand.tagline.len() > 240 {
            return Err("invalid brand text".into());
        }
        let app = Arc::get_mut(app).ok_or("configure security before sharing state")?;
        app.security.brand = brand;
        app.security.mailer = mailer;
        Ok(())
    }
}
pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/portal/config", get(config))
        .route("/portal/security", get(account))
        .route("/portal/password", post(change_password))
        .route("/portal/password/forgot", post(forgot))
        .route("/portal/password/reset", post(reset))
        .route("/portal/passkeys/start", post(register_start))
        .route("/portal/passkeys/finish", post(register_finish))
        .route("/portal/passkeys/{id}/remove", post(remove))
        .route("/portal/passkeys/authenticate", post(authenticate))
}
async fn config(State(app): State<Arc<App>>) -> Json<Value> {
    Json(json!({"brand":app.security.brand,"password_reset":app.security.mailer.is_some()}))
}
async fn account(State(app): State<Arc<App>>, headers: HeaderMap) -> ApiResult<Json<Value>> {
    let owner = user(&app, &headers).await?;
    Ok(Json(
        json!({"passkeys":app.store.lock().await.passkey_list(owner.id).await.map_err(internal)?}),
    ))
}
pub(crate) fn with_cookies(cookies: Vec<String>, response: impl IntoResponse) -> Response {
    let mut response = response.into_response();
    for value in cookies {
        response.headers_mut().append(
            axum::http::header::SET_COOKIE,
            value.parse().expect("generated cookie is ASCII"),
        );
    }
    response
}
fn cookie(name: &str, raw: &str, age: i64) -> String {
    format!("{name}={raw}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age={age}")
}
fn preauth(headers: &HeaderMap) -> Option<&str> {
    headers
        .get_all("cookie")
        .iter()
        .filter_map(|h| h.to_str().ok())
        .flat_map(|h| h.split(';'))
        .find_map(|p| {
            let (k, v) = p.trim().split_once('=')?;
            (k == PREAUTH && v.len() == 64).then_some(v)
        })
}
pub async fn password_login(app: &Arc<App>, id: i64, hash: &str) -> ApiResult<Response> {
    let store = app.store.lock().await;
    let epoch = store
        .verified_epoch(id, hash)
        .await
        .map_err(internal)?
        .ok_or(StatusCode::UNAUTHORIZED)?;
    let keys = store.passkeys(id).await.map_err(internal)?;
    if keys.is_empty() {
        let raw = store
            .verified_session(id, epoch, false)
            .await
            .map_err(internal)?
            .ok_or(StatusCode::UNAUTHORIZED)?;
        return Ok(with_cookies(
            vec![cookie(COOKIE, &raw, 28800), cookie(PREAUTH, "", 0)],
            Json(json!({"ok":true})),
        ));
    }
    let (challenge, state) = app
        .security
        .webauthn
        .start_passkey_authentication(&keys)
        .map_err(internal)?;
    drop(store);
    let binding = store::token();
    let ceremony = app
        .security
        .insert(Pending {
            user: id,
            epoch,
            expires: now() + TTL,
            binding: store::digest(&binding),
            ceremony: Ceremony::Login(state),
        })
        .await?;
    Ok(with_cookies(
        vec![cookie(PREAUTH, &binding, TTL), cookie(COOKIE, "", 0)],
        Json(json!({"mfa_required":true,"ceremony":ceremony,"challenge":challenge})),
    ))
}
#[derive(Deserialize)]
struct Assertion {
    ceremony: String,
    credential: PublicKeyCredential,
}
async fn authenticate(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Json(input): Json<Assertion>,
) -> ApiResult<Response> {
    let binding = preauth(&headers).ok_or(StatusCode::UNAUTHORIZED)?;
    let pending = app
        .security
        .take(&input.ceremony, &store::digest(binding))
        .await?;
    let Ceremony::Login(state) = pending.ceremony else {
        return Err(StatusCode::UNAUTHORIZED);
    };
    let result = app
        .security
        .webauthn
        .finish_passkey_authentication(&input.credential, &state)
        .map_err(|_| StatusCode::UNAUTHORIZED)?;
    let store = app.store.lock().await;
    if !store
        .epoch_valid(pending.user, pending.epoch)
        .await
        .map_err(internal)?
    {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let mut key = store
        .passkeys(pending.user)
        .await
        .map_err(internal)?
        .into_iter()
        .find(|k| k.cred_id() == result.cred_id())
        .ok_or(StatusCode::UNAUTHORIZED)?;
    key.update_credential(&result);
    if !store
        .update_passkey(pending.user, &key)
        .await
        .map_err(internal)?
    {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let raw = store
        .verified_session(pending.user, pending.epoch, true)
        .await
        .map_err(internal)?
        .ok_or(StatusCode::UNAUTHORIZED)?;
    Ok(with_cookies(
        vec![cookie(COOKIE, &raw, 28800), cookie(PREAUTH, "", 0)],
        Json(json!({"ok":true})),
    ))
}
#[derive(Deserialize)]
struct Password {
    current_password: String,
}
async fn fresh(
    app: &App,
    headers: &HeaderMap,
    password: String,
) -> ApiResult<(store::User, String, i64)> {
    let owner = user(app, headers).await?;
    {
        let mut limit = app.login_window.lock().await;
        if now() - limit.0 >= 60 {
            *limit = (now(), 0);
        }
        if limit.1 >= 20 {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        limit.1 += 1;
    }
    if password.len() > 256 {
        return Err(StatusCode::FORBIDDEN);
    }
    let store = app.store.lock().await;
    if !store
        .recent(session(headers).ok_or(StatusCode::UNAUTHORIZED)?, owner.id)
        .await
        .map_err(internal)?
    {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let (_, hash) = store
        .login_hash(&owner.email)
        .await
        .map_err(internal)?
        .ok_or(StatusCode::UNAUTHORIZED)?;
    drop(store);
    let permit = app
        .password_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| StatusCode::TOO_MANY_REQUESTS)?;
    let candidate = hash.clone();
    let valid = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        store::password_matches(&password, &candidate)
    })
    .await
    .map_err(internal)?;
    if !valid {
        return Err(StatusCode::FORBIDDEN);
    }
    let epoch = app
        .store
        .lock()
        .await
        .verified_epoch(owner.id, &hash)
        .await
        .map_err(internal)?
        .ok_or(StatusCode::UNAUTHORIZED)?;
    Ok((owner, hash, epoch))
}
#[derive(Deserialize)]
struct RegistrationStart {
    current_password: String,
    name: String,
}
async fn register_start(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Json(input): Json<RegistrationStart>,
) -> ApiResult<Json<Value>> {
    if input.name.trim().is_empty() || input.name.len() > 80 {
        return Err(StatusCode::BAD_REQUEST);
    }
    let (owner, _, epoch) = fresh(&app, &headers, input.current_password).await?;
    let store = app.store.lock().await;
    let keys = store.passkeys(owner.id).await.map_err(internal)?;
    if keys.len() >= 8 {
        return Err(StatusCode::BAD_REQUEST);
    }
    let uuid = store.subject(owner.id).await.map_err(internal)?;
    let exclude = keys.iter().map(|k| k.cred_id().clone()).collect();
    let (challenge, state) = app
        .security
        .webauthn
        .start_passkey_registration(uuid, &owner.email, &owner.email, Some(exclude))
        .map_err(internal)?;
    drop(store);
    let ceremony = app
        .security
        .insert(Pending {
            user: owner.id,
            epoch,
            expires: now() + TTL,
            binding: store::digest(session(&headers).ok_or(StatusCode::UNAUTHORIZED)?),
            ceremony: Ceremony::Register(state, input.name.trim().into()),
        })
        .await?;
    Ok(Json(json!({"ceremony":ceremony,"challenge":challenge})))
}
#[derive(Deserialize)]
struct RegistrationFinish {
    ceremony: String,
    credential: RegisterPublicKeyCredential,
}
async fn register_finish(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Json(input): Json<RegistrationFinish>,
) -> ApiResult<Response> {
    let owner = user(&app, &headers).await?;
    let raw = session(&headers).ok_or(StatusCode::UNAUTHORIZED)?;
    let pending = app
        .security
        .take(&input.ceremony, &store::digest(raw))
        .await?;
    let Ceremony::Register(state, name) = pending.ceremony else {
        return Err(StatusCode::UNAUTHORIZED);
    };
    if pending.user != owner.id {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let key = app
        .security
        .webauthn
        .finish_passkey_registration(&input.credential, &state)
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    let store = app.store.lock().await;
    if !store
        .epoch_valid(owner.id, pending.epoch)
        .await
        .map_err(internal)?
        || !store.recent(raw, owner.id).await.map_err(internal)?
        || store.passkeys(owner.id).await.map_err(internal)?.len() >= 8
    {
        return Err(StatusCode::UNAUTHORIZED);
    }
    if !store
        .add_passkey(owner.id, &name, &key)
        .await
        .map_err(internal)?
    {
        return Err(StatusCode::CONFLICT);
    }
    // The first credential immediately blocks every old password-only session.
    store.logout(raw).await.map_err(internal)?;
    let raw = store
        .verified_session(owner.id, pending.epoch, true)
        .await
        .map_err(internal)?
        .ok_or(StatusCode::UNAUTHORIZED)?;
    Ok((
        [("set-cookie", cookie(COOKIE, &raw, 28800))],
        Json(json!({"ok":true})),
    )
        .into_response())
}
async fn remove(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(input): Json<Password>,
) -> ApiResult<StatusCode> {
    let (owner, _, epoch) = fresh(&app, &headers, input.current_password).await?;
    let store = app.store.lock().await;
    if !store.epoch_valid(owner.id, epoch).await.map_err(internal)?
        || !store
            .recent(session(&headers).ok_or(StatusCode::UNAUTHORIZED)?, owner.id)
            .await
            .map_err(internal)?
    {
        return Err(StatusCode::UNAUTHORIZED);
    }
    if !store
        .remove_passkey(owner.id, &id)
        .await
        .map_err(internal)?
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct ChangePassword {
    current_password: String,
    new_password: String,
}
async fn hash_password(app: &App, password: String) -> ApiResult<String> {
    if !(16..=256).contains(&password.len()) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let permit = app
        .password_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| StatusCode::TOO_MANY_REQUESTS)?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        store::password_hash(&password)
    })
    .await
    .map_err(internal)?
    .map_err(internal)
}
async fn change_password(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Json(input): Json<ChangePassword>,
) -> ApiResult<Response> {
    let (owner, old, epoch) = fresh(&app, &headers, input.current_password).await?;
    let hash = hash_password(&app, input.new_password).await?;
    let store = app.store.lock().await;
    if !store.epoch_valid(owner.id, epoch).await.map_err(internal)?
        || !store
            .recent(session(&headers).ok_or(StatusCode::UNAUTHORIZED)?, owner.id)
            .await
            .map_err(internal)?
        || !store
            .change_password(owner.id, &old, &hash)
            .await
            .map_err(internal)?
    {
        return Err(StatusCode::UNAUTHORIZED);
    }
    Ok((
        [("set-cookie", cookie(COOKIE, "", 0))],
        StatusCode::NO_CONTENT,
    )
        .into_response())
}
fn email_valid(email: &str) -> bool {
    email.len() <= 254
        && email.split('@').count() == 2
        && !email.starts_with('@')
        && !email.ends_with('@')
        && !email
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || ",;<>\\\"".contains(c))
}
#[derive(Deserialize)]
struct Forgot {
    email: String,
}
async fn forgot(
    State(app): State<Arc<App>>,
    peer: Option<axum::Extension<ConnectInfo<SocketAddr>>>,
    Json(input): Json<Forgot>,
) -> (StatusCode, Json<Value>) {
    let email = input.email.trim().to_lowercase();
    let ip = peer.map_or_else(|| "unknown".into(), |p| p.0.0.ip().to_string());
    if email_valid(&email)
        && let (Some(mailer), Ok(permit)) = (
            app.security.mailer.clone(),
            app.security.mail_slots.clone().try_acquire_owned(),
        )
    {
        let app = app.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let eligible = { app.store.lock().await.reset_eligible(&email).await };
            match eligible {
                Ok(false) => return,
                Err(_) => {
                    eprintln!("Password reset account lookup failed.");
                    return;
                }
                Ok(true) => {}
            }
            // Unknown accounts must not exhaust a shared proxy's reset quota.
            if !app.security.allow_reset(&email, ip).await {
                return;
            }
            let raw = { app.store.lock().await.reset_token(&email).await };
            match raw {
                Ok(Some(raw)) => {
                    let link = format!("{}/#reset={raw}", app.origin);
                    if mailer.send(&email, &link).await.is_err() {
                        eprintln!("Password reset delivery failed.");
                    }
                }
                Ok(None) => {}
                Err(_) => eprintln!("Password reset token creation failed."),
            }
        });
    }
    (
        StatusCode::ACCEPTED,
        Json(
            json!({"ok":true,"message":"If the account can receive email, a reset link will arrive shortly."}),
        ),
    )
}
#[derive(Deserialize)]
struct Reset {
    token: String,
    password: String,
}
async fn reset(State(app): State<Arc<App>>, Json(input): Json<Reset>) -> ApiResult<Response> {
    if input.token.len() != 64
        || !input.token.bytes().all(|b| b.is_ascii_hexdigit())
        || !app
            .store
            .lock()
            .await
            .reset_valid(&input.token)
            .await
            .map_err(internal)?
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let hash = hash_password(&app, input.password).await?;
    if !app
        .store
        .lock()
        .await
        .reset_password(&input.token, &hash)
        .await
        .map_err(internal)?
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(with_cookies(
        vec![cookie(COOKIE, "", 0), cookie(PREAUTH, "", 0)],
        StatusCode::NO_CONTENT,
    ))
}
pub(crate) async fn account_store<'a>(
    app: &'a App,
    headers: &HeaderMap,
) -> ApiResult<(tokio::sync::MutexGuard<'a, store::Store>, store::User)> {
    let raw = session(headers).ok_or(StatusCode::UNAUTHORIZED)?;
    let store = app.store.lock().await;
    let owner = store
        .authenticate(raw, false)
        .await
        .map_err(internal)?
        .ok_or(StatusCode::UNAUTHORIZED)?;
    if !store.recent(raw, owner.id).await.map_err(internal)? {
        return Err(StatusCode::UNAUTHORIZED);
    }
    Ok((store, owner))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use webauthn_authenticator_rs::{WebauthnAuthenticator, softpasskey::SoftPasskey};

    #[derive(Default)]
    struct TestMailer(AtomicUsize);
    impl ResetMailer for TestMailer {
        fn send<'a>(&'a self, _email: &'a str, _link: &'a str) -> MailFuture<'a> {
            Box::pin(async move {
                self.0.fetch_add(1, Ordering::SeqCst);
                Ok(())
            })
        }
    }

    #[tokio::test]
    async fn expired_and_cross_session_ceremonies_are_consumed() {
        let security = Security::new("https://portal.example").unwrap();
        let (_, state) = security
            .webauthn
            .start_passkey_registration(Uuid::new_v4(), "user@example.com", "User", None)
            .unwrap();
        let raw = security
            .insert(Pending {
                user: 1,
                epoch: 0,
                expires: now() - 1,
                binding: "bound".into(),
                ceremony: Ceremony::Register(state.clone(), "key".into()),
            })
            .await
            .unwrap();
        assert!(security.take(&raw, "bound").await.is_err());
        assert!(security.take(&raw, "bound").await.is_err());
        let raw = security
            .insert(Pending {
                user: 1,
                epoch: 0,
                expires: now() + 300,
                binding: "bound".into(),
                ceremony: Ceremony::Register(state, "key".into()),
            })
            .await
            .unwrap();
        assert!(security.take(&raw, "different").await.is_err());
        assert!(security.take(&raw, "bound").await.is_err());
    }
    #[tokio::test]
    async fn reset_limits_bound_each_email_ip_and_global_capacity() {
        let security = Security::new("https://portal.example").unwrap();
        for _ in 0..3 {
            assert!(security.allow_reset("user@example.com", "one".into()).await);
        }
        assert!(!security.allow_reset("user@example.com", "two".into()).await);
        for i in 0..7 {
            assert!(
                security
                    .allow_reset(&format!("{i}@example.com"), "one".into())
                    .await
            );
        }
        assert!(!security.allow_reset("next@example.com", "one".into()).await);
        for i in 0..20 {
            assert!(
                security
                    .allow_reset(&format!("global{i}@example.com"), format!("ip{i}"))
                    .await
            );
        }
        assert!(
            !security
                .allow_reset("final@example.com", "final".into())
                .await
        );
    }
    #[test]
    fn mail_config_rejects_recipient_lists_and_domain_paths() {
        assert!(!email_valid("one@example.com,two@example.com"));
        assert!(!email_valid("user@example.com\r\nBcc: someone@example.com"));
        assert!(
            Mailgun::new(
                "synthetic".into(),
                "mail.example/path".into(),
                "sender@example.com".into(),
                false
            )
            .is_err()
        );
    }
    #[tokio::test]
    async fn mailgun_transport_sends_fixed_text_and_disables_tracking() {
        let received = Arc::new(Mutex::new(None));
        let captured = received.clone();
        let server = Router::new().route(
            "/messages",
            post(move |headers: HeaderMap, body: String| {
                let captured = captured.clone();
                async move {
                    *captured.lock().await = Some((headers, body));
                    StatusCode::OK
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            axum::serve(listener, server).await.unwrap();
        });
        let key = store::token();
        let expected = reqwest::Client::new()
            .post("https://mail.example.com/messages")
            .basic_auth("api", Some(&key))
            .build()
            .unwrap();
        let mut mail = Mailgun::new(
            key,
            "mail.example.com".into(),
            "sender@example.com".into(),
            false,
        )
        .unwrap();
        mail.endpoint = format!("http://{address}/messages");
        mail.send(
            "user@example.com",
            "https://portal.example/#reset=synthetic",
        )
        .await
        .unwrap();
        let guard = received.lock().await;
        let (headers, body) = guard.as_ref().unwrap();
        assert_eq!(
            headers.get("authorization").unwrap(),
            expected.headers().get("authorization").unwrap()
        );
        assert!(body.contains("to=user%40example.com"));
        assert!(body.contains("o%3Atracking=no"));
        assert!(body.contains("o%3Atracking-clicks=no"));
        assert!(body.contains("o%3Atracking-opens=no"));
        assert!(body.contains("https%3A%2F%2Fportal.example%2F%23reset%3Dsynthetic"));
        task.abort();
    }
    #[tokio::test]
    async fn duplicate_registration_returns_conflict_without_changing_accounts() {
        let store = store::Store::open(":memory:").await.unwrap();
        let hash = store::password_hash("synthetic-test-password").unwrap();
        store
            .create_user("user@example.com", &hash, false)
            .await
            .unwrap();
        store
            .create_user("other@example.com", &hash, false)
            .await
            .unwrap();
        let raw = store.session(1).await.unwrap();
        let app = App::new(
            store,
            store::token(),
            "https://portal.example".into(),
            "http://127.0.0.1:1".into(),
            vec!["model".into()],
        )
        .unwrap();
        let (challenge, state) = app
            .security
            .webauthn
            .start_passkey_registration(Uuid::new_v4(), "user@example.com", "User", None)
            .unwrap();
        let mut authenticator = SoftPasskey::new(true);
        let credential = authenticator
            .do_registration(Url::parse("https://portal.example").unwrap(), challenge)
            .unwrap();
        let key = app
            .security
            .webauthn
            .finish_passkey_registration(&credential, &state)
            .unwrap();
        assert!(
            app.store
                .lock()
                .await
                .add_passkey(2, "Existing", &key)
                .await
                .unwrap()
        );
        let ceremony = app
            .security
            .insert(Pending {
                user: 1,
                epoch: 0,
                expires: now() + 300,
                binding: store::digest(&raw),
                ceremony: Ceremony::Register(state, "Duplicate".into()),
            })
            .await
            .unwrap();
        let mut headers = HeaderMap::new();
        headers.insert("cookie", format!("{COOKIE}={raw}").parse().unwrap());
        let result = register_finish(
            State(app.clone()),
            headers,
            Json(RegistrationFinish {
                ceremony,
                credential,
            }),
        )
        .await;
        assert_eq!(result.err().unwrap(), StatusCode::CONFLICT);
        let store = app.store.lock().await;
        assert!(store.passkeys(1).await.unwrap().is_empty());
        assert_eq!(store.passkeys(2).await.unwrap().len(), 1);
        assert!(store.authenticate(&raw, false).await.unwrap().is_some());
    }
    #[tokio::test]
    async fn unknown_accounts_and_busy_mail_queue_do_not_consume_reset_quotas() {
        let store = store::Store::open(":memory:").await.unwrap();
        store
            .create_user(
                "user@example.com",
                &store::password_hash("synthetic-test-password").unwrap(),
                false,
            )
            .await
            .unwrap();
        let mut app = App::new(
            store,
            store::token(),
            "https://portal.example".into(),
            "http://127.0.0.1:1".into(),
            vec!["model".into()],
        )
        .unwrap();
        let mailer = Arc::new(TestMailer::default());
        App::configure_security(&mut app, Branding::default(), Some(mailer.clone())).unwrap();
        let occupied = app
            .security
            .mail_slots
            .clone()
            .acquire_many_owned(2)
            .await
            .unwrap();
        assert_eq!(
            forgot(
                State(app.clone()),
                None,
                Json(Forgot {
                    email: "user@example.com".into()
                })
            )
            .await
            .0,
            StatusCode::ACCEPTED
        );
        assert!(app.security.limits.lock().await.is_empty());
        drop(occupied);
        for i in 0..20 {
            assert_eq!(
                forgot(
                    State(app.clone()),
                    None,
                    Json(Forgot {
                        email: format!("missing{i}@example.com")
                    })
                )
                .await
                .0,
                StatusCode::ACCEPTED
            );
        }
        let drained = app
            .security
            .mail_slots
            .clone()
            .acquire_many_owned(2)
            .await
            .unwrap();
        drop(drained);
        assert!(app.security.limits.lock().await.is_empty());
        assert_eq!(mailer.0.load(Ordering::SeqCst), 0);
        let (status, _) = forgot(
            State(app.clone()),
            None,
            Json(Forgot {
                email: "user@example.com".into(),
            }),
        )
        .await;
        assert_eq!(status, StatusCode::ACCEPTED);
        let drained = app
            .security
            .mail_slots
            .clone()
            .acquire_many_owned(2)
            .await
            .unwrap();
        drop(drained);
        assert_eq!(app.security.limits.lock().await.get("global").unwrap().1, 1);
        assert_eq!(mailer.0.load(Ordering::SeqCst), 1);
    }
}
