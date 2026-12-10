mod chats;
pub mod metrics;
pub mod security;
pub mod store;

use std::{
    error::Error,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::{Duration, Instant},
};

use axum::{
    Json, Router,
    body::{Body, to_bytes},
    extract::{DefaultBodyLimit, Path, Request, State},
    http::{HeaderMap, HeaderValue, StatusCode},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore};

use store::{Store, User, now};

type ApiResult<T> = Result<T, StatusCode>;
const COOKIE: &str = "__Host-ai_session";

pub struct App {
    security: security::Security,
    metrics: Arc<metrics::Metrics>,
    pub store: Mutex<Store>,
    client: reqwest::Client,
    origin: String,
    gateway: String,
    gateway_key: String,
    restricted_gateway_key: Option<String>,
    restricted_label: String,
    dummy_hash: String,
    login_window: Mutex<(i64, u32)>,
    password_slots: Arc<Semaphore>,
    requests: Arc<Semaphore>,
    models: Vec<String>,
}

impl App {
    pub async fn configure_metrics(app: &mut Arc<Self>, path: &str) -> store::Result<()> {
        let app = Arc::get_mut(app).ok_or("configure metrics before sharing the application")?;
        app.metrics = metrics::Metrics::open(path).await.unwrap_or_else(|_| {
            eprintln!("Telemetry database unavailable; inference remains active.");
            metrics::Metrics::disabled()
        });
        Ok(())
    }

    pub fn new(
        store: Store,
        gateway_key: String,
        origin: String,
        gateway: String,
        models: Vec<String>,
    ) -> store::Result<Arc<Self>> {
        let url = reqwest::Url::parse(&origin)?;
        if url.scheme() != "https"
            || url.origin().ascii_serialization() != origin
            || gateway_key.len() < 32
            || models.is_empty()
            || models.iter().any(|m| m.trim().is_empty() || m.len() > 200)
        {
            return Err("a canonical HTTPS origin and gateway key are required".into());
        }
        let target = reqwest::Url::parse(&gateway)?;
        if target.scheme() != "http"
            || !matches!(target.host_str(), Some("127.0.0.1" | "[::1]"))
            || target.path() != "/"
            || target.query().is_some()
            || target.fragment().is_some()
            || !target.username().is_empty()
            || target.password().is_some()
        {
            return Err("gateway must be an operator-owned loopback HTTP URL".into());
        }
        let security = security::Security::new(&origin)?;
        Ok(Arc::new(Self {
            security,
            metrics: metrics::Metrics::disabled(),
            store: Mutex::new(store),
            client: reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .connect_timeout(Duration::from_secs(2))
                .timeout(Duration::from_secs(135))
                .build()?,
            origin,
            gateway: gateway.trim_end_matches('/').to_owned(),
            gateway_key,
            restricted_gateway_key: None,
            restricted_label: "Restricted".into(),
            dummy_hash: store::password_hash(&store::token())?,
            login_window: Mutex::new((now(), 0)),
            password_slots: Arc::new(Semaphore::new(2)),
            requests: Arc::new(Semaphore::new(64)),
            models,
        }))
    }
}

impl App {
    pub fn configure_restricted(
        app: &mut Arc<Self>,
        key: String,
        label: String,
    ) -> store::Result<()> {
        if key.len() < 32 || key == app.gateway_key || label.trim().is_empty() || label.len() > 80 {
            return Err("invalid restricted gateway configuration".into());
        }
        let inner =
            Arc::get_mut(app).ok_or("configure policies before sharing application state")?;
        inner.restricted_gateway_key = Some(key);
        inner.restricted_label = label.trim().to_owned();
        Ok(())
    }
}

pub fn router(app: Arc<App>) -> Router {
    Router::new()
        .merge(security::routes())
        .merge(chats::routes())
        .route(
            "/",
            get(|| async { Html(include_str!("../static/index.html")) }),
        )
        .route(
            "/favicon.svg",
            get(|| async {
                (
                    [("content-type", "image/svg+xml")],
                    include_str!("../static/favicon.svg"),
                )
            }),
        )
        .route(
            "/app.css",
            get(|| async {
                (
                    [("content-type", "text/css")],
                    include_str!("../static/app.css"),
                )
            }),
        )
        .route(
            "/app.js",
            get(|| async {
                (
                    [("content-type", "text/javascript")],
                    include_str!("../static/app.js"),
                )
            }),
        )
        .route(
            "/metrics.js",
            get(|| async {
                (
                    [("content-type", "text/javascript")],
                    include_str!("../static/metrics.js"),
                )
            }),
        )
        .route(
            "/metrics.css",
            get(|| async {
                (
                    [("content-type", "text/css")],
                    include_str!("../static/metrics.css"),
                )
            }),
        )
        .route("/portal/metrics", get(metrics::dashboard))
        .route(
            "/v1/telemetry",
            post(metrics::ingest).layer(DefaultBodyLimit::max(32 * 1024)),
        )
        .route("/portal/login", post(login))
        .route("/portal/logout", post(logout))
        .route("/portal/me", get(me))
        .route("/portal/keys", get(keys).post(create_key))
        .route(
            "/portal/keys/{id}",
            axum::routing::delete(revoke_key).put(set_key_policy),
        )
        .route("/portal/policy", get(policy))
        .route("/portal/users", get(users).post(create_user))
        .route("/portal/users/{id}", axum::routing::delete(disable_user))
        .route("/v1/models", get(models))
        .route("/v1/chat/completions", post(inference))
        .route("/v1/responses", post(inference))
        .route("/v1/decide", post(inference))
        .route(
            "/openai/deployments/{deployment}/chat/completions",
            post(inference),
        )
        .layer(DefaultBodyLimit::max(512 * 1024))
        .layer(middleware::from_fn_with_state(app.clone(), boundaries))
        .with_state(app)
}

async fn boundaries(State(app): State<Arc<App>>, req: Request, next: Next) -> Response {
    let Ok(permit) = app.requests.clone().try_acquire_owned() else {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    };
    if !matches!(req.method().as_str(), "GET" | "HEAD") {
        let portal = req.uri().path().starts_with("/portal/");
        let cookie_request =
            credential(req.headers()).is_none() && session(req.headers()).is_some();
        if (portal || cookie_request)
            && req.headers().get("origin").and_then(|v| v.to_str().ok())
                != Some(app.origin.as_str())
        {
            return StatusCode::FORBIDDEN.into_response();
        }
    }
    let req = if !matches!(req.method().as_str(), "GET" | "HEAD") {
        let (parts, body) = req.into_parts();
        let body =
            match tokio::time::timeout(Duration::from_secs(5), to_bytes(body, 512 * 1024)).await {
                Err(_) => return StatusCode::REQUEST_TIMEOUT.into_response(),
                Ok(Err(error)) => {
                    return if error
                        .source()
                        .is_some_and(|source| source.is::<http_body_util::LengthLimitError>())
                    {
                        StatusCode::PAYLOAD_TOO_LARGE
                    } else {
                        StatusCode::BAD_REQUEST
                    }
                    .into_response();
                }
                Ok(Ok(body)) => body,
            };
        Request::from_parts(parts, Body::from(body))
    } else {
        req
    };
    let mut response = next.run(req).await;
    for (name, value) in [
        ("cache-control", "no-store"),
        ("x-content-type-options", "nosniff"),
        ("referrer-policy", "no-referrer"),
        ("x-frame-options", "DENY"),
        (
            "content-security-policy",
            "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
        ),
        ("strict-transport-security", "max-age=31536000"),
    ] {
        response
            .headers_mut()
            .insert(name, HeaderValue::from_static(value));
    }
    let (parts, body) = response.into_parts();
    Response::from_parts(
        parts,
        Body::new(PermitBody {
            inner: body,
            permit: Some(permit),
        }),
    )
}

// Keep capacity reserved until the response body ends or the client disconnects.
struct PermitBody {
    inner: Body,
    permit: Option<OwnedSemaphorePermit>,
}

impl http_body::Body for PermitBody {
    type Data = axum::body::Bytes;
    type Error = axum::Error;
    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.inner).poll_frame(cx);
        if matches!(result, Poll::Ready(None | Some(Err(_)))) {
            this.permit.take();
        }
        result
    }
    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }
    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

fn session(headers: &HeaderMap) -> Option<&str> {
    headers
        .get_all("cookie")
        .iter()
        .filter_map(|header| header.to_str().ok())
        .flat_map(|header| header.split(';'))
        .find_map(|part| {
            let (key, value) = part.trim().split_once('=')?;
            (key == COOKIE && value.len() == 64).then_some(value)
        })
}

fn credential(headers: &HeaderMap) -> Option<&str> {
    headers
        .get("authorization")
        .and_then(|h| h.to_str().ok())
        .and_then(|h| h.strip_prefix("Bearer "))
        .or_else(|| headers.get("api-key").and_then(|h| h.to_str().ok()))
}

async fn user(app: &App, headers: &HeaderMap) -> ApiResult<User> {
    let raw = session(headers).ok_or(StatusCode::UNAUTHORIZED)?;
    app.store
        .lock()
        .await
        .authenticate(raw, false)
        .await
        .map_err(internal)?
        .ok_or(StatusCode::UNAUTHORIZED)
}

fn input_or_internal(error: Box<dyn std::error::Error + Send + Sync>) -> StatusCode {
    if error.is::<store::InvalidInput>() {
        StatusCode::BAD_REQUEST
    } else {
        StatusCode::INTERNAL_SERVER_ERROR
    }
}

fn internal(_: impl std::fmt::Display) -> StatusCode {
    StatusCode::INTERNAL_SERVER_ERROR
}

#[derive(Deserialize)]
struct Login {
    email: String,
    password: String,
}

async fn login(State(app): State<Arc<App>>, Json(input): Json<Login>) -> ApiResult<Response> {
    if input.email.len() > 254 || input.password.len() > 256 {
        return Err(StatusCode::UNAUTHORIZED);
    }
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
    let permit = app
        .password_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| StatusCode::TOO_MANY_REQUESTS)?;
    let found = app
        .store
        .lock()
        .await
        .login_hash(&input.email)
        .await
        .map_err(internal)?;
    let hash = found
        .as_ref()
        .map_or(&app.dummy_hash, |(_, hash)| hash)
        .clone();
    let valid = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        store::password_matches(&input.password, &hash)
    })
    .await
    .map_err(internal)?;
    let (id, hash) = found.filter(|_| valid).ok_or(StatusCode::UNAUTHORIZED)?;
    security::password_login(&app, id, &hash).await
}

async fn logout(State(app): State<Arc<App>>, headers: HeaderMap) -> ApiResult<Response> {
    app.security.cancel(&headers).await;
    if let Some(raw) = session(&headers) {
        app.store.lock().await.logout(raw).await.map_err(internal)?;
    }
    Ok(security::with_cookies(
        vec![
            format!("{COOKIE}=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0"),
            "__Host-portal_preauth=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0".into(),
        ],
        StatusCode::NO_CONTENT,
    ))
}

async fn me(State(app): State<Arc<App>>, headers: HeaderMap) -> ApiResult<Json<User>> {
    Ok(Json(user(&app, &headers).await?))
}

async fn keys(State(app): State<Arc<App>>, headers: HeaderMap) -> ApiResult<Json<Value>> {
    let owner = user(&app, &headers).await?;
    Ok(Json(json!(
        app.store
            .lock()
            .await
            .keys(owner.id)
            .await
            .map_err(internal)?
    )))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyInput {
    name: String,
    #[serde(default)]
    restricted: bool,
}

async fn create_key(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Json(input): Json<KeyInput>,
) -> ApiResult<Json<Value>> {
    let (store, owner) = security::account_store(&app, &headers).await?;
    if input.restricted && app.restricted_gateway_key.is_none() {
        return Err(StatusCode::BAD_REQUEST);
    }
    let raw = store
        .create_key_with_policy(owner.id, &input.name, input.restricted)
        .await
        .map_err(input_or_internal)?;
    Ok(Json(
        json!({"key":raw,"expires_in_days":90,"restricted":input.restricted}),
    ))
}

async fn policy(State(app): State<Arc<App>>, headers: HeaderMap) -> ApiResult<Json<Value>> {
    user(&app, &headers).await?;
    Ok(Json(
        json!({"restricted_available":app.restricted_gateway_key.is_some(),"restricted_label":app.restricted_label}),
    ))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyInput {
    restricted: bool,
}
async fn set_key_policy(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(input): Json<PolicyInput>,
) -> ApiResult<StatusCode> {
    let (store, owner) = security::account_store(&app, &headers).await?;
    if input.restricted && app.restricted_gateway_key.is_none() {
        return Err(StatusCode::BAD_REQUEST);
    }
    let changed = store
        .set_key_policy(owner.id, &id, input.restricted)
        .await
        .map_err(internal)?;
    if !changed {
        return Err(StatusCode::NOT_FOUND);
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn revoke_key(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    let (store, owner) = security::account_store(&app, &headers).await?;
    store.revoke(owner.id, &id).await.map_err(internal)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn admin(app: &App, headers: &HeaderMap) -> ApiResult<()> {
    if !user(app, headers).await?.admin {
        return Err(StatusCode::FORBIDDEN);
    }
    Ok(())
}

async fn admin_store<'a>(
    app: &'a App,
    headers: &HeaderMap,
) -> ApiResult<tokio::sync::MutexGuard<'a, Store>> {
    let (store, owner) = security::account_store(app, headers).await?;
    if !owner.admin {
        return Err(StatusCode::FORBIDDEN);
    }
    Ok(store)
}

async fn users(State(app): State<Arc<App>>, headers: HeaderMap) -> ApiResult<Json<Value>> {
    admin(&app, &headers).await?;
    Ok(Json(json!(
        app.store.lock().await.users().await.map_err(internal)?
    )))
}

#[derive(Deserialize)]
struct UserInput {
    email: String,
    password: String,
}

async fn create_user(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Json(input): Json<UserInput>,
) -> ApiResult<StatusCode> {
    drop(admin_store(&app, &headers).await?);
    let permit = app
        .password_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| StatusCode::TOO_MANY_REQUESTS)?;
    let hash = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        store::password_hash(&input.password)
    })
    .await
    .map_err(internal)?
    .map_err(input_or_internal)?;
    admin_store(&app, &headers)
        .await?
        .create_user(&input.email, &hash, false)
        .await
        .map_err(input_or_internal)?;
    Ok(StatusCode::CREATED)
}

async fn disable_user(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    admin_store(&app, &headers)
        .await?
        .disable(id)
        .await
        .map_err(internal)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn models(State(app): State<Arc<App>>, headers: HeaderMap) -> ApiResult<Json<Value>> {
    if let Some(raw) = credential(&headers) {
        app.store
            .lock()
            .await
            .authenticate(raw, true)
            .await
            .map_err(internal)?
            .ok_or(StatusCode::UNAUTHORIZED)?;
    } else {
        user(&app, &headers).await?;
    }
    Ok(Json(
        json!({"object":"list","data":app.models.iter().map(|id| json!({"id":id,"object":"model"})).collect::<Vec<_>>()}),
    ))
}

async fn inference(State(app): State<Arc<App>>, req: Request) -> ApiResult<Response> {
    let start = Instant::now();
    let mut policy = "legacy";
    let bearer = req
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "));
    let api_key = req.headers().get("api-key").and_then(|v| v.to_str().ok());
    if bearer.zip(api_key).is_some_and(|(a, b)| a != b) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let mut managed = false;
    let key = if let Some(raw) = credential(req.headers()) {
        if raw.starts_with("ai_") {
            let (_, restricted) = app
                .store
                .lock()
                .await
                .authenticate_key(raw)
                .await
                .map_err(internal)?
                .ok_or(StatusCode::UNAUTHORIZED)?;
            managed = true;
            policy = if restricted { "restricted" } else { "general" };
            if restricted {
                app.restricted_gateway_key
                    .as_ref()
                    .ok_or(StatusCode::SERVICE_UNAVAILABLE)?
                    .clone()
            } else {
                app.gateway_key.clone()
            }
        } else {
            raw.to_owned()
        }
    } else {
        user(&app, req.headers()).await?;
        managed = true;
        policy = "general";
        app.gateway_key.clone()
    };
    let path = req.uri().path().to_owned();
    if let Some(deployment) = path
        .strip_prefix("/openai/deployments/")
        .and_then(|rest| rest.strip_suffix("/chat/completions"))
        && (deployment.is_empty()
            || matches!(deployment, "." | "..")
            || !deployment
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.')))
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let target = req
        .uri()
        .path_and_query()
        .ok_or(StatusCode::BAD_REQUEST)?
        .as_str()
        .to_owned();
    let body = to_bytes(req.into_body(), 512 * 1024)
        .await
        .map_err(|_| StatusCode::PAYLOAD_TOO_LARGE)?;
    let parsed = serde_json::from_slice::<Value>(&body);
    if managed && path != "/v1/decide" && parsed.is_err() {
        return Err(StatusCode::BAD_REQUEST);
    }
    let request = parsed.unwrap_or(Value::Null);
    if managed && path != "/v1/decide" {
        let deployment = path
            .strip_prefix("/openai/deployments/")
            .and_then(|rest| rest.strip_suffix("/chat/completions"));
        let body_model = request.get("model").and_then(Value::as_str);
        let selected = deployment.or(body_model).ok_or(StatusCode::BAD_REQUEST)?;
        if !app.models.iter().any(|model| model == selected)
            || deployment
                .zip(body_model)
                .is_some_and(|(deployment, model)| deployment != model)
        {
            return Err(StatusCode::BAD_REQUEST);
        }
    }
    let selected = path
        .strip_prefix("/openai/deployments/")
        .and_then(|rest| rest.strip_suffix("/chat/completions"))
        .or_else(|| request.get("model").and_then(Value::as_str))
        .unwrap_or("other");
    let model = if path == "/v1/decide" {
        "classifier"
    } else if app.models.iter().any(|model| model == selected) {
        selected
    } else {
        "other"
    };
    let operation = match path.as_str() {
        "/v1/chat/completions" => "chat",
        "/v1/responses" => "responses",
        "/v1/decide" => "classifier",
        _ => "deployment",
    };
    let capture = app
        .metrics
        .capture(&request, model, operation, policy, start);
    let request_id = capture.id().to_owned();
    let upstream = match app
        .client
        .post(format!("{}{target}", app.gateway))
        .bearer_auth(key)
        .header("content-type", "application/json")
        .body(body)
        .send()
        .await
    {
        Ok(response) => response,
        Err(_) => {
            capture.failed();
            return Err(StatusCode::BAD_GATEWAY);
        }
    };
    let status = upstream.status();
    let mut headers = HeaderMap::new();
    for name in ["content-type", "retry-after"] {
        if let Some(value) = upstream.headers().get(name) {
            headers.insert(name, value.clone());
        }
    }
    let stream = upstream
        .headers()
        .get("content-type")
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.starts_with("text/event-stream"));
    headers.insert(
        "x-request-id",
        HeaderValue::from_str(&request_id).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?,
    );
    Ok((
        status,
        headers,
        capture.response(
            status.as_u16(),
            stream,
            Body::from_stream(upstream.bytes_stream()),
        ),
    )
        .into_response())
}
