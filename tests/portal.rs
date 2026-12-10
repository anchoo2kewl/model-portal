use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode},
    response::IntoResponse,
    routing::post,
};
use model_portal::{
    App, router,
    store::{Store, password_hash, token},
};
use serde_json::{Value, json};
use tower::ServiceExt;

const ORIGIN: &str = "https://portal.example";
const PASSWORD: &str = "synthetic-password-for-tests";

async fn app() -> Arc<App> {
    let store = Store::open(":memory:").await.unwrap();
    store
        .create_user("admin@example.com", &password_hash(PASSWORD).unwrap(), true)
        .await
        .unwrap();
    let mut app = App::new(
        store,
        token(),
        ORIGIN.into(),
        "http://127.0.0.1:1".into(),
        vec!["model-a".into(), "model-b".into()],
    )
    .unwrap();
    App::configure_metrics(&mut app, ":memory:").await.unwrap();
    app
}

async fn call(
    app: Arc<App>,
    method: &str,
    path: &str,
    body: Value,
    cookie: Option<&str>,
    bearer: Option<&str>,
    origin: Option<&str>,
) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header("content-type", "application/json");
    if let Some(cookie) = cookie {
        request = request.header("cookie", cookie);
    }
    if let Some(key) = bearer {
        request = request.header("authorization", format!("Bearer {key}"));
    }
    if let Some(origin) = origin {
        request = request.header("origin", origin);
    }
    let response = router(app)
        .oneshot(request.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    (
        status,
        headers,
        to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
}

async fn login(app: Arc<App>, email: &str) -> String {
    let (status, headers, _) = call(
        app,
        "POST",
        "/portal/login",
        json!({"email":email,"password":PASSWORD}),
        None,
        None,
        Some(ORIGIN),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let cookie = headers["set-cookie"].to_str().unwrap();
    for flag in ["Secure", "HttpOnly", "SameSite=Strict", "Path=/"] {
        assert!(cookie.contains(flag));
    }
    cookie.split(';').next().unwrap().to_owned()
}

#[tokio::test]
async fn account_and_key_boundaries() {
    let app = app().await;
    for path in ["/signup", "/register", "/portal/signup"] {
        assert_eq!(
            call(
                app.clone(),
                "POST",
                path,
                json!({}),
                None,
                None,
                Some(ORIGIN)
            )
            .await
            .0,
            StatusCode::NOT_FOUND
        );
    }
    assert_eq!(
        call(
            app.clone(),
            "POST",
            "/portal/users",
            json!({"email":"synthetic@example.com","password":PASSWORD}),
            None,
            None,
            Some(ORIGIN)
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call(
            app.clone(),
            "POST",
            "/portal/login",
            json!({"email":"admin@example.com","password":PASSWORD}),
            None,
            None,
            Some("https://attacker.example")
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    let admin = login(app.clone(), "admin@example.com").await;
    let (_, headers, bytes) = call(
        app.clone(),
        "GET",
        "/portal/me",
        json!({}),
        Some(&admin),
        None,
        None,
    )
    .await;
    assert_eq!(headers["cache-control"], "no-store");
    assert!(headers.contains_key("content-security-policy"));
    assert!(!String::from_utf8_lossy(&bytes).contains(PASSWORD));
    for email in ["alice@example.com", "bob@example.com"] {
        assert_eq!(
            call(
                app.clone(),
                "POST",
                "/portal/users",
                json!({"email":email,"password":PASSWORD}),
                Some(&admin),
                None,
                Some(ORIGIN)
            )
            .await
            .0,
            StatusCode::CREATED
        );
    }
    let alice = login(app.clone(), "alice@example.com").await;
    let bob = login(app.clone(), "bob@example.com").await;
    assert_eq!(
        call(
            app.clone(),
            "GET",
            "/portal/users",
            json!({}),
            Some(&alice),
            None,
            None
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(
            app.clone(),
            "POST",
            "/portal/keys",
            json!({"name":"test"}),
            Some(&alice),
            None,
            None
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    let (status, _, bytes) = call(
        app.clone(),
        "POST",
        "/portal/keys",
        json!({"name":"test"}),
        Some(&alice),
        None,
        Some(ORIGIN),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let key: Value = serde_json::from_slice(&bytes).unwrap();
    let key = key["key"].as_str().unwrap();
    let (status, _, bytes) = call(
        app.clone(),
        "GET",
        "/portal/keys",
        json!({}),
        Some(&alice),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(!String::from_utf8_lossy(&bytes).contains(key));
    let keys: Value = serde_json::from_slice(&bytes).unwrap();
    let id = keys[0]["id"].as_str().unwrap();
    assert_eq!(
        call(
            app.clone(),
            "GET",
            "/portal/keys",
            json!({}),
            None,
            Some(key),
            None
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    call(
        app.clone(),
        "DELETE",
        &format!("/portal/keys/{id}"),
        json!({}),
        Some(&bob),
        None,
        Some(ORIGIN),
    )
    .await;
    assert_eq!(
        call(
            app.clone(),
            "GET",
            "/v1/models",
            json!({}),
            None,
            Some(key),
            None
        )
        .await
        .0,
        StatusCode::OK
    );
    call(
        app.clone(),
        "DELETE",
        &format!("/portal/keys/{id}"),
        json!({}),
        Some(&alice),
        None,
        Some(ORIGIN),
    )
    .await;
    assert_eq!(
        call(
            app.clone(),
            "GET",
            "/v1/models",
            json!({}),
            None,
            Some(key),
            None
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    let bob_id = app
        .store
        .lock()
        .await
        .users()
        .await
        .unwrap()
        .into_iter()
        .find(|u| u.email == "bob@example.com")
        .unwrap()
        .id;
    let bob_key = app
        .store
        .lock()
        .await
        .create_key(bob_id, "before-disable")
        .await
        .unwrap();
    call(
        app.clone(),
        "DELETE",
        &format!("/portal/users/{bob_id}"),
        json!({}),
        Some(&admin),
        None,
        Some(ORIGIN),
    )
    .await;
    assert_eq!(
        call(
            app.clone(),
            "GET",
            "/portal/me",
            json!({}),
            Some(&bob),
            None,
            None
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call(
            app.clone(),
            "GET",
            "/v1/models",
            json!({}),
            None,
            Some(&bob_key),
            None
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    call(
        app.clone(),
        "POST",
        "/portal/logout",
        json!({}),
        Some(&alice),
        None,
        Some(ORIGIN),
    )
    .await;
    assert_eq!(
        call(
            app,
            "GET",
            "/portal/me",
            json!({}),
            Some(&alice),
            None,
            None
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn same_key_survives_model_changes_and_restart() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("test.db");
    let path = file.to_str().unwrap();
    let store = Store::open(path).await.unwrap();
    store
        .create_user(
            "member@example.com",
            &password_hash(PASSWORD).unwrap(),
            false,
        )
        .await
        .unwrap();
    let id = store.users().await.unwrap()[0].id;
    let key = store.create_key(id, "stable-key").await.unwrap();
    let cookie = store.session(id).await.unwrap();
    drop(store);
    let store = Store::open(path).await.unwrap();
    assert!(store.authenticate(&key, true).await.unwrap().is_some());
    assert!(store.authenticate(&cookie, false).await.unwrap().is_some());
    let app = App::new(
        store,
        token(),
        ORIGIN.into(),
        "http://127.0.0.1:1".into(),
        vec!["replacement-model".into()],
    )
    .unwrap();
    let (status, _, bytes) =
        call(app, "GET", "/v1/models", json!({}), None, Some(&key), None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(String::from_utf8_lossy(&bytes).contains("replacement-model"));
}

#[tokio::test]
async fn streaming_and_service_credential_boundaries() {
    let service_key = token();
    let expected_key = service_key.clone();
    let upstream = Router::new().route("/v1/chat/completions", post(move |headers: axum::http::HeaderMap, axum::Json(body): axum::Json<Value>| {
        let expected_key = expected_key.clone(); async move {
            assert_eq!(headers["authorization"],format!("Bearer {expected_key}"));
            assert!(!headers.contains_key("cookie")); assert!(!headers.contains_key("origin"));
            assert!(["model-a","model-b"].contains(&body["model"].as_str().unwrap()));
            ([("content-type","text/event-stream")], "data: {\"choices\":[{\"delta\":{\"content\":\"synthetic\"}}]}\n\ndata: [DONE]\n\n").into_response()
        }
    }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, upstream).await.unwrap();
    });
    let store = Store::open(":memory:").await.unwrap();
    store
        .create_user(
            "member@example.com",
            &password_hash(PASSWORD).unwrap(),
            false,
        )
        .await
        .unwrap();
    let id = store.users().await.unwrap()[0].id;
    let key = store.create_key(id, "same-key").await.unwrap();
    let app = App::new(
        store,
        service_key.clone(),
        ORIGIN.into(),
        format!("http://{address}"),
        vec!["model-a".into(), "model-b".into()],
    )
    .unwrap();
    for model in ["model-a", "model-b"] {
        let (status, headers, body) = call(
            app.clone(),
            "POST",
            "/v1/chat/completions",
            json!({"model":model,"messages":[{"role":"user","content":"synthetic"}],"stream":true}),
            None,
            Some(&key),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(headers["content-type"], "text/event-stream");
        uuid::Uuid::parse_str(headers["x-request-id"].to_str().unwrap()).unwrap();
        assert!(String::from_utf8_lossy(&body).contains("synthetic"));
    }
    assert_eq!(
        call(
            app.clone(),
            "POST",
            "/v1/chat/completions",
            json!({"model":"unknown"}),
            None,
            Some(&key),
            None
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    // Opaque service keys retain the upstream gateway's authentication and priority rules.
    assert_eq!(
        call(
            app.clone(),
            "POST",
            "/v1/chat/completions",
            json!({"model":"model-a"}),
            None,
            Some(&service_key),
            None
        )
        .await
        .0,
        StatusCode::OK
    );
    let oversized = json!({"model":"model-a","messages":"x".repeat(513*1024)});
    assert_eq!(
        call(
            app,
            "POST",
            "/v1/chat/completions",
            oversized,
            None,
            Some(&key),
            None
        )
        .await
        .0,
        StatusCode::PAYLOAD_TOO_LARGE
    );
    server.abort();
}

#[tokio::test]
async fn wrong_password_and_throttle() {
    let app = app().await;
    for _ in 0..20 {
        assert_eq!(
            call(
                app.clone(),
                "POST",
                "/portal/login",
                json!({"email":"unknown@example.com","password":PASSWORD}),
                None,
                None,
                Some(ORIGIN)
            )
            .await
            .0,
            StatusCode::UNAUTHORIZED
        );
    }
    assert_eq!(
        call(
            app,
            "POST",
            "/portal/login",
            json!({"email":"admin@example.com","password":PASSWORD}),
            None,
            None,
            Some(ORIGIN)
        )
        .await
        .0,
        StatusCode::TOO_MANY_REQUESTS
    );
}

#[tokio::test]
#[ignore = "manual release latency measurement; not a CI timing assertion"]
async fn latency_sample() {
    let app = app().await;
    let cookie = login(app.clone(), "admin@example.com").await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, router(app)).await.unwrap();
    });
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    for path in ["/", "/portal/me", "/portal/keys"] {
        let mut samples = Vec::new();
        for _ in 0..1000 {
            let start = Instant::now();
            let response = client
                .get(format!("http://{address}{path}"))
                .header("cookie", &cookie)
                .send()
                .await
                .unwrap();
            let status = response.status();
            let _ = response.bytes().await.unwrap();
            assert_eq!(status, StatusCode::OK);
            samples.push(start.elapsed());
        }
        samples.sort();
        println!(
            "{path}: n=1000 p50={:?} p95={:?} p99={:?}",
            samples[500], samples[950], samples[990]
        );
        assert!(samples[950] < Duration::from_secs(1));
    }
    server.abort();
}

#[tokio::test]
async fn response_bodies_keep_capacity_until_drop() {
    let app = app().await;
    let mut held = Vec::new();
    for _ in 0..64 {
        let response = router(app.clone())
            .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        held.push(response);
    }
    assert_eq!(
        call(app.clone(), "GET", "/", json!({}), None, None, None)
            .await
            .0,
        StatusCode::TOO_MANY_REQUESTS
    );
    held.pop();
    assert_eq!(
        call(app.clone(), "GET", "/", json!({}), None, None, None)
            .await
            .0,
        StatusCode::OK
    );
    drop(held);
    assert_eq!(
        call(app, "GET", "/", json!({}), None, None, None).await.0,
        StatusCode::OK
    );
}

#[tokio::test]
async fn azure_deployment_is_allowlisted_and_query_is_preserved() {
    let upstream = Router::new().route(
        "/openai/deployments/{deployment}/chat/completions",
        post(|uri: axum::http::Uri| async move {
            assert_eq!(uri.path(), "/openai/deployments/model-a/chat/completions");
            assert_eq!(uri.query(), Some("api-version=synthetic-version"));
            StatusCode::NO_CONTENT
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, upstream).await.unwrap();
    });
    let store = Store::open(":memory:").await.unwrap();
    store
        .create_user(
            "member@example.com",
            &password_hash(PASSWORD).unwrap(),
            false,
        )
        .await
        .unwrap();
    let id = store.users().await.unwrap()[0].id;
    let key = store.create_key(id, "azure").await.unwrap();
    let app = App::new(
        store,
        token(),
        ORIGIN.into(),
        format!("http://{address}"),
        vec!["model-a".into()],
    )
    .unwrap();
    assert_eq!(
        call(
            app.clone(),
            "POST",
            "/openai/deployments/unlisted/chat/completions?api-version=synthetic-version",
            json!({"model":"model-a"}),
            None,
            Some(&key),
            None
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    let request = Request::builder()
        .method("POST")
        .uri("/openai/deployments/model-a/chat/completions?api-version=synthetic-version")
        .header("api-key", &key)
        .body(Body::from("{}"))
        .unwrap();
    assert_eq!(
        router(app.clone()).oneshot(request).await.unwrap().status(),
        StatusCode::NO_CONTENT
    );
    let request = Request::builder()
        .method("POST")
        .uri("/v1/chat/completions")
        .header("authorization", format!("Bearer {key}"))
        .header("api-key", "conflicting-key")
        .body(Body::from("{}"))
        .unwrap();
    assert_eq!(
        router(app).oneshot(request).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
    server.abort();
}

#[tokio::test]
#[ignore = "manual synthetic inference test against an explicitly configured local gateway"]
async fn live_models() {
    let gateway = std::env::var("PORTAL_TEST_UPSTREAM").expect("set a loopback test gateway URL");
    let gateway_key = std::env::var("PORTAL_TEST_UPSTREAM_KEY")
        .expect("set the gateway test key through the environment");
    let models: Vec<String> = std::env::var("PORTAL_TEST_MODELS")
        .expect("set model IDs")
        .split(',')
        .map(str::to_owned)
        .collect();
    let store = Store::open(":memory:").await.unwrap();
    store
        .create_user(
            "synthetic@example.com",
            &password_hash(PASSWORD).unwrap(),
            false,
        )
        .await
        .unwrap();
    let id = store.users().await.unwrap()[0].id;
    let key = store.create_key(id, "synthetic-live-test").await.unwrap();
    let app = App::new(store, gateway_key, ORIGIN.into(), gateway, models.clone()).unwrap();
    for model in models {
        let (status,_,body)=call(app.clone(),"POST","/v1/chat/completions",json!({"model":model,"messages":[{"role":"user","content":"Reply with exactly READY."}],"temperature":0,"stream":false,"max_tokens":64}),None,Some(&key),None).await;
        assert_eq!(status, StatusCode::OK, "live model status");
        let data: Value = serde_json::from_slice(&body).unwrap();
        assert!(
            data["choices"][0]["message"]["content"]
                .as_str()
                .is_some_and(|text| text.contains("READY")),
            "live synthetic response"
        );
        println!("configured model answered the synthetic user-key request");
    }
    let payload: Value = serde_json::from_str(
        &std::env::var("PORTAL_TEST_CLASSIFIER_REQUEST")
            .expect("set the classifier's synthetic request JSON"),
    )
    .unwrap();
    let (status, _, body) = call(app, "POST", "/v1/decide", payload, None, Some(&key), None).await;
    assert_eq!(status, StatusCode::OK, "live classifier status");
    let data: Value = serde_json::from_slice(&body).unwrap();
    let answers = data["answers"].as_object().expect("classifier answers");
    assert!(!answers.is_empty());
    assert!(
        answers.values().all(|answer| answer["p"]
            .as_f64()
            .is_some_and(|p| (0.0..=1.0).contains(&p))),
        "bounded classifier probabilities"
    );
    println!("configured classifier answered the synthetic user-key request");
}

#[tokio::test]
async fn malformed_authorization_does_not_bypass_cookie_origin_check() {
    let app = app().await;
    let raw = app.store.lock().await.session(1).await.unwrap();
    let cookie = format!("__Host-ai_session={raw}");
    let request = Request::builder()
        .method("POST")
        .uri("/v1/chat/completions")
        .header("authorization", "Basic synthetic")
        .header("cookie", &cookie)
        .body(Body::from(r#"{"model":"model-a"}"#))
        .unwrap();
    assert_eq!(
        router(app.clone()).oneshot(request).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );
    let request = Request::builder()
        .uri("/portal/me")
        .header("cookie", "unrelated=synthetic")
        .header("cookie", cookie)
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        router(app.clone()).oneshot(request).await.unwrap().status(),
        StatusCode::OK
    );
    app.store.lock().await.disable(1).await.unwrap();
    assert!(
        app.store
            .lock()
            .await
            .authenticate(&raw, false)
            .await
            .unwrap()
            .unwrap()
            .admin
    );
    for i in 0..20 {
        app.store
            .lock()
            .await
            .create_key(1, &format!("key-{i}"))
            .await
            .unwrap();
    }
    assert!(
        app.store
            .lock()
            .await
            .create_key(1, "over-limit")
            .await
            .unwrap_err()
            .is::<model_portal::store::InvalidInput>()
    );
}

#[tokio::test]
async fn reject_unsafe_configuration() {
    for gateway in [
        "http://example.com",
        "https://127.0.0.1",
        "http://127.0.0.1/path",
        "http://127.0.0.1#fragment",
        "http://127.0.0.1?query=1",
        "http://user:secret@127.0.0.1",
    ] {
        assert!(
            App::new(
                Store::open(":memory:").await.unwrap(),
                token(),
                ORIGIN.into(),
                gateway.into(),
                vec!["model".into()]
            )
            .is_err()
        );
    }
    assert!(
        App::new(
            Store::open(":memory:").await.unwrap(),
            token(),
            "http://portal.example".into(),
            "http://127.0.0.1".into(),
            vec!["model".into()]
        )
        .is_err()
    );
    assert!(
        App::new(
            Store::open(":memory:").await.unwrap(),
            "short".into(),
            ORIGIN.into(),
            "http://127.0.0.1".into(),
            vec!["model".into()]
        )
        .is_err()
    );
    assert!(
        App::new(
            Store::open(":memory:").await.unwrap(),
            token(),
            ORIGIN.into(),
            "http://127.0.0.1".into(),
            vec![]
        )
        .is_err()
    );
}

struct PendingBody;
impl http_body::Body for PendingBody {
    type Data = axum::body::Bytes;
    type Error = std::convert::Infallible;
    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        std::task::Poll::Pending
    }
}

#[tokio::test]
async fn incomplete_body_times_out_and_releases_capacity() {
    let app = app().await;
    tokio::time::pause();
    let request = Request::builder()
        .method("POST")
        .uri("/portal/login")
        .header("origin", ORIGIN)
        .header("content-type", "application/json")
        .body(Body::new(PendingBody))
        .unwrap();
    assert_eq!(
        router(app.clone()).oneshot(request).await.unwrap().status(),
        StatusCode::REQUEST_TIMEOUT
    );
    assert_eq!(
        call(app, "GET", "/", json!({}), None, None, None).await.0,
        StatusCode::OK
    );
}

#[tokio::test]
async fn duplicate_email_is_a_client_error() {
    let app = app().await;
    let cookie = login(app.clone(), "admin@example.com").await;
    assert_eq!(
        call(
            app,
            "POST",
            "/portal/users",
            json!({"email":"ADMIN@example.com","password":PASSWORD}),
            Some(&cookie),
            None,
            Some(ORIGIN)
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn classifier_and_responses_preserve_their_contracts() {
    let upstream = Router::new()
        .route(
            "/v1/decide",
            post(|axum::Json(body): axum::Json<Value>| async move {
                assert_eq!(body, json!({"state":{"synthetic":true},"questions":{}}));
                axum::Json(json!({"answers":{"result":{"p":0.5}}}))
            }),
        )
        .route(
            "/v1/responses",
            post(|axum::Json(body): axum::Json<Value>| async move {
                assert_eq!(body["model"], "model-a");
                axum::Json(json!({"output_text":"synthetic"}))
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, upstream).await.unwrap();
    });
    let store = Store::open(":memory:").await.unwrap();
    store
        .create_user(
            "member@example.com",
            &password_hash(PASSWORD).unwrap(),
            false,
        )
        .await
        .unwrap();
    let id = store.users().await.unwrap()[0].id;
    let key = store.create_key(id, "test").await.unwrap();
    let app = App::new(
        store,
        token(),
        ORIGIN.into(),
        format!("http://{address}"),
        vec!["model-a".into()],
    )
    .unwrap();
    for (path, body) in [
        (
            "/v1/decide",
            json!({"state":{"synthetic":true},"questions":{}}),
        ),
        (
            "/v1/responses",
            json!({"model":"model-a","input":"synthetic"}),
        ),
    ] {
        assert_eq!(
            call(app.clone(), "POST", path, body, None, Some(&key), None)
                .await
                .0,
            StatusCode::OK
        );
    }
    for deployment in ["..", "%2e%2e", "%2f", "model%2fa"] {
        assert_eq!(
            call(
                app.clone(),
                "POST",
                &format!("/openai/deployments/{deployment}/chat/completions"),
                json!({}),
                None,
                Some("opaque-service-key"),
                None
            )
            .await
            .0,
            StatusCode::BAD_REQUEST
        );
    }
    server.abort();
}

#[tokio::test]
async fn landing_page_links_to_public_favicon() {
    let app = app().await;
    let (status, _, body) = call(app.clone(), "GET", "/", json!(null), None, None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        String::from_utf8(body)
            .unwrap()
            .contains("href=\"/favicon.svg\"")
    );
    let (status, headers, body) =
        call(app, "GET", "/favicon.svg", json!(null), None, None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["content-type"], "image/svg+xml");
    assert!(
        String::from_utf8(body)
            .unwrap()
            .contains("viewBox=\"0 0 48 48\"")
    );
}

#[path = "portal/metrics.rs"]
mod metrics;
