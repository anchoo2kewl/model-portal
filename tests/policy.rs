use axum::{
    Router,
    body::{Body, to_bytes},
    http::{HeaderMap, Request, StatusCode},
    routing::post,
};
use model_portal::{
    App, router,
    store::{Store, digest, now, password_hash, token},
};
use serde_json::{Value, json};
use tower::ServiceExt;

async fn send(
    app: std::sync::Arc<App>,
    method: &str,
    path: &str,
    body: Value,
    bearer: Option<&str>,
    cookie: Option<&str>,
) -> (StatusCode, Value) {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header("content-type", "application/json")
        .header("origin", "https://portal.example");
    if let Some(key) = bearer {
        request = request.header("authorization", format!("Bearer {key}"));
    }
    if let Some(cookie) = cookie {
        request = request.header("cookie", cookie);
    }
    let response = router(app)
        .oneshot(request.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let raw = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    (status, serde_json::from_slice(&raw).unwrap_or(Value::Null))
}

#[tokio::test]
async fn application_policy_is_stored_and_cannot_be_overridden_by_request() {
    let general = token();
    let restricted = token();
    let expected_general = general.clone();
    let expected_restricted = restricted.clone();
    let upstream = Router::new().route(
        "/v1/chat/completions",
        post(move |headers: HeaderMap| {
            let a = expected_general.clone();
            let b = expected_restricted.clone();
            async move {
                let authorization = headers["authorization"].to_str().unwrap();
                let policy = if authorization == format!("Bearer {b}") {
                    "restricted"
                } else {
                    assert!(
                        authorization == format!("Bearer {a}"),
                        "unexpected upstream credential"
                    );
                    "general"
                };
                axum::Json(json!({"policy":policy}))
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, upstream).await.unwrap();
    });
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("policy.db");
    let path = path.to_str().unwrap();
    let store = Store::open(path).await.unwrap();
    store
        .create_user(
            "member@example.com",
            &password_hash("synthetic-password-for-tests").unwrap(),
            false,
        )
        .await
        .unwrap();
    let id = store.users().await.unwrap()[0].id;
    let session = store.session(id).await.unwrap();
    let cookie = format!("__Host-ai_session={session}");
    let restricted_user_key = store
        .create_key_with_policy(id, "product", true)
        .await
        .unwrap();
    let general_user_key = store.create_key(id, "regular").await.unwrap();
    store
        .create_user(
            "other@example.com",
            &password_hash("synthetic-second-password").unwrap(),
            false,
        )
        .await
        .unwrap();
    let other_id = store
        .users()
        .await
        .unwrap()
        .into_iter()
        .find(|user| user.email == "other@example.com")
        .unwrap()
        .id;
    let other_cookie = format!(
        "__Host-ai_session={}",
        store.session(other_id).await.unwrap()
    );

    let mut app = App::new(
        store,
        general,
        "https://portal.example".into(),
        format!("http://{address}"),
        vec!["model-a".into()],
    )
    .unwrap();
    App::configure_restricted(&mut app, restricted, "Product only".into()).unwrap();
    let body = json!({"model":"model-a","messages":[{"role":"user","content":"synthetic"}],"policy":"general","restricted":false});
    for (key, expected) in [
        (&restricted_user_key, "restricted"),
        (&general_user_key, "general"),
    ] {
        let (status, reply) = send(
            app.clone(),
            "POST",
            "/v1/chat/completions",
            body.clone(),
            Some(key),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(reply["policy"], expected);
    }
    let (status, configured) = send(
        app.clone(),
        "GET",
        "/portal/policy",
        Value::Null,
        None,
        Some(&cookie),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(configured["restricted_available"], true);
    let (status, created) = send(
        app.clone(),
        "POST",
        "/portal/keys",
        json!({"name":"created via api","restricted":true}),
        None,
        Some(&cookie),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(created["restricted"], true);
    let resource = format!("/portal/keys/{}", digest(&restricted_user_key));
    assert_eq!(
        send(
            app.clone(),
            "PUT",
            &resource,
            json!({"restricted":false}),
            None,
            Some(&other_cookie),
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    let (_, reply) = send(
        app.clone(),
        "POST",
        "/v1/chat/completions",
        body.clone(),
        Some(&restricted_user_key),
        None,
    )
    .await;
    assert_eq!(
        reply["policy"], "restricted",
        "another issuer cannot change the policy"
    );

    assert_eq!(
        send(
            app.clone(),
            "PUT",
            &resource,
            json!({"restricted":false}),
            Some(&restricted_user_key),
            None
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        send(
            app.clone(),
            "PUT",
            &resource,
            json!({"restricted":false}),
            None,
            Some(&cookie)
        )
        .await
        .0,
        StatusCode::NO_CONTENT
    );
    let (_, reply) = send(
        app.clone(),
        "POST",
        "/v1/chat/completions",
        body,
        Some(&restricted_user_key),
        None,
    )
    .await;
    assert_eq!(reply["policy"], "general");
    drop(app);
    let store = Store::open(path).await.unwrap();
    assert!(
        !store
            .authenticate_key(&restricted_user_key)
            .await
            .unwrap()
            .unwrap()
            .1
    );
    server.abort();
}

#[tokio::test]
async fn legacy_keys_migrate_to_general_without_rotation() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("legacy.db");
    let path = path.to_str().unwrap();
    let database = turso::Builder::new_local(path).build().await.unwrap();
    let connection = database.connect().unwrap();
    connection.execute("CREATE TABLE users(id INTEGER PRIMARY KEY,email TEXT UNIQUE,password TEXT,admin INTEGER,disabled INTEGER)",()).await.unwrap();
    connection
        .execute(
            "INSERT INTO users VALUES(1,'member@example.com','unused-test-hash',0,0)",
            (),
        )
        .await
        .unwrap();
    connection.execute("CREATE TABLE api_keys(hash TEXT PRIMARY KEY,user_id INTEGER,name TEXT,prefix TEXT,created INTEGER,expires INTEGER)",()).await.unwrap();
    let key = "ai_legacy_synthetic_fixture_only";
    connection
        .execute(
            "INSERT INTO api_keys VALUES(?1,1,'legacy','ai_legacy',?2,?3)",
            turso::params![digest(key), now(), now() + 3600],
        )
        .await
        .unwrap();
    drop(connection);
    drop(database);
    let store = Store::open(path).await.unwrap();
    assert!(!store.authenticate_key(key).await.unwrap().unwrap().1);
    store.set_key_policy(1, &digest(key), true).await.unwrap();
    drop(store);
    let store = Store::open(path).await.unwrap();
    assert!(store.authenticate_key(key).await.unwrap().unwrap().1);
}

#[tokio::test]
async fn restricted_key_never_falls_back_to_general_backend() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("closed.db");
    let store = Store::open(path.to_str().unwrap()).await.unwrap();
    store
        .create_user(
            "issuer@example.com",
            &password_hash("synthetic-password-for-tests").unwrap(),
            false,
        )
        .await
        .unwrap();
    let id = store.users().await.unwrap()[0].id;
    let raw = store
        .create_key_with_policy(id, "restricted", true)
        .await
        .unwrap();
    let app = App::new(
        store,
        token(),
        "https://portal.example".into(),
        "http://127.0.0.1:9".into(),
        vec!["model-a".into()],
    )
    .unwrap();
    let (status, _) = send(
        app,
        "POST",
        "/v1/chat/completions",
        json!({"model":"model-a","messages":[{"role":"user","content":"synthetic"}]}),
        Some(&raw),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn restricted_configuration_and_issuance_require_valid_setup() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("setup.db");
    let store = Store::open(path.to_str().unwrap()).await.unwrap();
    store
        .create_user(
            "issuer@example.com",
            &password_hash("synthetic-password-for-tests").unwrap(),
            false,
        )
        .await
        .unwrap();
    let id = store.users().await.unwrap()[0].id;
    let cookie = format!("__Host-ai_session={}", store.session(id).await.unwrap());
    let general = token();
    let mut app = App::new(
        store,
        general.clone(),
        "https://portal.example".into(),
        "http://127.0.0.1:9".into(),
        vec!["model-a".into()],
    )
    .unwrap();
    for (key, label) in [
        ("short".into(), "Restricted".into()),
        (general, "Restricted".into()),
        (token(), "   ".into()),
    ] {
        assert!(App::configure_restricted(&mut app, key, label).is_err());
    }
    let (status, policy) = send(
        app.clone(),
        "GET",
        "/portal/policy",
        Value::Null,
        None,
        Some(&cookie),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(policy["restricted_available"], false);
    for (method, path, body) in [
        (
            "POST",
            "/portal/keys",
            json!({"name":"restricted","restricted":true}),
        ),
        ("PUT", "/portal/keys/missing", json!({"restricted":true})),
    ] {
        assert_eq!(
            send(app.clone(), method, path, body, None, Some(&cookie))
                .await
                .0,
            StatusCode::BAD_REQUEST
        );
    }
}
