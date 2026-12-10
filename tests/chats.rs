use std::sync::Arc;

use axum::{
    body::{Body, to_bytes},
    http::{Request, StatusCode},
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
    for email in ["alice@example.com", "bob@example.com"] {
        store
            .create_user(email, &password_hash(PASSWORD).unwrap(), false)
            .await
            .unwrap();
    }
    App::new(
        store,
        token(),
        ORIGIN.into(),
        "http://127.0.0.1:1".into(),
        vec!["model-a".into(), "model-b".into()],
    )
    .unwrap()
}

async fn call(
    app: &Arc<App>,
    method: &str,
    path: &str,
    body: Value,
    cookie: Option<&str>,
    origin: Option<&str>,
) -> (StatusCode, Value) {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header("content-type", "application/json");
    if let Some(cookie) = cookie {
        request = request.header("cookie", cookie);
    }
    if let Some(origin) = origin {
        request = request.header("origin", origin);
    }
    let response = router(app.clone())
        .oneshot(request.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn login(app: &Arc<App>, email: &str) -> String {
    let response = router(app.clone())
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/portal/login")
                .header("content-type", "application/json")
                .header("origin", ORIGIN)
                .body(Body::from(
                    json!({"email":email,"password":PASSWORD}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let cookie = response.headers()["set-cookie"].to_str().unwrap();
    cookie.split(';').next().unwrap().to_owned()
}

fn exchange(prompt: &str) -> Value {
    json!({"model":"model-a","prompt":prompt,"answer":"synthetic answer"})
}

#[tokio::test]
async fn chats_are_saved_listed_continued_renamed_and_deleted() {
    let app = app().await;
    let alice = login(&app, "alice@example.com").await;
    let long = format!("  Synthetic   question {}", "é".repeat(100));
    let (status, created) = call(
        &app,
        "POST",
        "/portal/chats",
        exchange(&long),
        Some(&alice),
        Some(ORIGIN),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let id = created["id"].as_str().unwrap().to_owned();
    let title = created["title"].as_str().unwrap();
    assert!(title.starts_with("Synthetic question éé") && title.ends_with('…'));
    assert_eq!(title.chars().count(), 61);

    let path = format!("/portal/chats/{id}");
    let next = json!({"model":"model-b","prompt":"second","answer":"second answer"});
    assert_eq!(
        call(&app, "POST", &path, next, Some(&alice), Some(ORIGIN))
            .await
            .0,
        StatusCode::OK
    );
    let (status, chat) = call(&app, "GET", &path, json!({}), Some(&alice), None).await;
    assert_eq!(status, StatusCode::OK);
    let messages = chat["messages"].as_array().unwrap();
    let roles: Vec<_> = messages
        .iter()
        .map(|m| m["role"].as_str().unwrap())
        .collect();
    assert_eq!(roles, ["user", "assistant", "user", "assistant"]);
    assert_eq!(messages[0]["content"], long.as_str());
    assert_eq!(messages[3]["model"], "model-b");

    let rename = json!({"title":"  Renamed chat  "});
    assert_eq!(
        call(&app, "PUT", &path, rename, Some(&alice), Some(ORIGIN))
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    let (_, list) = call(&app, "GET", "/portal/chats", json!({}), Some(&alice), None).await;
    assert_eq!(list[0]["title"], "Renamed chat");
    assert!(list[0].get("messages").is_none());

    assert_eq!(
        call(&app, "DELETE", &path, json!({}), Some(&alice), Some(ORIGIN))
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        call(&app, "GET", &path, json!({}), Some(&alice), None)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    let (_, list) = call(&app, "GET", "/portal/chats", json!({}), Some(&alice), None).await;
    assert_eq!(list, json!([]));
}

#[tokio::test]
async fn users_cannot_reach_other_users_chats() {
    let app = app().await;
    let alice = login(&app, "alice@example.com").await;
    let bob = login(&app, "bob@example.com").await;
    let (_, created) = call(
        &app,
        "POST",
        "/portal/chats",
        exchange("private to alice"),
        Some(&alice),
        Some(ORIGIN),
    )
    .await;
    let path = format!("/portal/chats/{}", created["id"].as_str().unwrap());
    let (_, list) = call(&app, "GET", "/portal/chats", json!({}), Some(&bob), None).await;
    assert_eq!(list, json!([]));
    for target in [
        path.clone(),
        "/portal/chats/1".into(),
        format!("/portal/chats/{}", token()),
    ] {
        for (method, body) in [
            ("GET", json!({})),
            ("POST", exchange("intrusion")),
            ("PUT", json!({"title":"taken"})),
            ("DELETE", json!({})),
        ] {
            let status = call(&app, method, &target, body, Some(&bob), Some(ORIGIN))
                .await
                .0;
            assert_eq!(status, StatusCode::NOT_FOUND, "{method} {target}");
        }
    }
    let (status, chat) = call(&app, "GET", &path, json!({}), Some(&alice), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(chat["title"], "private to alice");
    assert_eq!(chat["messages"].as_array().unwrap().len(), 2);
}

#[tokio::test]
async fn chat_routes_require_session_origin_and_enabled_account() {
    let app = app().await;
    let alice = login(&app, "alice@example.com").await;
    let (_, created) = call(
        &app,
        "POST",
        "/portal/chats",
        exchange("synthetic"),
        Some(&alice),
        Some(ORIGIN),
    )
    .await;
    let path = format!("/portal/chats/{}", created["id"].as_str().unwrap());
    for (method, target) in [("GET", "/portal/chats"), ("GET", path.as_str())] {
        assert_eq!(
            call(&app, method, target, json!({}), None, None).await.0,
            StatusCode::UNAUTHORIZED
        );
    }
    for (method, target) in [
        ("POST", "/portal/chats"),
        ("POST", path.as_str()),
        ("DELETE", path.as_str()),
    ] {
        for origin in [None, Some("https://evil.example")] {
            assert_eq!(
                call(&app, method, target, exchange("csrf"), Some(&alice), origin)
                    .await
                    .0,
                StatusCode::FORBIDDEN
            );
        }
    }
    app.store.lock().await.disable(1).await.unwrap();
    for (method, target) in [("GET", "/portal/chats"), ("GET", path.as_str())] {
        assert_eq!(
            call(&app, method, target, json!({}), Some(&alice), None)
                .await
                .0,
            StatusCode::UNAUTHORIZED
        );
    }
}

#[tokio::test]
async fn chat_input_limits() {
    let app = app().await;
    let alice = login(&app, "alice@example.com").await;
    let post = |body: Value| {
        let (app, alice) = (app.clone(), alice.clone());
        async move {
            call(
                &app,
                "POST",
                "/portal/chats",
                body,
                Some(&alice),
                Some(ORIGIN),
            )
            .await
            .0
        }
    };
    for body in [
        json!({"model":"unknown","prompt":"a","answer":"b"}),
        json!({"model":"model-a","prompt":"  ","answer":"b"}),
        json!({"model":"model-a","prompt":"a","answer":""}),
        json!({"model":"model-a","prompt":"x".repeat(128 * 1024 + 1),"answer":"b"}),
        json!({"model":"model-a","prompt":"a","answer":"b","role":"system"}),
    ] {
        assert!(post(body).await.is_client_error());
    }
    let (_, created) = call(
        &app,
        "POST",
        "/portal/chats",
        exchange("synthetic"),
        Some(&alice),
        Some(ORIGIN),
    )
    .await;
    let path = format!("/portal/chats/{}", created["id"].as_str().unwrap());
    for title in ["", "   ", &"t".repeat(81)] {
        let status = call(
            &app,
            "PUT",
            &path,
            json!({"title":title}),
            Some(&alice),
            Some(ORIGIN),
        )
        .await
        .0;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
    for _ in 1..100 {
        assert_eq!(
            call(
                &app,
                "POST",
                &path,
                exchange("more"),
                Some(&alice),
                Some(ORIGIN)
            )
            .await
            .0,
            StatusCode::OK
        );
    }
    assert_eq!(
        call(
            &app,
            "POST",
            &path,
            exchange("full"),
            Some(&alice),
            Some(ORIGIN)
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    let (_, chat) = call(&app, "GET", &path, json!({}), Some(&alice), None).await;
    assert_eq!(chat["messages"].as_array().unwrap().len(), 200);
    for _ in 1..200 {
        assert_eq!(post(exchange("fill")).await, StatusCode::OK);
    }
    assert_eq!(post(exchange("over")).await, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn chats_survive_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("portal.db");
    let path = path.to_str().unwrap();
    let store = Store::open(path).await.unwrap();
    store
        .create_user(
            "alice@example.com",
            &password_hash(PASSWORD).unwrap(),
            false,
        )
        .await
        .unwrap();
    let saved = store
        .save_exchange(1, None, "model-a", "kept", "answer")
        .await
        .unwrap()
        .unwrap();
    drop(store);
    let store = Store::open(path).await.unwrap();
    let chat = store
        .chat(1, saved["id"].as_str().unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(chat["messages"][0]["content"], "kept");
    assert!(
        store
            .chat(2, saved["id"].as_str().unwrap())
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn search_finds_only_the_users_own_chats() {
    let app = app().await;
    let alice = login(&app, "alice@example.com").await;
    let bob = login(&app, "bob@example.com").await;
    let save = |cookie: String, prompt: &'static str| {
        let app = app.clone();
        async move {
            let (status, body) = call(
                &app,
                "POST",
                "/portal/chats",
                exchange(prompt),
                Some(&cookie),
                Some(ORIGIN),
            )
            .await;
            assert_eq!(status, StatusCode::OK);
            body["id"].as_str().unwrap().to_owned()
        }
    };
    let bob_chat = save(bob.clone(), "bob secret zebracorn plan").await;
    let alice_chat = save(alice.clone(), "Alice notes").await;
    let next = json!({"model":"model-a","prompt":"later","answer":"the 100% Pelican_route answer"});
    let path = format!("/portal/chats/{alice_chat}");
    assert_eq!(
        call(&app, "POST", &path, next, Some(&alice), Some(ORIGIN))
            .await
            .0,
        StatusCode::OK
    );
    let search = |cookie: String, query: &'static str| {
        let app = app.clone();
        async move {
            let path = format!("/portal/chats?q={query}");
            call(&app, "GET", &path, json!({}), Some(&cookie), None).await
        }
    };
    assert_eq!(search(alice.clone(), "zebracorn").await.1, json!([]));
    assert_eq!(search(alice.clone(), "bob%20secret").await.1, json!([]));
    let (status, found) = search(bob.clone(), "ZEBRACORN").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(found[0]["id"], bob_chat.as_str());
    let (_, found) = search(alice.clone(), "pelican_").await;
    assert_eq!(found.as_array().unwrap().len(), 1);
    assert_eq!(found[0]["id"], alice_chat.as_str());
    assert_eq!(found[0]["snippet"], "the 100% Pelican_route answer");
    let (_, found) = search(alice.clone(), "alice").await;
    assert_eq!(found[0]["snippet"], "Alice notes");
    for query in ["100%25", "100%25%20P"] {
        assert_eq!(
            search(alice.clone(), query)
                .await
                .1
                .as_array()
                .unwrap()
                .len(),
            1
        );
    }
    for query in ["1_0", "Ali%25notes", "x%25y"] {
        assert_eq!(search(alice.clone(), query).await.1, json!([]), "{query}");
    }
    assert_eq!(
        search(alice.clone(), "%20").await.0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        call(&app, "GET", "/portal/chats?q=x", json!({}), None, None)
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
}
