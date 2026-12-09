use axum::{
    body::{Body, to_bytes},
    http::{HeaderMap, Request, StatusCode},
};
use model_portal::{
    App, router,
    security::{Branding, MailFuture, ResetMailer},
    store::{self, Store},
};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};
use tower::ServiceExt;
use webauthn_authenticator_rs::{WebauthnAuthenticator, softpasskey::SoftPasskey};
use webauthn_rs::prelude::{CreationChallengeResponse, RequestChallengeResponse, Url};
const ORIGIN: &str = "https://portal.example";
const PASSWORD: &str = "synthetic-long-test-password";
#[derive(Default)]
struct Mailbox {
    messages: Mutex<Vec<(String, String)>>,
    arrived: tokio::sync::Notify,
}
impl ResetMailer for Mailbox {
    fn send<'a>(&'a self, email: &'a str, link: &'a str) -> MailFuture<'a> {
        Box::pin(async move {
            self.messages
                .lock()
                .unwrap()
                .push((email.into(), link.into()));
            self.arrived.notify_one();
            Ok(())
        })
    }
}
async fn app() -> (Arc<App>, Arc<Mailbox>) {
    let store = Store::open(":memory:").await.unwrap();
    store
        .create_user(
            "user@example.com",
            &store::password_hash(PASSWORD).unwrap(),
            false,
        )
        .await
        .unwrap();
    store
        .create_user(
            "other@example.com",
            &store::password_hash(PASSWORD).unwrap(),
            false,
        )
        .await
        .unwrap();
    let mut app = App::new(
        store,
        store::token(),
        ORIGIN.into(),
        "http://127.0.0.1:1".into(),
        vec!["model".into()],
    )
    .unwrap();
    let mailbox = Arc::new(Mailbox::default());
    App::configure_security(&mut app, Branding::default(), Some(mailbox.clone())).unwrap();
    (app, mailbox)
}
async fn call(
    app: &Arc<App>,
    method: &str,
    path: &str,
    body: Value,
    cookie: &str,
) -> (StatusCode, HeaderMap, Value) {
    let response = router(app.clone())
        .oneshot(
            Request::builder()
                .method(method)
                .uri(path)
                .header("origin", ORIGIN)
                .header("content-type", "application/json")
                .header("cookie", cookie)
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = to_bytes(response.into_body(), 1000000).await.unwrap();
    (
        status,
        headers,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}
fn cookie(headers: &HeaderMap, name: &str) -> String {
    headers
        .get_all("set-cookie")
        .iter()
        .filter_map(|h| h.to_str().ok())
        .find(|h| h.starts_with(&format!("{name}=")))
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .into()
}
async fn login(app: &Arc<App>, email: &str) -> (HeaderMap, Value) {
    let (s, h, b) = call(
        app,
        "POST",
        "/portal/login",
        json!({"email":email,"password":PASSWORD}),
        "",
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    (h, b)
}
async fn enroll(app: &Arc<App>, session: &str, auth: &mut SoftPasskey) -> String {
    let (s, _, b) = call(
        app,
        "POST",
        "/portal/passkeys/start",
        json!({"current_password":PASSWORD,"name":"Test authenticator"}),
        session,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let challenge: CreationChallengeResponse =
        serde_json::from_value(b["challenge"].clone()).unwrap();
    let credential = auth
        .do_registration(Url::parse(ORIGIN).unwrap(), challenge)
        .unwrap();
    let (s, h, _) = call(
        app,
        "POST",
        "/portal/passkeys/finish",
        json!({"ceremony":b["ceremony"],"credential":credential}),
        session,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    cookie(&h, "__Host-ai_session")
}
async fn assert_login(app: &Arc<App>, auth: &mut SoftPasskey) -> String {
    let (h, b) = login(app, "user@example.com").await;
    assert_eq!(b["mfa_required"], true);
    let challenge: RequestChallengeResponse =
        serde_json::from_value(b["challenge"].clone()).unwrap();
    let credential = auth
        .do_authentication(Url::parse(ORIGIN).unwrap(), challenge)
        .unwrap();
    let (s, h, _) = call(
        app,
        "POST",
        "/portal/passkeys/authenticate",
        json!({"ceremony":b["ceremony"],"credential":credential}),
        &cookie(&h, "__Host-portal_preauth"),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    cookie(&h, "__Host-ai_session")
}
#[tokio::test]
async fn password_then_real_software_passkey_blocks_preauth_and_replay() {
    // This authenticator produces real signatures but simulates device user verification.
    let (app, _) = app().await;
    let (h, _) = login(&app, "user@example.com").await;
    let old = cookie(&h, "__Host-ai_session");
    let api = app.store.lock().await.create_key(1, "test").await.unwrap();
    let mut auth = SoftPasskey::new(true);
    let current = enroll(&app, &old, &mut auth).await;
    assert_eq!(
        call(&app, "GET", "/portal/me", Value::Null, &old).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call(&app, "GET", "/portal/me", Value::Null, &current)
            .await
            .0,
        StatusCode::OK
    );
    assert!(
        app.store
            .lock()
            .await
            .authenticate_key(&api)
            .await
            .unwrap()
            .is_some()
    );
    let (h, b) = login(&app, "user@example.com").await;
    assert_eq!(b["mfa_required"], true);
    let pre = cookie(&h, "__Host-portal_preauth");
    for path in [
        "/portal/me",
        "/portal/keys",
        "/portal/security",
        "/v1/models",
    ] {
        assert_eq!(
            call(&app, "GET", path, Value::Null, &pre).await.0,
            StatusCode::UNAUTHORIZED
        );
    }
    assert_eq!(
        call(
            &app,
            "POST",
            "/portal/keys",
            json!({"name":"blocked"}),
            &pre
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    let credential = auth
        .do_authentication(
            Url::parse(ORIGIN).unwrap(),
            serde_json::from_value(b["challenge"].clone()).unwrap(),
        )
        .unwrap();
    let payload = json!({"ceremony":b["ceremony"],"credential":credential});
    let (s, h, _) = call(
        &app,
        "POST",
        "/portal/passkeys/authenticate",
        payload.clone(),
        &pre,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let full = cookie(&h, "__Host-ai_session");
    assert_eq!(
        call(&app, "GET", "/portal/me", Value::Null, &full).await.0,
        StatusCode::OK
    );
    assert_eq!(
        call(&app, "POST", "/portal/passkeys/authenticate", payload, &pre)
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    let (_, _, list) = call(&app, "GET", "/portal/security", Value::Null, &full).await;
    assert_eq!(
        call(
            &app,
            "POST",
            &format!(
                "/portal/passkeys/{}/remove",
                list["passkeys"][0]["id"].as_str().unwrap()
            ),
            json!({"current_password":PASSWORD}),
            &full
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
}
#[tokio::test]
async fn cross_user_binding_and_wrong_client_origin_fail_closed() {
    let (app, _) = app().await;
    let (h, _) = login(&app, "user@example.com").await;
    let mut auth = SoftPasskey::new(true);
    enroll(&app, &cookie(&h, "__Host-ai_session"), &mut auth).await;
    let (h, a) = login(&app, "user@example.com").await;
    let pre = cookie(&h, "__Host-portal_preauth");
    let (h2, _) = login(&app, "other@example.com").await;
    let other = cookie(&h2, "__Host-ai_session");
    let credential = auth
        .do_authentication(
            Url::parse(ORIGIN).unwrap(),
            serde_json::from_value(a["challenge"].clone()).unwrap(),
        )
        .unwrap();
    assert_eq!(
        call(
            &app,
            "POST",
            "/portal/passkeys/authenticate",
            json!({"ceremony":a["ceremony"],"credential":credential}),
            &other
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    let (h, a) = login(&app, "user@example.com").await;
    let pre2 = cookie(&h, "__Host-portal_preauth");
    let challenge: RequestChallengeResponse =
        serde_json::from_value(a["challenge"].clone()).unwrap();
    // A sibling origin can use the RP suffix but must fail the server's exact-origin check.
    let credential = auth
        .do_authentication(
            Url::parse("https://child.portal.example").unwrap(),
            challenge.clone(),
        )
        .unwrap();
    assert_eq!(
        call(
            &app,
            "POST",
            "/portal/passkeys/authenticate",
            json!({"ceremony":a["ceremony"],"credential":credential}),
            &pre2
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    assert_ne!(pre, pre2);
    let full = assert_login(&app, &mut auth).await;
    assert_eq!(
        call(&app, "GET", "/portal/me", Value::Null, &full).await.0,
        StatusCode::OK
    );
}
#[tokio::test]
async fn password_change_and_email_reset_revoke_sessions_preserve_keys_and_mfa() {
    let (app, mail) = app().await;
    let (h, _) = login(&app, "user@example.com").await;
    let mut auth = SoftPasskey::new(true);
    let full = enroll(&app, &cookie(&h, "__Host-ai_session"), &mut auth).await;
    let api = app
        .store
        .lock()
        .await
        .create_key(1, "survives")
        .await
        .unwrap();
    let (s, _, known) = call(
        &app,
        "POST",
        "/portal/password/forgot",
        json!({"email":"user@example.com"}),
        "",
    )
    .await;
    assert_eq!(s, StatusCode::ACCEPTED);
    let (s, _, unknown) = call(
        &app,
        "POST",
        "/portal/password/forgot",
        json!({"email":"missing@example.com"}),
        "",
    )
    .await;
    assert_eq!(s, StatusCode::ACCEPTED);
    assert_eq!(known, unknown);
    tokio::time::timeout(std::time::Duration::from_secs(5), mail.arrived.notified())
        .await
        .unwrap();
    let link = mail.messages.lock().unwrap()[0].1.clone();
    assert!(link.starts_with("https://portal.example/#reset="));
    let token = link.split("#reset=").nth(1).unwrap();
    let reset = json!({"token":token,"password":"another-synthetic-password"});
    assert_eq!(
        call(&app, "POST", "/portal/password/reset", reset.clone(), "")
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        call(&app, "POST", "/portal/password/reset", reset, "")
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        call(&app, "GET", "/portal/me", Value::Null, &full).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert!(
        app.store
            .lock()
            .await
            .authenticate_key(&api)
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(app.store.lock().await.passkeys(1).await.unwrap().len(), 1);
    let (s, _, b) = call(
        &app,
        "POST",
        "/portal/login",
        json!({"email":"user@example.com","password":"another-synthetic-password"}),
        "",
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(b["mfa_required"], true);
}
#[tokio::test]
async fn password_change_is_current_password_checked_and_invalidates_all_sessions() {
    let (app, _) = app().await;
    let (h, _) = login(&app, "user@example.com").await;
    let full = cookie(&h, "__Host-ai_session");
    let second = app.store.lock().await.session(1).await.unwrap();
    let second = format!("__Host-ai_session={second}");
    let api = app
        .store
        .lock()
        .await
        .create_key(1, "survives")
        .await
        .unwrap();
    assert_eq!(
        call(
            &app,
            "POST",
            "/portal/password",
            json!({"current_password":"wrong","new_password":"another-synthetic-password"}),
            &full
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(
            &app,
            "POST",
            "/portal/password",
            json!({"current_password":PASSWORD,"new_password":"another-synthetic-password"}),
            &full
        )
        .await
        .0,
        StatusCode::NO_CONTENT
    );
    for cookie in [&full, &second] {
        assert_eq!(
            call(&app, "GET", "/portal/me", Value::Null, cookie).await.0,
            StatusCode::UNAUTHORIZED
        );
    }
    assert!(
        app.store
            .lock()
            .await
            .authenticate_key(&api)
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn authenticator_without_user_verification_is_rejected() {
    let (app, _) = app().await;
    let (h, _) = login(&app, "user@example.com").await;
    let full = cookie(&h, "__Host-ai_session");
    let (_, _, start) = call(
        &app,
        "POST",
        "/portal/passkeys/start",
        json!({"current_password":PASSWORD,"name":"No UV"}),
        &full,
    )
    .await;
    let mut challenge: CreationChallengeResponse =
        serde_json::from_value(start["challenge"].clone()).unwrap();
    challenge
        .public_key
        .authenticator_selection
        .as_mut()
        .unwrap()
        .user_verification = serde_json::from_value(json!("discouraged")).unwrap();
    let mut no_uv = SoftPasskey::new(false);
    let credential = no_uv
        .do_registration(Url::parse(ORIGIN).unwrap(), challenge)
        .unwrap();
    assert_eq!(
        call(
            &app,
            "POST",
            "/portal/passkeys/finish",
            json!({"ceremony":start["ceremony"],"credential":credential}),
            &full
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    assert!(app.store.lock().await.passkeys(1).await.unwrap().is_empty());
    let mut auth = SoftPasskey::new(true);
    enroll(&app, &full, &mut auth).await;
    let (h, start) = login(&app, "user@example.com").await;
    let mut challenge: RequestChallengeResponse =
        serde_json::from_value(start["challenge"].clone()).unwrap();
    challenge.public_key.user_verification = serde_json::from_value(json!("discouraged")).unwrap();
    let credential = auth
        .do_authentication(Url::parse(ORIGIN).unwrap(), challenge)
        .unwrap();
    assert_eq!(
        call(
            &app,
            "POST",
            "/portal/passkeys/authenticate",
            json!({"ceremony":start["ceremony"],"credential":credential}),
            &cookie(&h, "__Host-portal_preauth")
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
}
#[tokio::test]
async fn global_credential_ownership_and_cross_user_removal_are_enforced() {
    let (app, _) = app().await;
    let (h, _) = login(&app, "user@example.com").await;
    let mut first = SoftPasskey::new(true);
    let full = enroll(&app, &cookie(&h, "__Host-ai_session"), &mut first).await;
    let mut second = SoftPasskey::new(true);
    let full = enroll(&app, &full, &mut second).await;
    let (_, _, list) = call(&app, "GET", "/portal/security", Value::Null, &full).await;
    let key = app.store.lock().await.passkeys(1).await.unwrap()[0].clone();
    assert!(
        !app.store
            .lock()
            .await
            .add_passkey(2, "Duplicate", &key)
            .await
            .unwrap()
    );
    let (h, _) = login(&app, "other@example.com").await;
    let path = format!(
        "/portal/passkeys/{}/remove",
        list["passkeys"][0]["id"].as_str().unwrap()
    );
    assert_eq!(
        call(
            &app,
            "POST",
            &path,
            json!({"current_password":PASSWORD}),
            &cookie(&h, "__Host-ai_session")
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        call(
            &app,
            "POST",
            &path,
            json!({"current_password":PASSWORD}),
            &full
        )
        .await
        .0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(app.store.lock().await.passkeys(1).await.unwrap().len(), 1);
}

#[tokio::test]
async fn reset_response_does_not_enumerate_disabled_or_rate_limited_accounts() {
    let (app, _) = app().await;
    app.store.lock().await.disable(2).await.unwrap();
    let mut expected = None;
    for email in [
        "user@example.com",
        "missing@example.com",
        "other@example.com",
        "invalid",
        "user@example.com",
        "user@example.com",
        "user@example.com",
    ] {
        let (status, _, body) = call(
            &app,
            "POST",
            "/portal/password/forgot",
            json!({"email":email}),
            "",
        )
        .await;
        assert_eq!(status, StatusCode::ACCEPTED);
        if let Some(expected) = &expected {
            assert_eq!(&body, expected);
        } else {
            expected = Some(body);
        }
    }
    let store = Store::open(":memory:").await.unwrap();
    let unconfigured = App::new(
        store,
        store::token(),
        ORIGIN.into(),
        "http://127.0.0.1:1".into(),
        vec!["model".into()],
    )
    .unwrap();
    assert_eq!(
        call(
            &unconfigured,
            "POST",
            "/portal/password/forgot",
            json!({"email":"user@example.com"}),
            ""
        )
        .await
        .2,
        expected.unwrap()
    );
}
