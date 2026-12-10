use super::*;

#[tokio::test]
async fn performance_history_requires_an_administrator_session() {
    let app = app().await;
    let (status, _, _) = call(
        app.clone(),
        "GET",
        "/portal/metrics",
        Value::Null,
        None,
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    app.store
        .lock()
        .await
        .create_user(
            "member@example.com",
            &password_hash(PASSWORD).unwrap(),
            false,
        )
        .await
        .unwrap();
    let member = login(app.clone(), "member@example.com").await;
    let (status, _, _) = call(
        app.clone(),
        "GET",
        "/portal/metrics",
        Value::Null,
        Some(&member),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let admin = login(app.clone(), "admin@example.com").await;
    let (status, _, body) = call(
        app.clone(),
        "GET",
        "/portal/metrics",
        Value::Null,
        Some(&admin),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let data: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(data["retention"]["detail_days"], 7);
    assert_eq!(data["retention"]["summary_days"], 90);
    assert_eq!(data["retention"]["max_details"], 25_000);
    let (status, _, _) = call(
        app,
        "GET",
        "/portal/metrics?days=9999",
        Value::Null,
        Some(&admin),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn application_traces_require_managed_keys_and_bounded_fields() {
    let app = app().await;
    let key = app
        .store
        .lock()
        .await
        .create_key(1, "telemetry-test")
        .await
        .unwrap();
    let valid = json!({"model":"model-a","operation":"report_draft","duration_ms":100,"status":"ready","prompt":"Show threats for 'synthetic-tenant'","eql":"from active_threats","phases_ms":{"model":80,"validation":1}});
    let (status, _, _) = call(
        app.clone(),
        "POST",
        "/v1/telemetry",
        valid.clone(),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _, _) = call(
        app.clone(),
        "POST",
        "/v1/telemetry",
        valid.clone(),
        None,
        Some(&key),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let admin = login(app.clone(), "admin@example.com").await;
    let mut persisted = false;
    for _ in 0..100 {
        let (status, headers, bytes) = call(
            app.clone(),
            "GET",
            "/portal/metrics",
            Value::Null,
            Some(&admin),
            None,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(headers["cache-control"], "no-store");
        let dashboard: Value = serde_json::from_slice(&bytes).unwrap();
        if let Some(row) = dashboard["details"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["operation"] == "application_report_draft")
        {
            assert_eq!(row["source"], "application");
            assert_eq!(row["phases_ms"]["model"], 80);
            assert!(!row["prompt"].as_str().unwrap().contains("synthetic-tenant"));
            assert_eq!(row["eql"], "from active_threats");
            persisted = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(persisted, "accepted telemetry did not reach admin history");
    for (field, value) in [
        ("model", json!("unconfigured")),
        ("phases_ms", json!({"arbitrary":1})),
        ("phases_ms", json!({"model":101})),
        ("phases_ms", json!({"model":80,"validation":80})),
        ("phases_ms", json!({"model":u64::MAX,"validation":1})),
        ("prompt", json!("x".repeat(4001))),
        ("request_id", json!("not-a-request-id")),
    ] {
        let mut invalid = valid.clone();
        invalid[field] = value;
        let (status, _, _) = call(
            app.clone(),
            "POST",
            "/v1/telemetry",
            invalid,
            None,
            Some(&key),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "field {field}");
    }
    let mut invalid = valid;
    invalid["api_key"] = json!("synthetic-secret");
    let (status, _, _) = call(
        app,
        "POST",
        "/v1/telemetry",
        invalid,
        None,
        Some(&key),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn gateway_request_id_matches_admin_performance_history() {
    let gateway = Router::new().route("/v1/chat/completions", post(|| async {
        axum::Json(json!({"choices":[{"message":{"content":"synthetic answer"}}],"usage":{"prompt_tokens":5,"completion_tokens":2}}))
    }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, gateway).await.unwrap();
    });
    let store = Store::open(":memory:").await.unwrap();
    store
        .create_user("admin@example.com", &password_hash(PASSWORD).unwrap(), true)
        .await
        .unwrap();
    let key = store.create_key(1, "synthetic").await.unwrap();
    let mut app = App::new(
        store,
        token(),
        ORIGIN.into(),
        format!("http://{address}"),
        vec!["model-a".into()],
    )
    .unwrap();
    App::configure_metrics(&mut app, ":memory:").await.unwrap();
    let (status, headers, _) = call(app.clone(), "POST", "/v1/chat/completions", json!({"model":"model-a","messages":[{"role":"user","content":"Show threats for 'private-fixture'"}]}), None, Some(&key), None).await;
    assert_eq!(status, StatusCode::OK);
    let id = headers["x-request-id"].to_str().unwrap();
    uuid::Uuid::parse_str(id).unwrap();
    let admin = login(app.clone(), "admin@example.com").await;
    let mut found = false;
    for _ in 0..100 {
        let (status, _, body) = call(
            app.clone(),
            "GET",
            "/portal/metrics",
            Value::Null,
            Some(&admin),
            None,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let data: Value = serde_json::from_slice(&body).unwrap();
        if let Some(row) = data["details"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["id"] == id)
        {
            assert_eq!(row["model"], "model-a");
            assert_eq!(row["policy"], "general");
            assert_eq!(row["operation"], "chat");
            assert_eq!(row["source"], "gateway");
            assert_eq!(row["status"], 200);
            assert_eq!(row["usage"]["output"], 2);
            assert!(!row["prompt"].as_str().unwrap().contains("private-fixture"));
            found = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    server.abort();
    assert!(found, "gateway record did not reach administrator history");
}
