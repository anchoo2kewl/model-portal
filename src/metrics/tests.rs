#![cfg(test)]

use super::*;
use axum::body::to_bytes;

async fn flush(metrics: &Metrics) {
    let (send, receive) = tokio::sync::oneshot::channel();
    metrics.sender.send(Message::Flush(send)).await.unwrap();
    receive.await.unwrap();
}

fn capture(metrics: &Arc<Metrics>) -> Capture {
    metrics.capture(&json!({"model":"test-model","messages":[{"role":"system","content":"never retain system instructions"},{"role":"user","content":"Show threats for 'private-tenant'"}]}), "test-model", "chat", "restricted", Instant::now())
}

#[test]
fn redaction_removes_values_and_credentials() {
    let input = "SELECT count(*) FROM threats WHERE tenant = 'private-customer'\nAuthorization: Bearer synthetic-private\nemail jane@example.com path /private/test key sk-synthetic-value\naccount 123456789012\nnormal words";
    let redacted = redact(input);
    for secret in [
        "private-customer",
        "synthetic-private",
        "jane@example.com",
        "/private/test",
        "sk-synthetic",
        "123456789012",
    ] {
        assert!(!redacted.contains(secret));
    }
    assert!(redacted.contains("SELECT count(*) FROM threats"));
    assert!(redacted.contains("normal words"));
    assert!(redact(&"x".repeat(100_000)).len() <= 1_024);
}

#[tokio::test]
async fn status_splits_and_native_generation_timing_are_measured() {
    let metrics = Metrics::open(":memory:").await.unwrap();
    let payload = r#"{"choices":[{"message":{"content":"Synthetic"}}],"usage":{"prompt_tokens":10,"completion_tokens":200},"timings":{"predicted_n":200,"predicted_ms":2000.0}}"#;
    to_bytes(
        capture(&metrics).response(200, false, Body::from(payload)),
        4096,
    )
    .await
    .unwrap();
    to_bytes(
        capture(&metrics).response(403, false, Body::from("{}")),
        4096,
    )
    .await
    .unwrap();
    to_bytes(
        capture(&metrics).response(503, false, Body::from("{}")),
        4096,
    )
    .await
    .unwrap();
    flush(&metrics).await;
    let data = metrics.snapshot(7, None).await.unwrap();
    let summary = &data["summaries"][0]["metrics"];
    assert_eq!(summary["count"], 3);
    assert_eq!(summary["errors"], 2);
    assert_eq!(summary["rejected"], 1);
    assert_eq!(summary["service_errors"], 1);
    assert_eq!(summary["decode_count"], 1);
    assert_eq!(summary["decode_tokens"], 200);
    assert_eq!(summary["decode_ms"], 2000.0);
    assert_eq!(data["series_interval_seconds"], 3600);
    assert_eq!(data["series"][0]["metrics"]["rejected"], 1);
    assert_eq!(
        metrics.snapshot(90, None).await.unwrap()["series_interval_seconds"],
        86400
    );

    let connection = metrics.reader.as_ref().unwrap().lock().await;
    let mut rows = connection
        .query(
            "SELECT day,model,operation,policy,data FROM daily_metrics",
            (),
        )
        .await
        .unwrap();
    let row = rows.next().await.unwrap().unwrap();
    let mut old: Value = serde_json::from_str(&row.get::<String>(4).unwrap()).unwrap();
    for name in ["classified", "rejected", "service_errors"] {
        old.as_object_mut().unwrap().remove(name);
    }
    drop(rows);
    connection
        .execute("UPDATE daily_metrics SET data=?1", [old.to_string()])
        .await
        .unwrap();
    drop(connection);
    let recovered = metrics.snapshot(7, None).await.unwrap();
    assert_eq!(recovered["summaries"][0]["metrics"]["classified"], 3);
    assert_eq!(recovered["summaries"][0]["metrics"]["rejected"], 1);
    old["count"] = json!(100);
    let connection = metrics.reader.as_ref().unwrap().lock().await;
    connection
        .execute("UPDATE daily_metrics SET data=?1", [old.to_string()])
        .await
        .unwrap();
    drop(connection);
    let partial = metrics.snapshot(7, None).await.unwrap();
    assert!(partial["series"].as_array().unwrap().is_empty());
    assert!(
        partial["summaries"][0]["metrics"]
            .get("classified")
            .is_none()
    );
}

#[test]
fn absent_or_invalid_decode_timing_stays_unknown() {
    for (tokens, ms) in [(0, 1.0), (10, 0.0), (10, -1.0), (1_000_001, 1.0)] {
        let metrics = Metrics::disabled();
        let mut capture = capture(&metrics);
        capture.parse(
            json!({"timings":{"predicted_n":tokens,"predicted_ms":ms}})
                .to_string()
                .as_bytes(),
        );
        assert!(capture.record.as_ref().unwrap().decode.is_none());
    }
}

#[tokio::test]
async fn streamed_body_is_unchanged_and_usage_is_measured() {
    let metrics = Metrics::open(":memory:").await.unwrap();
    let bytes = "data: {\"choices\":[{\"delta\":{\"content\":\"Hello\"}}]}\n\ndata: {\"usage\":{\"prompt_tokens\":25,\"completion_tokens\":3,\"prompt_tokens_details\":{\"cached_tokens\":12}}}\n\ndata: [DONE]\n\n";
    let body = capture(&metrics).response(200, true, Body::from(bytes));
    assert_eq!(
        to_bytes(body, 4096).await.unwrap().as_ref(),
        bytes.as_bytes()
    );
    flush(&metrics).await;
    let data = metrics.snapshot(7, None).await.unwrap();
    let record = &data["details"][0];
    assert_eq!(record["aborted"], false);
    assert_eq!(record["usage"]["input"], 25);
    assert_eq!(record["usage"]["output"], 3);
    assert_eq!(record["usage"]["cached"], 12);
    assert!(record["first_content_ms"].is_number());
    assert!(
        !record["prompt"]
            .as_str()
            .unwrap()
            .contains("private-tenant")
    );
    assert!(!data.to_string().contains("system instructions"));
    assert_eq!(data["summaries"][0]["metrics"]["count"], 1);
    assert_eq!(data["write_errors_since_start"], 0);
}

#[tokio::test]
async fn fragmented_sse_and_disconnect_are_recorded_once() {
    let metrics = Metrics::open(":memory:").await.unwrap();
    let mut observer = capture(&metrics);
    observer.stream = true;
    observer.consume(b"data: {\"choices\":[{\"delta\":{\"con");
    observer.consume(b"tent\":\"Hi\"}}]}\n\n");
    assert!(observer.record.as_ref().unwrap().first_content_ms.is_some());
    let body = observer.response(200, true, Body::from("unread"));
    drop(body);
    flush(&metrics).await;
    let data = metrics.snapshot(7, None).await.unwrap();
    assert_eq!(data["details"].as_array().unwrap().len(), 1);
    assert_eq!(data["details"][0]["aborted"], true);
    assert_eq!(data["summaries"][0]["metrics"]["errors"], 1);
}

#[tokio::test]
async fn retention_and_row_limit_use_the_real_database() {
    let metrics = Metrics::open(":memory:").await.unwrap();
    flush(&metrics).await;
    let connection = metrics.reader.as_ref().unwrap().lock().await;
    let now = store::now();
    for age in [0, 1, 8, 91] {
        let mut observer = capture(&metrics);
        let mut record = observer.record.take().unwrap();
        record.at = now - age * 86_400;
        save(&connection, &record).await.unwrap();
    }
    prune(&connection, now).await.unwrap();
    let mut rows = connection
        .query("SELECT COUNT(*) FROM request_details", ())
        .await
        .unwrap();
    assert_eq!(
        rows.next().await.unwrap().unwrap().get::<i64>(0).unwrap(),
        2
    );
    drop(rows);
    let mut rows = connection
        .query("SELECT COUNT(*) FROM daily_metrics", ())
        .await
        .unwrap();
    assert_eq!(
        rows.next().await.unwrap().unwrap().get::<i64>(0).unwrap(),
        3
    );
    drop(rows);
    trim_details(&connection, 1).await.unwrap();
    let mut rows = connection
        .query("SELECT COUNT(*) FROM request_details", ())
        .await
        .unwrap();
    assert_eq!(
        rows.next().await.unwrap().unwrap().get::<i64>(0).unwrap(),
        1
    );
}

#[tokio::test]
async fn a_full_queue_drops_metrics_without_waiting() {
    let metrics = Metrics::open(":memory:").await.unwrap();
    for _ in 0..600 {
        capture(&metrics).failed();
    }
    assert!(metrics.dropped.load(Ordering::Relaxed) > 0);
    flush(&metrics).await;
}
#[tokio::test]
async fn final_sse_usage_without_newline_is_retained() {
    let metrics = Metrics::open(":memory:").await.unwrap();
    let body = capture(&metrics).response(
        200,
        true,
        Body::from("data: {\"usage\":{\"prompt_tokens\":4,\"completion_tokens\":2}}"),
    );
    to_bytes(body, 4096).await.unwrap();
    flush(&metrics).await;
    assert_eq!(
        metrics.snapshot(7, None).await.unwrap()["details"][0]["usage"]["output"],
        2
    );
}

#[tokio::test]
async fn duplicate_detail_rolls_back_the_summary() {
    let metrics = Metrics::open(":memory:").await.unwrap();
    flush(&metrics).await;
    let connection = metrics.reader.as_ref().unwrap().lock().await;
    let mut observer = capture(&metrics);
    let record = observer.record.take().unwrap();
    save(&connection, &record).await.unwrap();
    assert!(save(&connection, &record).await.is_err());
    drop(connection);
    assert_eq!(
        metrics.snapshot(7, None).await.unwrap()["summaries"][0]["metrics"]["count"],
        1
    );
}

#[tokio::test]
async fn responses_input_keeps_only_the_redacted_user_text() {
    let metrics = Metrics::open(":memory:").await.unwrap();
    let request = json!({"input":[{"role":"system","content":"private system instructions"},{"role":"user","content":[{"type":"input_text","text":"Show threats for 'private-tenant'"}]}]});
    let observer = metrics.capture(&request, "model", "responses", "general", Instant::now());
    let prompt = &observer.record.as_ref().unwrap().prompt;
    assert!(prompt.contains("Show threats"));
    assert!(!prompt.contains("private-tenant"));
    assert!(!prompt.contains("system instructions"));
}

#[tokio::test]
async fn disabled_telemetry_does_not_block_model_work() {
    let metrics = Metrics::disabled();
    capture(&metrics).failed();
    assert_eq!(metrics.snapshot(7, None).await.unwrap()["available"], false);
    assert_eq!(metrics.dropped.load(Ordering::Relaxed), 1);
}
#[tokio::test]
async fn telemetry_admission_is_bounded() {
    let metrics = Metrics::disabled();
    for _ in 0..300 {
        assert!(metrics.allow_telemetry(1).await);
    }
    assert!(!metrics.allow_telemetry(1).await);
    assert!(metrics.allow_telemetry(2).await);
    *metrics.telemetry_window.lock().await = (0, BTreeMap::new());
    assert!(metrics.allow_telemetry(1).await);
}
#[test]
fn apostrophes_do_not_reverse_quoted_value_redaction() {
    let text = redact(
        "What's the status of 'acme-corp'?\npassword 'never-close\nShow 'other-private' status",
    );
    assert!(!text.contains("acme-corp"));
    assert!(!text.contains("other-private"));
    assert!(!redact("x'hidden-value'").contains("hidden-value"));
    let escaped = redact(r#"Show "private\"hidden" and 'another\'hidden-value'"#);
    assert!(!escaped.contains("hidden"));
}
