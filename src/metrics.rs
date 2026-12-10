mod history;
mod redaction;
pub use redaction::redact;
mod ingest;
pub use ingest::ingest;

use std::{
    collections::BTreeMap,
    fs::{self, OpenOptions},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll},
    time::{Duration, Instant},
};

use axum::{
    Json,
    body::Body,
    extract::{Query, State},
    http::{HeaderMap, StatusCode},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::{Mutex, mpsc};
use turso::{Builder, Connection, Database};

use crate::{ApiResult, App, admin, internal, store};

const DETAIL_DAYS: i64 = 7;
const SUMMARY_DAYS: i64 = 90;
const DETAIL_LIMIT: i64 = 25_000;
const BOUNDS: [u64; 10] = [
    250,
    500,
    1_000,
    2_500,
    5_000,
    10_000,
    15_000,
    30_000,
    60_000,
    u64::MAX,
];

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct Usage {
    input: u64,
    output: u64,
    cached: u64,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Record {
    id: String,
    at: i64,
    model: String,
    operation: String,
    policy: String,
    status: u16,
    aborted: bool,
    outcome: String,
    duration_ms: u64,
    first_byte_ms: Option<u64>,
    first_content_ms: Option<u64>,
    response_bytes: u64,
    usage: Option<Usage>,
    #[serde(default)]
    decode: Option<Decode>,
    prompt: String,
    source: String,
    parent_request_id: Option<String>,
    eql: String,
    phases_ms: BTreeMap<String, u64>,
}

#[derive(Clone, Serialize, Deserialize)]
struct Decode {
    per_second: f64,
    ms: f64,
}

#[derive(Default, Serialize, Deserialize)]
struct Summary {
    count: u64,
    errors: u64,
    aborted: u64,
    #[serde(default)]
    classified: u64,
    #[serde(default)]
    rejected: u64,
    #[serde(default)]
    service_errors: u64,
    #[serde(default)]
    decode_rate_ms: f64,
    #[serde(default)]
    decode_ms: f64,
    #[serde(default)]
    decode_count: u64,
    duration_ms: u64,
    max_ms: u64,
    first_content_ms: u64,
    first_content_count: u64,
    response_bytes: u64,
    usage_count: u64,
    input_tokens: u64,
    output_tokens: u64,
    cached_tokens: u64,
    generation_ms: u64,
    generation_tokens: u64,
    latency_buckets: [u64; 10],
    phases_ms: BTreeMap<String, u64>,
    #[serde(default)]
    phase_counts: BTreeMap<String, u64>,
}

impl Summary {
    fn add(&mut self, record: &Record) {
        self.count += 1;
        self.classified += 1;
        self.rejected += u64::from((400..500).contains(&record.status));
        self.service_errors +=
            u64::from(record.status >= 500 || record.outcome == "upstream_error");
        if record.status < 400
            && !record.aborted
            && let Some(decode) = &record.decode
        {
            self.decode_rate_ms += decode.per_second * decode.ms;
            self.decode_ms += decode.ms;
            self.decode_count += 1;
        }
        for (phase, ms) in &record.phases_ms {
            *self.phases_ms.entry(phase.clone()).or_default() += ms;
            *self.phase_counts.entry(phase.clone()).or_default() += 1;
        }
        self.errors += u64::from(
            record.status >= 400
                || !matches!(record.outcome.as_str(), "complete" | "clarification"),
        );
        self.aborted += u64::from(record.aborted);
        self.duration_ms += record.duration_ms;
        self.max_ms = self.max_ms.max(record.duration_ms);
        self.response_bytes += record.response_bytes;
        if let Some(ms) = record.first_content_ms {
            self.first_content_ms += ms;
            self.first_content_count += 1;
        }
        if let Some(usage) = &record.usage {
            self.usage_count += 1;
            self.input_tokens += usage.input;
            self.output_tokens += usage.output;
            self.cached_tokens += usage.cached;
            if record.duration_ms > 0 && record.status < 400 && !record.aborted {
                self.generation_ms += record.duration_ms;
                self.generation_tokens += usage.output;
            }
        }
        let index = BOUNDS
            .iter()
            .position(|bound| record.duration_ms <= *bound)
            .unwrap_or(9);
        self.latency_buckets[index] += 1;
    }
}

enum Message {
    Record(Box<Record>),
    #[cfg(test)]
    Flush(tokio::sync::oneshot::Sender<()>),
}

pub struct Metrics {
    _database: Option<Database>,
    reader: Option<Mutex<Connection>>,
    sender: mpsc::Sender<Message>,
    dropped: Arc<AtomicU64>,
    write_errors: Arc<AtomicU64>,
    telemetry_window: Mutex<(i64, BTreeMap<i64, u32>)>,
}

impl Metrics {
    pub async fn open(path: &str) -> store::Result<Arc<Self>> {
        let path = if path == ":memory:" {
            path.to_owned()
        } else {
            format!("{path}.metrics")
        };
        if path != ":memory:" {
            if fs::symlink_metadata(&path).is_ok_and(|info| info.file_type().is_symlink()) {
                return Err("metrics database must not be a symlink".into());
            }
            let file = OpenOptions::new()
                .create(true)
                .truncate(false)
                .write(true)
                .mode(0o600)
                .open(&path)?;
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        let database = Builder::new_local(&path).build().await?;
        let writer = database.connect()?;
        for sql in [
            "CREATE TABLE IF NOT EXISTS request_details(id TEXT PRIMARY KEY, at INTEGER NOT NULL, model TEXT NOT NULL, data TEXT NOT NULL)",
            "CREATE INDEX IF NOT EXISTS request_details_time ON request_details(at DESC)",
            "CREATE TABLE IF NOT EXISTS daily_metrics(day INTEGER NOT NULL, model TEXT NOT NULL, operation TEXT NOT NULL, policy TEXT NOT NULL, data TEXT NOT NULL, PRIMARY KEY(day,model,operation,policy))",
        ] {
            writer.execute(sql, ()).await?;
        }
        prune(&writer, store::now()).await?;
        let reader = Mutex::new(database.connect()?);
        let (sender, mut receiver) = mpsc::channel::<Message>(256);
        let dropped = Arc::new(AtomicU64::new(0));
        let write_errors = Arc::new(AtomicU64::new(0));
        let failures = write_errors.clone();
        tokio::spawn(async move {
            let mut timer = tokio::time::interval(Duration::from_secs(60));
            loop {
                let result = tokio::select! {
                    record = receiver.recv() => {
                        let Some(message) = record else { break };
                        match message {
                            Message::Record(record) => save(&writer, &record).await,
                            #[cfg(test)]
                            Message::Flush(done) => { let _ = done.send(()); Ok(()) }
                        }
                    }
                    _ = timer.tick() => prune(&writer, store::now()).await,
                };
                if result.is_err() {
                    failures.fetch_add(1, Ordering::Relaxed);
                }
            }
        });
        Ok(Arc::new(Self {
            _database: Some(database),
            reader: Some(reader),
            sender,
            dropped,
            write_errors,
            telemetry_window: Mutex::new((0, BTreeMap::new())),
        }))
    }

    pub fn disabled() -> Arc<Self> {
        let (sender, receiver) = mpsc::channel(1);
        drop(receiver);
        Arc::new(Self {
            _database: None,
            reader: None,
            sender,
            dropped: Arc::new(AtomicU64::new(0)),
            write_errors: Arc::new(AtomicU64::new(1)),
            telemetry_window: Mutex::new((0, BTreeMap::new())),
        })
    }

    async fn allow_telemetry(&self, user: i64) -> bool {
        let minute = store::now() / 60;
        let mut window = self.telemetry_window.lock().await;
        if window.0 != minute {
            *window = (minute, BTreeMap::new());
        }
        if window.1.len() >= 1_024 && !window.1.contains_key(&user) {
            return false;
        }
        let count = window.1.entry(user).or_default();
        if *count >= 300 {
            return false;
        }
        *count += 1;
        true
    }

    fn submit(&self, record: Record) {
        if self
            .sender
            .try_send(Message::Record(Box::new(record)))
            .is_err()
        {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn capture(
        self: &Arc<Self>,
        request: &Value,
        model: &str,
        operation: &str,
        policy: &str,
        start: Instant,
    ) -> Capture {
        let prompt = request
            .get("messages")
            .or_else(|| request.get("input").filter(|value| value.is_array()))
            .and_then(Value::as_array)
            .and_then(|messages| {
                messages
                    .iter()
                    .rev()
                    .find(|m| m.get("role").and_then(Value::as_str) == Some("user"))
            })
            .and_then(|m| m.get("content"))
            .and_then(|content| {
                content.as_str().or_else(|| {
                    content.as_array().and_then(|parts| {
                        parts
                            .iter()
                            .find_map(|part| part.get("text").and_then(Value::as_str))
                    })
                })
            })
            .or_else(|| request.get("input").and_then(Value::as_str))
            .or_else(|| request.get("state").and_then(Value::as_str))
            .unwrap_or("");
        Capture {
            metrics: self.clone(),
            start,
            record: Some(Record {
                id: uuid::Uuid::new_v4().to_string(),
                at: store::now(),
                model: model.to_owned(),
                operation: operation.to_owned(),
                policy: policy.to_owned(),
                status: 502,
                aborted: false,
                outcome: "pending".into(),
                duration_ms: 0,
                first_byte_ms: None,
                first_content_ms: None,
                response_bytes: 0,
                usage: None,
                decode: None,
                prompt: redact(prompt),
                source: "gateway".into(),
                parent_request_id: None,
                eql: String::new(),
                phases_ms: BTreeMap::new(),
            }),
            buffer: Vec::new(),
            stream: false,
            skipped_line: false,
        }
    }

    async fn snapshot(&self, days: i64, model: Option<&str>) -> store::Result<Value> {
        let Some(reader) = &self.reader else {
            return Ok(
                json!({"available":false,"summaries":[],"details":[],"latency_upper_bounds_ms":[250,500,1000,2500,5000,10000,15000,30000,60000,null],"retention":{"detail_days":DETAIL_DAYS,"summary_days":SUMMARY_DAYS,"max_details":DETAIL_LIMIT,"detail_rows":0},"dropped_since_start":self.dropped.load(Ordering::Relaxed),"write_errors_since_start":self.write_errors.load(Ordering::Relaxed)}),
            );
        };
        let connection = reader.lock().await;
        let cutoff = (store::now() / 86_400 - days + 1) * 86_400;
        let mut rows = connection.query("SELECT day,model,operation,policy,data FROM daily_metrics WHERE day>=?1 AND (?2='' OR model=?2) ORDER BY day", turso::params![cutoff / 86_400 * 86_400, model.unwrap_or("")]).await?;
        let mut summaries = Vec::new();
        while let Some(row) = rows.next().await? {
            summaries.push(json!({"day":row.get::<i64>(0)?,"model":row.get::<String>(1)?,"operation":row.get::<String>(2)?,"policy":row.get::<String>(3)?,"metrics":serde_json::from_str::<Value>(&row.get::<String>(4)?)?}));
        }
        drop(rows);
        let limit = if days <= 7 { DETAIL_LIMIT } else { 100 };
        let mut rows = connection.query("SELECT data FROM request_details WHERE at>=?1 AND (?2='' OR model=?2) ORDER BY at DESC LIMIT ?3", turso::params![cutoff, model.unwrap_or(""), limit]).await?;
        let mut details = Vec::new();
        let mut history = history::History::default();
        let mut unreadable = 0;
        while let Some(row) = rows.next().await? {
            let Ok(record) = serde_json::from_str::<Record>(&row.get::<String>(0)?) else {
                unreadable += 1;
                continue;
            };
            if days <= 7 {
                history.add(&record);
            }
            if details.len() < 100 {
                details.push(serde_json::to_value(record)?);
            }
        }
        let series = if days <= 7 {
            Some(history.finish(&mut summaries))
        } else {
            None
        };
        drop(rows);
        let mut count = connection
            .query("SELECT COUNT(*) FROM request_details", ())
            .await?;
        let detail_rows = count
            .next()
            .await?
            .map(|row| row.get::<i64>(0))
            .transpose()?
            .unwrap_or(0);
        Ok(
            json!({"available":true,"summaries":summaries,"series":series,"unreadable_details":unreadable,"series_interval_seconds":if days <= 7 {3600} else {86400},"details":details,"latency_upper_bounds_ms":[250,500,1000,2500,5000,10000,15000,30000,60000,null],"retention":{"detail_days":DETAIL_DAYS,"summary_days":SUMMARY_DAYS,"max_details":DETAIL_LIMIT,"detail_rows":detail_rows},"dropped_since_start":self.dropped.load(Ordering::Relaxed),"write_errors_since_start":self.write_errors.load(Ordering::Relaxed)}),
        )
    }
}

async fn save(connection: &Connection, record: &Record) -> store::Result<()> {
    connection.execute("BEGIN IMMEDIATE", ()).await?;
    let result: store::Result<()> = async {
    let day = record.at / 86_400 * 86_400;
    let mut rows = connection.query("SELECT data FROM daily_metrics WHERE day=?1 AND model=?2 AND operation=?3 AND policy=?4", turso::params![day, record.model.clone(), record.operation.clone(), record.policy.clone()]).await?;
    let mut summary = match rows.next().await? {
        Some(row) => serde_json::from_str::<Summary>(&row.get::<String>(0)?)?,
        None => Summary::default(),
    };
    drop(rows);
    summary.add(record);
    connection.execute("INSERT INTO daily_metrics(day,model,operation,policy,data) VALUES(?1,?2,?3,?4,?5) ON CONFLICT(day,model,operation,policy) DO UPDATE SET data=excluded.data", turso::params![day, record.model.clone(), record.operation.clone(), record.policy.clone(), serde_json::to_string(&summary)?]).await?;
    connection
        .execute(
            "INSERT INTO request_details(id,at,model,data) VALUES(?1,?2,?3,?4)",
            turso::params![
                record.id.clone(),
                record.at,
                record.model.clone(),
                serde_json::to_string(record)?
            ],
        )
        .await?;
    trim_details(connection, DETAIL_LIMIT).await?;
    connection.execute("COMMIT", ()).await?;
    Ok(())
    }.await;
    if result.is_err() {
        let _ = connection.execute("ROLLBACK", ()).await;
    }
    result
}

async fn trim_details(connection: &Connection, limit: i64) -> store::Result<()> {
    connection.execute("DELETE FROM request_details WHERE id IN (SELECT id FROM request_details ORDER BY at DESC LIMIT -1 OFFSET ?1)", [limit]).await?;
    Ok(())
}

async fn prune(connection: &Connection, now: i64) -> store::Result<()> {
    connection
        .execute(
            "DELETE FROM request_details WHERE at<?1",
            [now - DETAIL_DAYS * 86_400],
        )
        .await?;
    connection
        .execute(
            "DELETE FROM daily_metrics WHERE day<?1",
            [(now / 86_400 - SUMMARY_DAYS + 1) * 86_400],
        )
        .await?;
    Ok(())
}

pub struct Capture {
    metrics: Arc<Metrics>,
    start: Instant,
    record: Option<Record>,
    buffer: Vec<u8>,
    stream: bool,
    skipped_line: bool,
}

impl Capture {
    pub fn id(&self) -> &str {
        &self.record.as_ref().expect("active capture").id
    }

    pub fn failed(mut self) {
        self.finish("upstream_error");
    }

    pub fn response(mut self, status: u16, stream: bool, body: Body) -> Body {
        self.record.as_mut().expect("active capture").status = status;
        self.stream = stream;
        Body::new(ObservedBody {
            inner: body,
            capture: self,
        })
    }

    fn consume(&mut self, bytes: &[u8]) {
        let elapsed = self.start.elapsed().as_millis() as u64;
        if let Some(record) = &mut self.record {
            record.first_byte_ms.get_or_insert(elapsed);
            record.response_bytes += bytes.len() as u64;
        }
        if self.stream {
            for byte in bytes {
                if *byte == b'\n' {
                    if !self.skipped_line {
                        let line = std::mem::take(&mut self.buffer);
                        if let Some(data) = line.strip_prefix(b"data:") {
                            self.parse(data);
                        }
                    }
                    self.buffer.clear();
                    self.skipped_line = false;
                } else if !self.skipped_line {
                    if self.buffer.len() < 16_384 {
                        self.buffer.push(*byte);
                    } else {
                        self.buffer.clear();
                        self.skipped_line = true;
                    }
                }
            }
        } else if !self.skipped_line && self.buffer.len() + bytes.len() <= 131_072 {
            self.buffer.extend_from_slice(bytes);
        } else {
            self.buffer.clear();
            self.skipped_line = true;
        }
    }

    fn parse(&mut self, bytes: &[u8]) {
        let Ok(value) = serde_json::from_slice::<Value>(bytes) else {
            return;
        };
        let Some(record) = &mut self.record else {
            return;
        };
        let content = value
            .pointer("/choices/0/delta/content")
            .and_then(Value::as_str)
            .or_else(|| {
                value
                    .pointer("/choices/0/message/content")
                    .and_then(Value::as_str)
            })
            .or_else(|| {
                (value.get("type").and_then(Value::as_str) == Some("response.output_text.delta"))
                    .then(|| value.get("delta").and_then(Value::as_str))
                    .flatten()
            });
        if content.is_some_and(|text| !text.is_empty()) {
            record
                .first_content_ms
                .get_or_insert(self.start.elapsed().as_millis() as u64);
        }
        if let Some(timing) = value.get("timings")
            && let (Some(tokens), Some(ms), Some(per_second)) = (
                timing.get("predicted_n").and_then(Value::as_u64),
                timing.get("predicted_ms").and_then(Value::as_f64),
                timing.get("predicted_per_second").and_then(Value::as_f64),
            )
            && tokens > 0
            && tokens <= 1_000_000
            && ms.is_finite()
            && ms > 0.0
            && ms <= 86_400_000.0
            && per_second.is_finite()
            && per_second > 0.0
            && per_second <= 1_000_000.0
        {
            record.decode = Some(Decode { per_second, ms });
        }
        if let Some(usage) = value
            .get("usage")
            .or_else(|| value.pointer("/response/usage"))
        {
            let input = usage
                .get("prompt_tokens")
                .or_else(|| usage.get("input_tokens"))
                .and_then(Value::as_u64);
            let output = usage
                .get("completion_tokens")
                .or_else(|| usage.get("output_tokens"))
                .and_then(Value::as_u64);
            if let (Some(input), Some(output)) = (input, output)
                && input <= 2_000_000
                && output <= 1_000_000
            {
                record.usage = Some(Usage {
                    input,
                    output,
                    cached: usage
                        .pointer("/prompt_tokens_details/cached_tokens")
                        .or_else(|| usage.pointer("/input_tokens_details/cached_tokens"))
                        .and_then(Value::as_u64)
                        .unwrap_or(0)
                        .min(input),
                });
            }
        }
    }

    fn finish(&mut self, outcome: &str) {
        if self.record.is_none() {
            return;
        }
        if !self.skipped_line {
            let bytes = std::mem::take(&mut self.buffer);
            if self.stream {
                if let Some(data) = bytes.strip_prefix(b"data:") {
                    self.parse(data);
                }
            } else {
                self.parse(&bytes);
            }
        }
        let mut record = self.record.take().expect("active capture");
        record.aborted = matches!(outcome, "disconnected" | "upstream_error");
        record.outcome = if outcome == "complete" && record.status >= 400 {
            "http_error"
        } else {
            outcome
        }
        .to_owned();
        record.duration_ms = self.start.elapsed().as_millis() as u64;
        self.metrics.submit(record);
    }
}

impl Drop for Capture {
    fn drop(&mut self) {
        self.finish("disconnected");
    }
}

struct ObservedBody {
    inner: Body,
    capture: Capture,
}
impl http_body::Body for ObservedBody {
    type Data = axum::body::Bytes;
    type Error = axum::Error;
    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        let frame = Pin::new(&mut this.inner).poll_frame(cx);
        match &frame {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(bytes) = frame.data_ref() {
                    this.capture.consume(bytes);
                }
            }
            Poll::Ready(None) => this.capture.finish("complete"),
            Poll::Ready(Some(Err(_))) => this.capture.finish("upstream_error"),
            Poll::Pending => {}
        }
        frame
    }
}

#[derive(Deserialize)]
pub struct Filter {
    days: Option<i64>,
    model: Option<String>,
}

pub async fn dashboard(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Query(filter): Query<Filter>,
) -> ApiResult<Json<Value>> {
    admin(&app, &headers).await?;
    let days = filter.days.unwrap_or(7);
    if !(1..=SUMMARY_DAYS).contains(&days) || filter.model.as_ref().is_some_and(|m| m.len() > 200) {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(Json(
        app.metrics
            .snapshot(days, filter.model.as_deref())
            .await
            .map_err(internal)?,
    ))
}

#[cfg(test)]
mod tests {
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
        let payload = r#"{"choices":[{"message":{"content":"Synthetic"}}],"usage":{"prompt_tokens":10,"completion_tokens":200},"timings":{"predicted_n":200,"predicted_ms":2000.0,"predicted_per_second":100.0}}"#;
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
        assert_eq!(summary["decode_rate_ms"], 200000.0);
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
                json!({"timings":{"predicted_n":tokens,"predicted_ms":ms,"predicted_per_second":100.0}})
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
}
