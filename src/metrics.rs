mod history;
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
    tokens: u64,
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
    decode_tokens: u64,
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
            self.decode_tokens += decode.tokens;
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

// Keep structure, remove quoted values and common credential, address, and identifier forms.
pub fn redact(input: &str) -> String {
    let input: String = input.chars().take(4096).collect();
    let mut output = String::new();
    for line in input.lines().take(12) {
        let lower = line.to_lowercase();
        if [
            "authorization",
            "bearer ",
            "api_key",
            "api key",
            "password",
            "secret",
            "credential",
            "private key",
            "access_token",
            "token=",
            "token:",
            "pin:",
        ]
        .iter()
        .any(|word| lower.contains(word))
        {
            output.push_str("[sensitive line removed]\n");
            continue;
        }
        let mut quoted = None;
        let mut escaped = false;
        for token in line.split_whitespace() {
            if output.len() >= 1_000 {
                break;
            }
            let mut clean = String::new();
            let mut previous = None;
            for (index, character) in token.char_indices() {
                if let Some(delimiter) = quoted {
                    if escaped {
                        escaped = false;
                    } else if character == '\\' {
                        escaped = true;
                    } else if character == delimiter {
                        quoted = None;
                    }
                } else if matches!(character, '\'' | '"' | '`')
                    && !(character == '\''
                        && previous.is_some_and(char::is_alphanumeric)
                        && ["s", "t", "re", "ve", "d", "ll", "m"].iter().any(|suffix| {
                            suffix.eq_ignore_ascii_case(
                                token[index + 1..].trim_end_matches(['.', ',', '?', '!', ';', ':']),
                            )
                        }))
                {
                    quoted = Some(character);
                    clean.push_str("[value]");
                } else {
                    clean.push(character);
                }
                previous = Some(character);
            }
            if clean.contains('@')
                || clean.contains("://")
                || clean.contains('/')
                || clean.contains('\\')
                || clean.len() > 40
                || clean.chars().filter(char::is_ascii_alphanumeric).count() >= 24
                || clean.chars().filter(char::is_ascii_digit).count() >= 4
                || ["ai_", "sk-", "ghp_", "github_pat_", "AKIA", "eyJ"]
                    .iter()
                    .any(|prefix| clean.contains(prefix))
            {
                clean = "[value]".into();
            }
            if !clean.is_empty() {
                output.push_str(&clean);
                output.push(' ');
            }
        }
        output.push('\n');
        if output.len() >= 1_000 {
            break;
        }
    }
    let mut output = output.trim().to_owned();
    while output.len() > 1_024 {
        output.pop();
    }
    output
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
            && let (Some(tokens), Some(ms)) = (
                timing.get("predicted_n").and_then(Value::as_u64),
                timing.get("predicted_ms").and_then(Value::as_f64),
            )
            && tokens > 0
            && tokens <= 1_000_000
            && ms.is_finite()
            && ms > 0.0
            && ms <= 86_400_000.0
        {
            record.decode = Some(Decode { tokens, ms });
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
mod tests;
