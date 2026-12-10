use std::{collections::BTreeMap, sync::Arc};

use axum::{
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode},
};
use serde::Deserialize;

use super::{Record, redact};
use crate::{ApiResult, App, credential, internal, store};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApplicationTrace {
    request_id: Option<String>,
    model: String,
    operation: Operation,
    duration_ms: u64,
    status: TraceStatus,
    prompt: String,
    eql: String,
    phases_ms: BTreeMap<String, u64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Operation {
    ReportDraft,
    ChatTurn,
    DatabaseDecision,
    ReportQuestion,
}
impl Operation {
    fn name(&self) -> &'static str {
        match self {
            Self::ReportDraft => "application_report_draft",
            Self::ChatTurn => "application_chat_turn",
            Self::DatabaseDecision => "application_database_decision",
            Self::ReportQuestion => "application_report_question",
        }
    }
}
#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum TraceStatus {
    Ready,
    Clarification,
    Error,
}

pub async fn ingest(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<StatusCode> {
    let raw = credential(&headers)
        .filter(|key| key.starts_with("ai_"))
        .ok_or(StatusCode::UNAUTHORIZED)?;
    let (user, restricted) = app
        .store
        .lock()
        .await
        .authenticate_key(raw)
        .await
        .map_err(internal)?
        .ok_or(StatusCode::UNAUTHORIZED)?;
    if !app.metrics.allow_telemetry(user.id).await {
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }
    if !headers
        .get("content-type")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|value| value.trim().eq_ignore_ascii_case("application/json"))
    {
        return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    let trace: ApplicationTrace =
        serde_json::from_slice(&body).map_err(|_| StatusCode::UNPROCESSABLE_ENTITY)?;
    if trace.prompt.len() > 4_000
        || trace.eql.len() > 8_192
        || trace.duration_ms > 1_200_000
        || trace
            .phases_ms
            .values()
            .try_fold(0_u64, |sum, value| sum.checked_add(*value))
            .is_none_or(|sum| sum > trace.duration_ms)
        || trace.phases_ms.len() > 6
        || trace.phases_ms.iter().any(|(name, ms)| {
            !matches!(
                name.as_str(),
                "catalog" | "model" | "validation" | "tools" | "network" | "queue"
            ) || *ms > trace.duration_ms
        })
        || !app.models.iter().any(|model| model == &trace.model)
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let parent = trace
        .request_id
        .map(|id| uuid::Uuid::parse_str(&id).map(|id| id.to_string()))
        .transpose()
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    let record = Record {
        id: uuid::Uuid::new_v4().to_string(),
        at: store::now(),
        model: trace.model,
        operation: trace.operation.name().into(),
        policy: if restricted { "restricted" } else { "general" }.into(),
        status: if matches!(trace.status, TraceStatus::Error) {
            500
        } else {
            200
        },
        aborted: false,
        outcome: match trace.status {
            TraceStatus::Ready => "complete",
            TraceStatus::Clarification => "clarification",
            TraceStatus::Error => "application_error",
        }
        .into(),
        duration_ms: trace.duration_ms,
        first_byte_ms: None,
        first_content_ms: None,
        response_bytes: 0,
        usage: None,
        decode: None,
        prompt: redact(&trace.prompt),
        source: "application".into(),
        parent_request_id: parent,
        eql: redact(&trace.eql),
        phases_ms: trace.phases_ms,
    };
    app.metrics.submit(record);
    Ok(StatusCode::ACCEPTED)
}
