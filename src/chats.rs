use std::sync::Arc;

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    routing::get,
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{ApiResult, App, input_or_internal, internal, user};

pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/portal/chats", get(list).post(create))
        .route(
            "/portal/chats/{id}",
            get(read).post(append).put(rename).delete(remove),
        )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Exchange {
    model: String,
    prompt: String,
    answer: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rename {
    title: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Search {
    q: Option<String>,
}

async fn list(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Query(search): Query<Search>,
) -> ApiResult<Json<Value>> {
    let owner = user(&app, &headers).await?;
    let store = app.store.lock().await;
    let chats = match search.q {
        Some(query) => store.search_chats(owner.id, &query).await,
        None => store.chats(owner.id).await,
    };
    Ok(Json(json!(chats.map_err(input_or_internal)?)))
}

async fn read(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let owner = user(&app, &headers).await?;
    let chat = app.store.lock().await.chat(owner.id, &id).await;
    chat.map_err(internal)?
        .map(Json)
        .ok_or(StatusCode::NOT_FOUND)
}

async fn save(
    app: &App,
    headers: &HeaderMap,
    id: Option<&str>,
    input: Exchange,
) -> ApiResult<Json<Value>> {
    let owner = user(app, headers).await?;
    if !app.models.contains(&input.model) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let saved = app
        .store
        .lock()
        .await
        .save_exchange(owner.id, id, &input.model, &input.prompt, &input.answer)
        .await;
    saved
        .map_err(input_or_internal)?
        .map(Json)
        .ok_or(StatusCode::NOT_FOUND)
}

async fn create(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Json(input): Json<Exchange>,
) -> ApiResult<Json<Value>> {
    save(&app, &headers, None, input).await
}

async fn append(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(input): Json<Exchange>,
) -> ApiResult<Json<Value>> {
    save(&app, &headers, Some(&id), input).await
}

async fn rename(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(input): Json<Rename>,
) -> ApiResult<StatusCode> {
    let owner = user(&app, &headers).await?;
    let changed = app
        .store
        .lock()
        .await
        .rename_chat(owner.id, &id, &input.title)
        .await;
    if !changed.map_err(input_or_internal)? {
        return Err(StatusCode::NOT_FOUND);
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn remove(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    let owner = user(&app, &headers).await?;
    let deleted = app.store.lock().await.delete_chat(owner.id, &id).await;
    if !deleted.map_err(internal)? {
        return Err(StatusCode::NOT_FOUND);
    }
    Ok(StatusCode::NO_CONTENT)
}
