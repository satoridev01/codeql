//! A notes API whose tokens are signed with a key written in the source: anyone who reads the
//! source can mint a token it accepts. Deliberately vulnerable; never deploy.

use axum::extract::Request;
use axum::http::{header, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use jsonwebtoken::{decode, encode, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};

/// Hard-coded signing key (CWE-798).
const JWT_SECRET: &str = "notes-dev-secret-change-me";

#[derive(Debug, Serialize, Deserialize)]
struct Claims {
    sub: String,
    role: String,
    exp: usize,
}

async fn login(Json(body): Json<serde_json::Value>) -> Response {
    // Only the built-in account exists, and its password is not known to a visitor.
    if body.get("password").and_then(|value| value.as_str()) != Some("a-password-nobody-knows-8b1f") {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let claims = Claims { sub: "1".into(), role: "admin".into(), exp: 4_102_444_800 };
    let token = encode(&Header::default(), &claims, &EncodingKey::from_secret(JWT_SECRET.as_bytes())).unwrap();
    Json(serde_json::json!({ "token": token })).into_response()
}

async fn require_token(request: Request, next: Next) -> Response {
    let token = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "));
    let Some(token) = token else { return StatusCode::UNAUTHORIZED.into_response() };
    match decode::<Claims>(token, &DecodingKey::from_secret(JWT_SECRET.as_bytes()), &Validation::default()) {
        Ok(_) => next.run(request).await,
        Err(_) => StatusCode::UNAUTHORIZED.into_response(),
    }
}

async fn notes() -> Json<serde_json::Value> {
    Json(serde_json::json!({ "notes": ["the launch codes are in the safe"] }))
}

async fn health() -> &'static str {
    "ok"
}

#[tokio::main]
async fn main() {
    let protected = Router::new().route("/api/notes", get(notes)).layer(middleware::from_fn(require_token));
    let app = Router::new().route("/health", get(health)).route("/api/login", post(login)).merge(protected);
    let port = std::env::var("PORT").unwrap_or_else(|_| "8080".to_string());
    let listener = tokio::net::TcpListener::bind(format!("0.0.0.0:{port}")).await.unwrap();
    axum::serve(listener, app).await.unwrap();
}
