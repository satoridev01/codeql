//! Deliberately vulnerable actix-web service used as a RustSpector fixture.
//!
//! It covers the route shapes the axum fixture does not: attribute-macro routes, a scope
//! prefix, a resource registered by a method call, a path-segment input, a form body and a
//! sink that deletes.
//!
//! Never deploy this program.

use std::process::Command;

use actix_web::{delete, get, post, web, App, HttpResponse, HttpServer, Responder};
use serde::Deserialize;

#[derive(Deserialize)]
struct RunParams {
    tool: String,
}

#[derive(Deserialize)]
struct ReportForm {
    name: String,
    content: String,
}

#[get("/health")]
async fn health() -> impl Responder {
    HttpResponse::Ok().body("ok")
}

/// CWE-22 (read): the tail segment is joined to the served directory unchecked.
#[get("/static/{name:.*}")]
async fn static_file(name: web::Path<String>) -> impl Responder {
    let path = std::path::Path::new("static").join(name.into_inner());
    match std::fs::read_to_string(path) {
        Ok(body) => HttpResponse::Ok().body(body),
        Err(_) => HttpResponse::NotFound().finish(),
    }
}

/// CWE-78: the parameter is the program that is executed.
async fn run_tool(params: web::Query<RunParams>) -> impl Responder {
    let params = params.into_inner();
    match Command::new(&params.tool).arg("--version").output() {
        Ok(output) => HttpResponse::Ok().body(output.stdout),
        Err(_) => HttpResponse::BadRequest().finish(),
    }
}

/// The same flaw, reading the field through the extractor's `Deref` instead of
/// `into_inner()`. Upstream CodeQL loses the taint at a field read through an implicit
/// `Deref`; this branch's taint step for it is what makes this flow reported.
async fn run_tool_by_deref(params: web::Query<RunParams>) -> impl Responder {
    match Command::new(&params.tool).arg("--version").output() {
        Ok(output) => HttpResponse::Ok().body(output.stdout),
        Err(_) => HttpResponse::BadRequest().finish(),
    }
}

/// CWE-22 / CWE-73 (write): the form's name chooses the file that is written.
#[post("/reports")]
async fn save_report(form: web::Form<ReportForm>) -> impl Responder {
    let form = form.into_inner();
    let path = std::path::Path::new("reports").join(&form.name);
    match std::fs::write(path, form.content.as_bytes()) {
        Ok(()) => HttpResponse::Ok().body("saved"),
        Err(_) => HttpResponse::InternalServerError().finish(),
    }
}

/// CWE-22 (delete): the segment chooses the file that is removed.
#[delete("/reports/{name}")]
async fn delete_report(name: web::Path<String>) -> impl Responder {
    let path = std::path::Path::new("reports").join(name.into_inner());
    match std::fs::remove_file(path) {
        Ok(()) => HttpResponse::Ok().body("deleted"),
        Err(_) => HttpResponse::NotFound().finish(),
    }
}

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    std::fs::create_dir_all("reports")?;
    let port = std::env::var("PORT")
        .ok()
        .and_then(|value| value.parse::<u16>().ok())
        .unwrap_or(8080);
    HttpServer::new(|| {
        App::new()
            .service(health)
            .service(static_file)
            .service(
                web::scope("/api")
                    .service(save_report)
                    .service(delete_report)
                    .route("/run", web::get().to(run_tool))
                    .route("/run-legacy", web::get().to(run_tool_by_deref)),
            )
    })
    .bind(("0.0.0.0", port))?
    .run()
    .await
}
