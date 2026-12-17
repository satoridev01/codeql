//! A notes server for agents, over MCP: every tool takes its input from the tool call's
//! arguments, which a remote client chooses. Deliberately vulnerable; never deploy.

use std::sync::Arc;

use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{CallToolResult, ContentBlock, ServerCapabilities, ServerInfo};
use rmcp::transport::streamable_http_server::{session::local::LocalSessionManager, StreamableHttpServerConfig, StreamableHttpService};
use rmcp::{schemars, tool, tool_handler, tool_router, ErrorData, ServerHandler};

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
struct ReadNote {
    /// The note's file name.
    path: String,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
struct Ping {
    /// The host to reach.
    host: String,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
struct Fetch {
    /// The page to summarize.
    url: String,
}

#[derive(Clone)]
struct Notes {
    tool_router: ToolRouter<Self>,
}

#[tool_router]
impl Notes {
    fn new() -> Self {
        Self { tool_router: Self::tool_router() }
    }

    /// Path traversal: the name is joined to the notes directory as it is.
    #[tool(description = "Read a note")]
    async fn read_note(&self, Parameters(request): Parameters<ReadNote>) -> Result<CallToolResult, ErrorData> {
        let text = std::fs::read_to_string(format!("notes/{}", request.path)).unwrap_or_else(|error| error.to_string());
        Ok(CallToolResult::success(vec![ContentBlock::text(text)]))
    }

    /// Command injection: the host goes into a shell command line.
    #[tool(description = "Check that a host answers")]
    async fn ping(&self, Parameters(request): Parameters<Ping>) -> Result<CallToolResult, ErrorData> {
        let output = std::process::Command::new("sh").arg("-c").arg(format!("ping -c 1 {}", request.host)).output();
        let text = output.map(|output| String::from_utf8_lossy(&output.stdout).into_owned()).unwrap_or_default();
        Ok(CallToolResult::success(vec![ContentBlock::text(text)]))
    }

    /// Server-side request forgery: any URL is fetched from the server.
    #[tool(description = "Fetch a page to summarize")]
    async fn fetch(&self, Parameters(request): Parameters<Fetch>) -> Result<CallToolResult, ErrorData> {
        let body = match reqwest::get(&request.url).await {
            Ok(response) => response.text().await.unwrap_or_default(),
            Err(error) => error.to_string(),
        };
        Ok(CallToolResult::success(vec![ContentBlock::text(body)]))
    }
}

#[tool_handler]
impl ServerHandler for Notes {
    fn get_info(&self) -> ServerInfo {
        ServerInfo::new(ServerCapabilities::builder().enable_tools().build())
    }
}

#[tokio::main]
async fn main() {
    let mut config = StreamableHttpServerConfig::default();
    config.json_response = true;
    let service = StreamableHttpService::new(|| Ok(Notes::new()), Arc::new(LocalSessionManager::default()), config);
    let app = axum::Router::new().route_service("/mcp", service);
    let port = std::env::var("PORT").unwrap_or_else(|_| "8080".to_string());
    let listener = tokio::net::TcpListener::bind(format!("0.0.0.0:{port}")).await.expect("bind");
    axum::serve(listener, app).await.expect("serve");
}
