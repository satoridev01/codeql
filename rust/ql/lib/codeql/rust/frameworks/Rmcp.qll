/**
 * Provides modeling for `rmcp`, the Rust SDK of the Model Context Protocol.
 */

private import rust
private import codeql.rust.Concepts

/**
 * A `Parameters(..)` pattern of a `#[tool]` handler
 * (`async fn read(&self, Parameters(request): Parameters<ReadRequest>)`): it binds the
 * arguments of an MCP tool call, which a remote client chooses.
 */
private TupleStructPat rmcpToolParameters() {
  result.getStruct().getCanonicalPath().matches("rmcp::%::Parameters")
}

/**
 * A use of a variable a tool handler's `Parameters(..)` pattern binds, whole or destructured
 * (`Parameters(request)`, `Parameters(ReadRequest { path })`). The uses are the sources: a tool
 * handler is `async`, and a source on the pattern itself does not reach the body.
 */
private class RmcpToolArgument extends RemoteSource::Range {
  RmcpToolArgument() {
    exists(Variable v |
      v.getPat().getParentNode+() = rmcpToolParameters() and
      this.asExpr() = v.getAnAccess()
    )
  }
}
