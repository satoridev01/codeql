/**
 * Provides modeling for `rmcp`, the Rust SDK of the Model Context Protocol.
 */

private import rust
private import codeql.rust.Concepts

/**
 * The arguments of an MCP tool call, bound by a `#[tool]` handler's `Parameters(..)` pattern
 * (`async fn read(&self, Parameters(request): Parameters<ReadRequest>)`): a remote client
 * chooses them.
 */
private class RmcpToolParameters extends RemoteSource::Range {
  RmcpToolParameters() {
    exists(TupleStructPat param |
      this.asPat() = param.getAField() and
      param.getStruct().getCanonicalPath().matches("rmcp::%::Parameters")
    )
  }
}
