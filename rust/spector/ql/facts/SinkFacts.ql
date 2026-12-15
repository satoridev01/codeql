/**
 * @name Spector sink facts
 * @description Lists every flow sink in the project's own code that a security query can
 *              report, with the function its value is passed to. The spector adapter uses
 *              this to name the sink API of a finding and to tell a read from a write.
 * @kind problem
 * @problem.severity recommendation
 * @id rust/spector/sink-facts
 * @tags spector
 */

import rust
import codeql.rust.dataflow.DataFlow
import codeql.rust.Concepts
private import codeql.rust.dataflow.internal.Node as Node
// Import every query extension file, so that all extensions of `QuerySink` are found.
private import codeql.rust.security.regex.RegexInjectionExtensions
private import codeql.rust.security.AccessInvalidPointerExtensions
private import codeql.rust.security.CleartextLoggingExtensions
private import codeql.rust.security.CleartextStorageDatabaseExtensions
private import codeql.rust.security.CleartextTransmissionExtensions
// Both of these declare a `SanitizerGuard` module, so they are imported under their own names.
private import codeql.rust.security.CommandInjectionExtensions as CommandInjectionExtensions
private import codeql.rust.security.DisabledCertificateCheckExtensions
private import codeql.rust.security.HardcodedCryptographicValueExtensions
private import codeql.rust.security.InsecureCookieExtensions
private import codeql.rust.security.LogInjectionExtensions
private import codeql.rust.security.RequestForgeryExtensions
private import codeql.rust.security.SqlInjectionExtensions
private import codeql.rust.security.TaintedPathExtensions as TaintedPathExtensions
private import codeql.rust.security.UncontrolledAllocationSizeExtensions
private import codeql.rust.security.UnsafeDeserializationExtensions
private import codeql.rust.security.UseOfHttpExtensions
private import codeql.rust.security.WeakSensitiveDataHashingExtensions
private import codeql.rust.security.XssExtensions

/** Gets the canonical path of the function that `sink` passes its value to. */
private string calleeOf(QuerySink sink) {
  // A sink that a QL class places on the argument expression itself.
  exists(Call call | sink.asExpr() = call.getAnArgument() |
    result = call.getStaticTarget().getCanonicalPath()
  )
  or
  // A sink that a models-as-data row defines: the node stands for the modelled function.
  result = sink.(Node::FlowSummaryNode).getSinkElement().getCanonicalPath()
}

from QuerySink sink, string callee
where
  sink.getLocation().fromSource() and
  (
    callee = calleeOf(sink)
    or
    not exists(calleeOf(sink)) and callee = ""
  )
select sink,
  "callee=" + callee + ";kinds=" +
    concat(string kind | kind = sink.getSinkType() | kind, "," order by kind)
