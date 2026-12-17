/**
 * @name Spector sink facts
 * @description Lists every flow sink in the project's own code that a security query can
 *              report, with the function its value is passed to. The spector adapter uses
 *              this to name the sink API of a finding and to tell a read from a write.
 * @kind problem
 * @problem.severity recommendation
 * @id go/spector/sink-facts
 * @tags spector
 */

import go
private import semmle.go.dataflow.ExternalFlow as ExternalFlow
private import semmle.go.security.CommandInjectionCustomizations
private import semmle.go.security.LogInjectionCustomizations
private import semmle.go.security.OpenUrlRedirectCustomizations
private import semmle.go.security.ReflectedXssCustomizations
private import semmle.go.security.RequestForgeryCustomizations
private import semmle.go.security.SqlInjectionCustomizations
private import semmle.go.security.StoredXssCustomizations
private import semmle.go.security.StringBreakCustomizations
private import semmle.go.security.TaintedPathCustomizations
private import semmle.go.security.UncontrolledAllocationSizeCustomizations
private import semmle.go.security.XPathInjectionCustomizations
private import semmle.go.security.ZipSlipCustomizations
import GoSpector

/** Gets the kind of a sink `n` is, after the query that reports it. */
string sinkKind(DataFlow::Node n) {
  n instanceof CommandInjection::Sink and result = "command-injection"
  or
  n instanceof LogInjection::Sink and result = "log-injection"
  or
  n instanceof OpenUrlRedirect::Sink and result = "url-redirection"
  or
  n instanceof ReflectedXss::Sink and result = "xss"
  or
  n instanceof RequestForgery::Sink and result = "request-forgery"
  or
  n instanceof SqlInjection::Sink and result = "sql-injection"
  or
  n instanceof StoredXss::Sink and result = "stored-xss"
  or
  n instanceof StringBreak::Sink and result = "string-break"
  or
  n instanceof TaintedPath::Sink and result = "path-injection"
  or
  n instanceof UncontrolledAllocationSize::Sink and result = "allocation-size"
  or
  n instanceof XPathInjection::Sink and result = "xpath-injection"
  or
  n instanceof ZipSlip::Sink and result = "zipslip"
  or
  ExternalFlow::sinkNode(n, result)
}

/** Gets the qualified name of the function that `sink` passes its value to. */
string calleeOf(DataFlow::Node sink) {
  exists(DataFlow::CallNode call |
    sink = [call.getASyntacticArgument(), call.getAnArgument(), call.getReceiver()]
  |
    result = call.getTarget().getQualifiedName()
  )
}

/** Gets the span of the innermost function containing `n`, or "" at package level. */
string fn(DataFlow::Node n) {
  result = Spector::span(Spector::enclosingFunction(n).getLocation())
  or
  not exists(Spector::enclosingFunction(n)) and result = ""
}

/**
 * Gets the request inputs whose reads taint `sink` within one function, as
 * `kind:name@source-span` joined by `|`: named reads first, then reads that narrow a source
 * (`r.URL.Path`) before the source itself (`r.URL`), then by preference. A path explanation
 * collapses local steps, so the read that names the input (`vars["id"]`, `req.Term`) is often
 * not one of its steps; this field names it anyway.
 */
string inputs(DataFlow::Node sink) {
  result =
    concat(string entry, int key |
      entry = inputEntry(sink, _) and key = min(int k | entry = inputEntry(sink, k))
    |
      entry, "|" order by key, entry
    )
}

/** Gets one entry of `inputs(sink)`, with its sort key. */
private string inputEntry(DataFlow::Node sink, int key) {
  exists(DataFlow::Node at, DataFlow::Node src, string kind, string name, int pref, int k1, int k2 |
    Spector::input(at, src, kind, name, _, pref) and
    TaintTracking::localTaint(at, sink) and
    (if name = "" then k1 = 100 else k1 = 0) and
    (if at = src then k2 = 10 else k2 = 0) and
    key = k1 + k2 + pref and
    result = kind + ":" + Spector::esc(name) + "@" + Spector::span(src.getLocation())
  )
}

from DataFlow::Node sink, string callee
where
  exists(sinkKind(sink)) and
  exists(sink.getFile().getRelativePath()) and
  (
    callee = calleeOf(sink)
    or
    not exists(calleeOf(sink)) and callee = ""
  )
select sink,
  "callee=" + callee + ";kinds=" + concat(string kind | kind = sinkKind(sink) | kind, ",") +
    ";inputs=" + inputs(sink) + ";fn=" + fn(sink)
