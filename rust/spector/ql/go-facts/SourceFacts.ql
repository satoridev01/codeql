/**
 * @name Spector source facts
 * @description Lists every source of untrusted data in the project's own code with its threat
 *              model, and every read that pins down which request input it is: the kind
 *              (query, path, form, json, header, cookie, body, ...) and the name. The spector
 *              adapter matches these against the steps of a flow to fill the right input.
 * @kind problem
 * @problem.severity recommendation
 * @id go/spector/source-facts
 * @tags spector
 */

import go
import GoSpector

/** Gets the span of the innermost function containing `n`, or "" at package level. */
string fn(DataFlow::Node n) {
  result = Spector::span(Spector::enclosingFunction(n).getLocation())
  or
  not exists(Spector::enclosingFunction(n)) and result = ""
}

/**
 * Gets the spans of the route handlers from which the code holding `n` may run, joined by ",".
 * The adapter uses this when no step of a flow lies inside a handler (a source and sink both in
 * a helper the handler calls).
 */
string handlers(DataFlow::Node n) {
  result =
    concat(string h |
      h = Spector::span(Spector::handlerReaching(Spector::enclosingFunction(n)).getLocation())
    |
      h, ","
    )
}

from
  DataFlow::Node at, DataFlow::Node src, string model, string active, string role, string kind,
  string name, string api, string pref
where
  Spector::source(src, model) and
  exists(at.getFile().getRelativePath()) and
  (if src instanceof ActiveThreatModelSource then active = "true" else active = "false") and
  (
    exists(int r | Spector::input(at, src, kind, name, api, r) | pref = r.toString()) and
    (if at = src then role = "source" else role = "access")
    or
    Spector::unclassified(src, api) and
    at = src and
    role = "source" and
    kind = "other" and
    name = "" and
    pref = "0"
  )
select at,
  "model=" + model + ";active=" + active + ";role=" + role + ";kind=" + kind + ";name=" +
    Spector::esc(name) + ";pref=" + pref + ";api=" + api + ";src=" +
    Spector::span(src.getLocation()) + ";fn=" + fn(at) + ";handlers=" + handlers(at)
