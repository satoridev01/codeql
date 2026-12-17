/**
 * @name Spector entry facts
 * @description Lists every HTTP route the project registers, with its method, its full path
 *              template behind every group and mount prefix, and the function that serves it.
 *              The spector adapter uses this to name the request that reaches a source.
 * @kind problem
 * @problem.severity recommendation
 * @id go/spector/entry-facts
 * @tags spector
 */

import go
import GoSpector

from
  DataFlow::CallNode reg, string fw, string method, string host, string written,
  DataFlow::Node arg, string role, string path, string resolved, string handler, string name,
  string constant
where
  Spector::route(reg, fw, method, host, written, arg, role) and
  exists(reg.getFile().getRelativePath()) and
  path = Spector::fullPath(reg, written, resolved) and
  // A part of the path that is not a constant is written `<expr>`.
  (if path.matches("%<%>%") then constant = "false" else constant = "true") and
  (
    exists(FuncDef f | f = Spector::handlerFunc(arg) |
      handler = Spector::span(f.getLocation()) and name = Spector::funcName(f)
    )
    or
    not exists(Spector::handlerFunc(arg)) and handler = "" and name = arg.toString()
  )
select reg,
  "framework=" + fw + ";method=" + method + ";path=" + Spector::esc(path) + ";host=" +
    Spector::esc(host) + ";handler=" + handler + ";handler_name=" + Spector::esc(name) + ";role=" +
    role + ";prefix_resolved=" + resolved + ";path_const=" + constant + ";written=" +
    Spector::esc(written)
