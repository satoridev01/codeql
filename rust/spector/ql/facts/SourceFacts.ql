/**
 * @name Spector source facts
 * @description Lists every source of untrusted data in the project's own code with its threat
 *              model, including the ones the active threat models leave out. The spector
 *              adapter uses this to tell how a source can be reached from outside.
 * @kind problem
 * @problem.severity recommendation
 * @id rust/spector/source-facts
 * @tags spector
 */

import rust
import codeql.rust.dataflow.DataFlow
import codeql.rust.Concepts

from ThreatModelSource source, string active
where
  source.getLocation().fromSource() and
  if source instanceof ActiveThreatModelSource then active = "true" else active = "false"
select source,
  "model=" + source.getThreatModel() + ";type=" + source.getSourceType() + ";active=" + active
