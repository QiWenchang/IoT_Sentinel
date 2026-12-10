/**
 * @name WPA and hostapd CLI event to shell command (experimental)
 * @description Conditional action-script candidate flow from a control-socket receive buffer to system.
 * @kind path-problem
 * @problem.severity warning
 * @security-severity 7.5
 * @precision low
 * @id iot/wpa-cve-2014-3686-control-event
 * @tags security
 *       external/cwe/cwe-078
 */
import cpp
import semmle.code.cpp.ir.dataflow.TaintTracking

module Config implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node node) {
    exists(FunctionCall call |
      call.getTarget().hasGlobalName("wpa_ctrl_recv") and
      call.getEnclosingFunction().getName() in ["hostapd_cli_recv_pending", "wpa_cli_recv_pending"] and
      node.asDefiningArgument() = call.getArgument(1)
    )
  }
  predicate isSink(DataFlow::Node node) {
    exists(FunctionCall call |
      call.getTarget().hasGlobalName("system") and
      call.getEnclosingFunction().getName() in ["hostapd_cli_exec", "wpa_cli_exec"] and
      node.asIndirectExpr() = call.getArgument(0)
    )
  }
}
module Flow = TaintTracking::Global<Config>;
import Flow::PathGraph
from Flow::PathNode source, Flow::PathNode sink
where Flow::flowPath(source, sink)
select sink.getNode(), source, sink,
  "Conditional candidate: a control event may flow to a shell command when action scripts are enabled."
