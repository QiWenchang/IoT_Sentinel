/**
 * @name Fixture request data reaches shell command
 * @description Tracks a fixture request return value or recv output buffer to a shell command.
 * @kind path-problem
 * @problem.severity warning
 * @security-severity 8.0
 * @precision medium
 * @id iot/cpp-seed-command-injection
 * @tags security
 *       external/cwe/cwe-078
 */
import cpp
import semmle.code.cpp.ir.dataflow.TaintTracking

module Config implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node node) {
    exists(FunctionCall call |
      call.getTarget().getName() = "iot_get_request_param" and
      node.asIndirectExpr() = call
    )
    or
    exists(FunctionCall call |
      call.getTarget().hasGlobalName("recv") and
      node.asDefiningArgument() = call.getArgument(1)
    )
  }
  predicate isSink(DataFlow::Node node) {
    exists(FunctionCall call |
      call.getTarget().hasGlobalName("system") and
      node.asIndirectExpr() = call.getArgument(0)
    )
  }
}
module Flow = TaintTracking::Global<Config>;
import Flow::PathGraph
from Flow::PathNode source, Flow::PathNode sink
where Flow::flowPath(source, sink)
select sink.getNode(), source, sink, "Request data can reach this shell command."
