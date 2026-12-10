/**
 * @name Fixture input may influence a copy length
 * @description A data-dependent copy length is a candidate, not proof of heap overflow.
 * @kind path-problem
 * @problem.severity warning
 * @precision low
 * @id iot/cpp-candidate-copy-length
 * @tags security
 *       external/cwe/cwe-122
 */
import cpp
import semmle.code.cpp.ir.dataflow.TaintTracking
module Config implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node node) {
    exists(FunctionCall call |
      call.getTarget().hasGlobalName("iot_get_request_length") and
      node.asExpr() = call
    )
    or
    exists(FunctionCall call |
      call.getTarget().hasGlobalName("recv") and
      node.asDefiningArgument() = call.getArgument(1)
    )
  }
  predicate isSink(DataFlow::Node node) {
    exists(FunctionCall call |
      call.getTarget().hasGlobalName("memcpy") and
      node.asExpr() = call.getArgument(2)
    )
  }
}
module Flow = TaintTracking::Global<Config>;
import Flow::PathGraph
from Flow::PathNode source, Flow::PathNode sink
where Flow::flowPath(source, sink)
select sink.getNode(), source, sink, "Input may influence this copy length; allocation and bounds require review."
