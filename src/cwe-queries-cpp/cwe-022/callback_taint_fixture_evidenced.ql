/**
 * @name IoT callback path fixture with inferred callback flow
 * @description Experimental callback flow inferred from registered target and local taint, not a safety proof.
 * @kind path-problem
 * @problem.severity warning
 * @security-severity 6.0
 * @precision low
 * @id iot/callback-taint-fixture-evidenced
 * @tags security
 *       external/cwe/cwe-022
 */
import cpp
import semmle.code.cpp.ir.dataflow.TaintTracking
import CallbackEvidence

module Config implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node node) {
    exists(FunctionCall call |
      call.getTarget().hasGlobalName("iot_request") and node.asIndirectExpr() = call
    )
  }
  predicate isSink(DataFlow::Node node) {
    exists(FunctionCall call |
      call.getTarget().hasGlobalName("fopen") and node.asIndirectExpr() = call.getArgument(0)
    )
  }
  predicate isAdditionalFlowStep(DataFlow::Node input, DataFlow::Node output) {
    evidencedCallbackStep(input, output)
  }
}
module Flow = TaintTracking::Global<Config>;
import Flow::PathGraph
from Flow::PathNode source, Flow::PathNode sink
where Flow::flowPath(source, sink)
select sink.getNode(), source, sink, "Input may reach a file path through an evidenced callback."
