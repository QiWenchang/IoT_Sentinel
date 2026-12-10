/**
 * @name IoT callback propagation fixture
 * @description Evaluate inferred callback steps with separate and shared call-site controls.
 * @kind path-problem
 * @problem.severity warning
 * @precision low
 * @id iot/callback-propagation-fixture
 */
import cpp
import semmle.code.cpp.ir.dataflow.TaintTracking
import CallbackFlow

module Config implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node node) {
    exists(Parameter p |
      p.getIndex() = 0 and
      p.getFunction().getName() in ["invoke_copy", "invoke_constant", "invoke_constant_shared", "unrelated"] and
      node.asParameter(1) = p
    )
  }
  predicate isSink(DataFlow::Node node) {
    exists(FunctionCall call |
      call.getTarget().hasGlobalName("fopen") and node.asIndirectExpr() = call.getArgument(0)
    )
  }
  predicate isAdditionalFlowStep(DataFlow::Node input, DataFlow::Node output) {
    inferredCallbackStep(input, output)
  }
}
module Flow = TaintTracking::Global<Config>;
import Flow::PathGraph
from Flow::PathNode source, Flow::PathNode sink
where Flow::flowPath(source, sink)
select sink.getNode(), source, sink,
  "Conditional fixture candidate from a callback parameter."
