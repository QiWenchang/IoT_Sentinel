/**
 * @name Mongoose SSI file content reaches file path (experimental)
 * @description Conditional taint experiment: assumes SSI file content is attacker-controlled; no sanitizer model.
 * @kind path-problem
 * @problem.severity warning
 * @security-severity 6.5
 * @precision low
 * @id iot/mongoose-ssi-file-to-path-experimental
 * @tags security
 *       external/cwe/cwe-022
 */
import cpp
import semmle.code.cpp.ir.dataflow.TaintTracking

module Config implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node node) {
    exists(FunctionCall call |
      call.getTarget().hasGlobalName("fgetc") and
      call.getEnclosingFunction().getName() = "mg_ssi" and
      node.asExpr() = call
    )
  }
  predicate isSink(DataFlow::Node node) {
    exists(FunctionCall call |
      call.getTarget().hasGlobalName("fopen") and
      call.getEnclosingFunction().getName() = "mg_ssi" and
      node.asIndirectExpr() = call.getArgument(0)
    )
  }
  predicate isAdditionalFlowStep(DataFlow::Node input, DataFlow::Node output) {
    exists(FunctionCall call, int i |
      call.getTarget().hasGlobalName("mg_snprintf") and
      call.getEnclosingFunction().getName() = "mg_ssi" and
      i >= 3 and i < call.getNumberOfArguments() and
      input.asIndirectExpr() = call.getArgument(i) and
      output.asDefiningArgument() = call.getArgument(0)
    )
  }
}
module Flow = TaintTracking::Global<Config>;
import Flow::PathGraph
from Flow::PathNode source, Flow::PathNode sink
where Flow::flowPath(source, sink)
select sink.getNode(), source, sink,
  "Conditional candidate: SSI file content may influence this file path."
