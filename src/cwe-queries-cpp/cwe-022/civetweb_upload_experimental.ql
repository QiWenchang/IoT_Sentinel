/**
 * @name CivetWeb decoded upload filename reaches file path (experimental)
 * @description Conditional callback-flow experiment; assumes filename to output-path propagation and ignores sanitizers.
 * @kind path-problem
 * @problem.severity warning
 * @security-severity 7.5
 * @precision low
 * @id iot/civetweb-upload-filename-experimental
 * @tags security
 *       external/cwe/cwe-022
 */
import cpp
import semmle.code.cpp.ir.dataflow.TaintTracking

module Config implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node node) {
    exists(FunctionCall call |
      call.getTarget().hasGlobalName("mg_url_decode") and
      call.getEnclosingFunction().getName() = "url_encoded_field_found" and
      call.getArgument(2).toString() = "filename_dec" and
      node.asDefiningArgument() = call.getArgument(2)
    )
  }
  predicate isSink(DataFlow::Node node) {
    exists(FunctionCall call |
      call.getTarget().hasGlobalName("mg_fopen") and
      call.getEnclosingFunction().getName() = "mg_handle_form_request" and
      node.asIndirectExpr() = call.getArgument(1)
    )
  }
  predicate isAdditionalFlowStep(DataFlow::Node input, DataFlow::Node output) {
    exists(VariableCall call |
      call.getEnclosingFunction().getName() = "url_encoded_field_found" and
      call.getVariable().getName() = "field_found" and
      call.getNumberOfArguments() = 5 and
      input.asIndirectExpr() = call.getArgument(1) and
      output.asDefiningArgument() = call.getArgument(2)
    )
  }
}
module Flow = TaintTracking::Global<Config>;
import Flow::PathGraph
from Flow::PathNode source, Flow::PathNode sink
where Flow::flowPath(source, sink)
select sink.getNode(), source, sink,
  "Conditional candidate: a callback may copy the decoded filename into an upload path."
