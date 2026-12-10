/**
 * @name CivetWeb upload path with extended callback flow (experimental)
 * @description Conditional may-flow with callback-object evidence, field assignments and cross-function taint; no sanitizer model.
 * @kind path-problem
 * @problem.severity warning
 * @security-severity 7.5
 * @precision low
 * @id iot/civetweb-upload-filename-extended
 * @tags security
 *       external/cwe/cwe-022
 */
import cpp
import semmle.code.cpp.ir.dataflow.TaintTracking
import CallbackEvidenceExtended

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
    evidencedCallbackStep(input, output)
  }
}
module Flow = TaintTracking::Global<Config>;
import Flow::PathGraph
from Flow::PathNode source, Flow::PathNode sink
where Flow::flowPath(source, sink)
select sink.getNode(), source, sink, "Conditional upload path with extended callback-flow evidence."
