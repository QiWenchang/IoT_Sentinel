/**
 * @name CivetWeb decoded upload filename reaches file path (unmodeled callback)
 * @description Baseline omits application callback flow and does not model sanitizers.
 * @kind path-problem
 * @problem.severity warning
 * @security-severity 7.5
 * @precision low
 * @id iot/civetweb-upload-filename-unmodeled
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
}
module Flow = TaintTracking::Global<Config>;
import Flow::PathGraph
from Flow::PathNode source, Flow::PathNode sink
where Flow::flowPath(source, sink)
select sink.getNode(), source, sink,
  "Conditional candidate: decoded filename may reach an upload path."
