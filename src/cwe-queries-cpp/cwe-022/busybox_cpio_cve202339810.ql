/**
 * @name BusyBox archive entry name reaches extraction path (experimental)
 * @description Conditional path experiment for archive file names; path normalization is treated as propagation, not a sanitizer.
 * @kind path-problem
 * @problem.severity warning
 * @security-severity 6.5
 * @precision low
 * @id iot/busybox-archive-name-to-open-experimental
 * @tags security
 *       external/cwe/cwe-022
 */
import cpp
import semmle.code.cpp.ir.dataflow.TaintTracking

module Config implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node node) {
    exists(FieldAccess access |
      access.getEnclosingFunction().getName() = "data_extract_all" and
      access.getTarget().getName() = "name" and
      access.getTarget().getDeclaringType().getName() = "file_header_t" and
      node.asIndirectExpr() = access
    )
  }
  predicate isSink(DataFlow::Node node) {
    exists(FunctionCall call |
      call.getEnclosingFunction().getName() = "data_extract_all" and
      call.getTarget().hasGlobalName("xopen3") and
      node.asIndirectExpr() = call.getArgument(0)
    )
  }
  predicate isAdditionalFlowStep(DataFlow::Node input, DataFlow::Node output) {
    exists(FunctionCall call |
      call.getTarget().hasGlobalName("strip_unsafe_prefix") and
      input.asIndirectExpr() = call.getArgument(0) and output.asIndirectExpr() = call
    )
  }
}
module Flow = TaintTracking::Global<Config>;
import Flow::PathGraph
from Flow::PathNode source, Flow::PathNode sink
where Flow::flowPath(source, sink)
select sink.getNode(), source, sink,
  "Conditional candidate: archive entry name may reach file creation; path checks are not modeled."
