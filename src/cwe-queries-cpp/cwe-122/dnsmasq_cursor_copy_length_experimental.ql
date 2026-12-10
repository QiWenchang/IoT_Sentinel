/**
 * @name dnsmasq parser cursor may influence a copy length
 * @description Conditional flow from a manually selected parser output to a copy length.
 * @kind path-problem
 * @problem.severity warning
 * @precision low
 * @id iot/dnsmasq-cursor-to-copy-length
 * @tags security
 *       external/cwe/cwe-122
 */
import cpp
import semmle.code.cpp.ir.dataflow.TaintTracking
module Config implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node node) {
    exists(FunctionCall call |
      call.getTarget().hasGlobalName("extract_name") and
      node.asDefiningArgument(1) = call.getArgument(2)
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
select sink.getNode(), source, sink,
  "A parser cursor may influence a copy length; input control, destination and bounds require review."
