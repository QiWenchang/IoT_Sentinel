/**
 * @name dnsmasq DNSSEC pointer difference to copy length (experimental)
 * @description Reports conditional flows from pointer differences to memcpy size within the known affected function.
 * @kind path-problem
 * @problem.severity warning
 * @precision low
 * @id iot/dnsmasq-cve-2020-25683-copy-length
 * @tags security
 *       external/cwe/cwe-122
 */
import cpp
import semmle.code.cpp.ir.dataflow.TaintTracking

module Config implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node node) {
    exists(PointerDiffExpr diff |
      diff.getEnclosingFunction().getName() = "get_rdata" and
      node.asExpr() = diff
    )
  }
  predicate isSink(DataFlow::Node node) {
    exists(FunctionCall call |
      call.getEnclosingFunction().getName() = "get_rdata" and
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
  "A pointer difference may influence the copy length in DNSSEC data handling; bounds and reachability require review."
