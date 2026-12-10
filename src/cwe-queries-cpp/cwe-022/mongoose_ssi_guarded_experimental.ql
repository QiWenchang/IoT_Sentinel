/**
 * @name Mongoose SSI file content reaches file path (experimental)
 * @description Conditional taint experiment with a narrowly scoped Mongoose path-check guard.
 * @kind path-problem
 * @problem.severity warning
 * @security-severity 6.5
 * @precision low
 * @id iot/mongoose-ssi-file-to-path-guarded-experimental
 * @tags security
 *       external/cwe/cwe-022
 */
import cpp
import semmle.code.cpp.ir.dataflow.TaintTracking
import semmle.code.cpp.ir.IR
import semmle.code.cpp.controlflow.IRGuards

predicate validMongoosePath(IRGuardCondition guard, Expr checked, boolean branch) {
  exists(FunctionCall check, FunctionCall wrapper |
    guard.getUnconvertedResultExpression() = check and
    check.getTarget().hasGlobalName("mg_path_is_sane") and
    check.getEnclosingFunction().getName() = "mg_ssi" and
    wrapper = check.getArgument(0) and
    wrapper.getTarget().hasGlobalName(["mg_str", "mg_str_s"]) and
    checked = wrapper.getArgument(0) and
    branch = true
  )
}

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
  predicate isBarrier(DataFlow::Node node) {
    node = DataFlow::BarrierGuard<validMongoosePath/3>::getAnIndirectBarrierNode(1)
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
