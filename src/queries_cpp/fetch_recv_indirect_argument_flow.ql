/**
 * @name IoT recv buffer to indirect-call argument evidence
 * @description Diagnostic may-taint flow without assuming callback registration or vulnerability.
 * @kind table
 * @id iot/cpp-recv-indirect-argument-flow
 */
import cpp
import semmle.code.cpp.ir.dataflow.TaintTracking

module Config implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node node) {
    exists(FunctionCall receive |
      receive.getTarget().hasGlobalName("recv") and
      node.asDefiningArgument(1) = receive.getArgument(1)
    )
  }
  predicate isSink(DataFlow::Node node) {
    exists(VariableCall call, int i |
      call.fromSource() and i >= 0 and i < call.getNumberOfArguments() and
      node.asIndirectExpr(1) = call.getArgument(i)
    )
  }
}
module Flow = TaintTracking::Global<Config>;

from FunctionCall receive, VariableCall call, int i, DataFlow::Node source, DataFlow::Node sink
where
  receive.getTarget().hasGlobalName("recv") and
  source.asDefiningArgument(1) = receive.getArgument(1) and
  i >= 0 and i < call.getNumberOfArguments() and
  sink.asIndirectExpr(1) = call.getArgument(i) and Flow::flow(source, sink)
select receive.getLocation().getFile().getRelativePath() as source_file,
  receive.getLocation().getStartLine() as source_line,
  call.getEnclosingFunction().getName() as call_enclosing_function,
  call.getLocation().getFile().getRelativePath() as call_file,
  call.getLocation().getStartLine() as call_line, i as argument_index,
  call.getArgument(i).toString() as argument_expression
