/**
 * @name IoT C/C++ callback cross-function taint summaries
 * @description Experimental may-taint summary for address-taken functions including helper calls; not a safety proof.
 * @kind table
 * @id iot/cpp-callback-cross-summaries
 */
import cpp
import semmle.code.cpp.ir.dataflow.TaintTracking

predicate callbackParameter(Parameter p) {
  exists(FunctionAccess ref | ref.getTarget() = p.getFunction() and p.getFunction().fromSource())
}

module Config implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node node) {
    exists(Parameter p | callbackParameter(p) and node.asParameter(1) = p)
  }
  predicate isSink(DataFlow::Node node) {
    exists(Parameter p | callbackParameter(p) and node.isFinalValueOfParameter(p, 1))
  }
}
module Flow = TaintTracking::Global<Config>;

from Function function, Parameter input, Parameter output, DataFlow::Node source, DataFlow::Node sink
where
  input.getFunction() = function and output.getFunction() = function and input != output and
  source.asParameter(1) = input and sink.isFinalValueOfParameter(output, 1) and Flow::flow(source, sink)
select function.getName() as callback,
  function.getDefinitionLocation().getFile().getRelativePath() as definition_file,
  function.getDefinitionLocation().getStartLine() as definition_line,
  input.getIndex() as input_index, output.getIndex() as output_index
