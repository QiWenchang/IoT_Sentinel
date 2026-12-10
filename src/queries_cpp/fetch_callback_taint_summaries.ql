/**
 * @name IoT C/C++ callback input to output taint summaries
 * @description Find local taint from address-taken function parameter content to output parameter content; not a sanitizer proof.
 * @kind table
 * @id iot/cpp-callback-taint-summaries
 */
import cpp
import semmle.code.cpp.ir.dataflow.TaintTracking

from FunctionAccess reference, Function function, Parameter input, Parameter output,
     DataFlow::Node source, DataFlow::Node sink
where
  function = reference.getTarget() and function.fromSource() and function.hasDefinition() and
  input = function.getAParameter() and output = function.getAParameter() and input != output and
  source.asParameter(1) = input and sink.isFinalValueOfParameter(output, 1) and
  TaintTracking::localTaint(source, sink)
select function.getName() as callback,
  function.getDefinitionLocation().getFile().getRelativePath() as definition_file,
  function.getDefinitionLocation().getStartLine() as definition_line,
  input.getIndex() as input_index, output.getIndex() as output_index
