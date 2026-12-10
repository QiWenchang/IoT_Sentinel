/**
 * @name IoT direct call argument locations
 * @description Argument ranges used for a conservative guard-to-path association.
 * @kind table
 * @id iot/cpp-argument-locations
 */
import cpp
from FunctionCall call, int index, Expr argument
where
  call.fromSource() and index >= 0 and index < call.getNumberOfArguments() and
  argument = call.getArgument(index).getUnconverted()
select call.getLocation().getFile().getRelativePath() as call_file,
  call.getLocation().getStartLine() as call_line,
  call.getTarget().getName() as call_function, index as call_argument_index,
  argument.getLocation().getFile().getRelativePath() as argument_file,
  argument.getLocation().getStartLine() as argument_line,
  argument.getLocation().getStartColumn() as argument_column,
  argument.getLocation().getEndLine() as argument_end_line,
  argument.getLocation().getEndColumn() as argument_end_column
