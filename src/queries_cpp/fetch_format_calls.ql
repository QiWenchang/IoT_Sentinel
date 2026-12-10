/**
 * @name IoT variadic calls with literal arguments
 * @description Enumerate literal arguments and source-defined variadic targets for format-model review.
 * @kind table
 * @id iot/cpp-format-call-candidates
 */
import cpp

from FunctionCall call, Function target, int i, StringLiteral literal
where
  call.fromSource() and target = call.getTarget() and target.hasDefinition() and
  target.isVarargs() and i >= 0 and i < target.getNumberOfParameters() and
  literal = call.getArgument(i).getUnconverted()
select target.getName() as function, target.getNumberOfParameters() as fixed_parameters,
  i as literal_index, literal.getValue() as literal_value,
  call.getLocation().getFile().getRelativePath() as file,
  call.getLocation().getStartLine() as line,
  target.getDefinitionLocation().getFile().getRelativePath() as definition_file,
  target.getDefinitionLocation().getStartLine() as definition_line
