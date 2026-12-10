/**
 * @name IoT C/C++ direct call definitions
 * @description Enumerate source call sites and their resolved source definitions.
 * @kind table
 * @id iot/cpp-direct-callee-definitions
 */
import cpp

from FunctionCall call, Function target
where
  call.fromSource() and target = call.getTarget() and
  target.getDefinition().fromSource() and target.hasDefinition()
select call.getLocation().getFile().getRelativePath() as call_file,
  call.getLocation().getStartLine() as call_line,
  target.getName() as callee,
  target.getDefinitionLocation().getFile().getRelativePath() as definition_file,
  target.getDefinitionLocation().getStartLine() as definition_start,
  target.getDefinition().getBlock().getLocation().getEndLine() as definition_end
