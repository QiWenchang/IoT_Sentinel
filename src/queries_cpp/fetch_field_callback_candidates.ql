/**
 * @name IoT C/C++ function-pointer field assignment candidates
 * @description Match field-based indirect calls to function values assigned to the same field; not instance-sensitive.
 * @kind table
 * @id iot/cpp-field-callback-candidates
 */
import cpp

from VariableCall call, Field field, FunctionAccess value, Function target
where
  call.fromSource() and call.getVariable() = field and
  value = field.getAnAssignedValue().getUnconverted() and
  target = value.getTarget() and target.getDefinition().fromSource() and target.hasDefinition()
select call.getLocation().getFile().getRelativePath() as call_file,
  call.getLocation().getStartLine() as call_line,
  target.getName() as callee,
  target.getDefinitionLocation().getFile().getRelativePath() as definition_file,
  target.getDefinitionLocation().getStartLine() as definition_start,
  target.getDefinition().getBlock().getLocation().getEndLine() as definition_end,
  value.getLocation().getFile().getRelativePath() as assignment_file,
  value.getLocation().getStartLine() as assignment_line
