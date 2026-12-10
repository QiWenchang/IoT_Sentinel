/**
 * @name IoT C/C++ possible indirect-call definitions from points-to
 * @description Enumerate points-to function-pointer targets; results may be incomplete or imprecise.
 * @kind table
 * @id iot/cpp-indirect-callee-points-to
 */
import cpp
import semmle.code.cpp.pointsto.CallGraph

from ExprCall call, Function target
where
  call.fromSource() and resolvedCall(call, target) and
  target.getDefinition().fromSource() and target.hasDefinition()
select call.getLocation().getFile().getRelativePath() as call_file,
  call.getLocation().getStartLine() as call_line,
  target.getName() as callee,
  target.getDefinitionLocation().getFile().getRelativePath() as definition_file,
  target.getDefinitionLocation().getStartLine() as definition_start,
  target.getDefinition().getBlock().getLocation().getEndLine() as definition_end
