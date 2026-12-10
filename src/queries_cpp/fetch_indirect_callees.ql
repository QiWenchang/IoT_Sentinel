/**
 * @name IoT C/C++ possible indirect-call definitions
 * @description Enumerate possible function-pointer targets; resolution may be incomplete or imprecise.
 * @kind table
 * @id iot/cpp-indirect-callee-definitions
 */
import cpp
import semmle.code.cpp.ir.dataflow.ResolveCall

from ExprCall call, Function target
where
  call.fromSource() and target = resolveCall(call) and
  target.getDefinition().fromSource() and target.hasDefinition()
select call.getLocation().getFile().getRelativePath() as call_file,
  call.getLocation().getStartLine() as call_line,
  target.getName() as callee,
  target.getDefinitionLocation().getFile().getRelativePath() as definition_file,
  target.getDefinitionLocation().getStartLine() as definition_start,
  target.getDefinition().getBlock().getLocation().getEndLine() as definition_end
