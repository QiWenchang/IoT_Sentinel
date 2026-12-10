/**
 * @name IoT C/C++ direct call arguments
 * @description Enumerate direct call sites and argument indices.
 * @kind table
 * @id iot/cpp-call-sites
 */
import cpp
from FunctionCall c, int i
where c.fromSource() and i >= 0 and i < c.getNumberOfArguments()
select c.getEnclosingFunction().getName() as caller, c.getTarget().getName() as callee,
  c.getLocation().getFile().getRelativePath() as file, c.getLocation().getStartLine() as line,
  i as argument_index, c.getArgument(i).toString() as argument, "unknown" as direction,
  c.getArgument(i).getType().toString() as argument_type,
  c.getArgument(i).getType().getUnspecifiedType().stripType().getUnspecifiedType().toString() as argument_base_type,
  c.getArgument(i).getType().getPointerIndirectionLevel() as argument_depth,
  c.getTarget().getType().toString() as return_type,
  c.getTarget().getType().getPointerIndirectionLevel() as return_depth
