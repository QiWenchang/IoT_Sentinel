/**
 * @name IoT C/C++ function definition ranges
 * @description Line range of every function defined in project source, for resolving benchmark labels by name.
 * @kind table
 * @id iot/cpp-function-ranges
 */
import cpp

from Function f, Location start, int endLine
where
  f.fromSource() and f.hasDefinition() and
  start = f.getDefinitionLocation() and
  endLine = f.getBlock().getLocation().getEndLine() and
  exists(start.getFile().getRelativePath())
select f.getName() as function_name, start.getFile().getRelativePath() as file,
  start.getStartLine() as start_line, endLine as end_line, f.getQualifiedName() as qualified_name
