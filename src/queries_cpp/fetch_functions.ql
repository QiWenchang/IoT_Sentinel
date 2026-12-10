/**
 * @name IoT C/C++ source functions
 * @description Enumerate source functions and their declared parameter counts.
 * @kind table
 * @id iot/cpp-functions
 */
import cpp
from Function f
where f.fromSource() and f.hasDefinition()
select f.getName() as function_name, f.getLocation().getFile().getRelativePath() as file,
  f.getLocation().getStartLine() as line, f.getNumberOfParameters() as parameter_count
