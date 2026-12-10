/**
 * @name Compiled C/C++ main argument-vector entries
 * @description Identify source-defined main functions with a two-level char pointer as parameter 1.
 * @kind table
 * @id iot/cpp-main-argv-entries
 */
import cpp
from Function f, Parameter p
where
  f.hasGlobalName("main") and f.fromSource() and f.hasDefinition() and
  p = f.getParameter(1) and p.getType().getPointerIndirectionLevel() = 2 and
  p.getType().getUnspecifiedType().stripType().getUnspecifiedType().toString() = "char"
select f.getName() as function_name,
  f.getDefinitionLocation().getFile().getRelativePath() as file,
  f.getDefinitionLocation().getStartLine() as line,
  p.getName() as parameter_name, p.getType().toString() as parameter_type
