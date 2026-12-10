/**
 * @name Compiled public API integer parameters
 * @description List conditional inputs from defined non-static APIs declared in headers.
 * @kind table
 * @id iot/cpp-public-api-size-entries
 */
import cpp
import PublicApiSize
from Function f, Parameter p, int parameterIndex
where publicApiSizeParameter(f, p) and p = f.getParameter(parameterIndex)
select f.getName() as function_name,
  f.getDefinitionLocation().getFile().getRelativePath() as file,
  f.getDefinitionLocation().getStartLine() as line,
  parameterIndex as parameter_index, p.getName() as parameter_name,
  p.getType().toString() as parameter_type
