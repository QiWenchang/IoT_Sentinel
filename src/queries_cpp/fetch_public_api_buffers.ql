/**
 * @name Compiled header-declared API character-buffer parameters
 * @description List conditional inputs without asserting external control.
 * @kind table
 * @id iot/cpp-public-api-buffer-entries
 */
import cpp
import PublicApiBuffer
from Function f, Parameter p, int parameterIndex
where publicApiBufferParameter(f, p) and p = f.getParameter(parameterIndex)
select f.getName() as function_name,
  f.getDefinitionLocation().getFile().getRelativePath() as file,
  f.getDefinitionLocation().getStartLine() as line,
  parameterIndex as parameter_index, p.getName() as parameter_name,
  p.getType().toString() as parameter_type
