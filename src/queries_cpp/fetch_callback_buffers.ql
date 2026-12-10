/**
 * @name Compiled address-taken callback character-buffer parameters
 * @description List conditional inputs, without asserting dispatch or external control.
 * @kind table
 * @id iot/cpp-callback-buffer-entries
 */
import cpp
import CallbackBuffer
from Function f, Parameter p, int parameterIndex
where callbackBufferParameter(f, p) and p = f.getParameter(parameterIndex)
select f.getName() as function_name,
  f.getDefinitionLocation().getFile().getRelativePath() as file,
  f.getDefinitionLocation().getStartLine() as line,
  parameterIndex as parameter_index, p.getName() as parameter_name,
  p.getType().toString() as parameter_type
