/**
 * @name Compiled address-taken callback integer parameters
 * @description List conditional parameter inputs, without asserting dispatch or attacker control.
 * @kind table
 * @id iot/cpp-callback-size-entries
 */
import cpp
import CallbackSize
from Function f, Parameter p, int parameterIndex
where callbackSizeParameter(f, p) and p = f.getParameter(parameterIndex)
select f.getName() as function_name,
  f.getDefinitionLocation().getFile().getRelativePath() as file,
  f.getDefinitionLocation().getStartLine() as line,
  parameterIndex as parameter_index, p.getName() as parameter_name,
  p.getType().toString() as parameter_type
