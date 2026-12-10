/**
 * @name IoT extended callback propagation candidates
 * @description Possible callback targets from aggregate initialization or dominating field assignment, with cross-function taint.
 * @kind table
 * @id iot/cpp-callback-extended-edges
 */
import cpp
import CallbackEvidenceExtended

from VariableCall call, Function target, int inputIndex, int outputIndex
where
  possibleRegisteredTarget(call, target) and callbackMayPropagate(target, inputIndex, outputIndex) and
  inputIndex >= 0 and inputIndex < call.getNumberOfArguments() and
  outputIndex >= 0 and outputIndex < call.getNumberOfArguments()
select call.getLocation().getFile().getRelativePath() as call_file,
  call.getLocation().getStartLine() as call_line,
  target.getName() as callback,
  target.getDefinitionLocation().getFile().getRelativePath() as definition_file,
  target.getDefinitionLocation().getStartLine() as definition_line,
  inputIndex as input_index, outputIndex as output_index
