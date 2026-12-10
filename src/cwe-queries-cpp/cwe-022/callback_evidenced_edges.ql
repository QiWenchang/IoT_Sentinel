/**
 * @name IoT evidenced callback propagation candidates
 * @description Report the possible registered callback targets and local input/output taint summaries used by the experiment.
 * @kind table
 * @id iot/cpp-callback-evidenced-edges
 */
import cpp
import CallbackEvidence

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
