/**
 * @name IoT control guards for calls sharing a local variable
 * @description Candidate branch dominance and same-variable evidence; not a sanitizer proof.
 * @kind table
 * @id iot/cpp-guarded-call-evidence
 */
import cpp
import semmle.code.cpp.ir.IR
import semmle.code.cpp.controlflow.IRGuards

/** One direct argument, or one argument passed through one direct wrapper call. */
predicate testedVariable(FunctionCall check, Variable v, string relationship) {
  exists(VariableAccess a |
    a = check.getAnArgument().getUnconverted() and v = a.getTarget() and relationship = "direct"
  )
  or
  exists(FunctionCall wrapper, VariableAccess a |
    wrapper = check.getAnArgument().getUnconverted() and
    a = wrapper.getAnArgument().getUnconverted() and v = a.getTarget() and
    relationship = "one_call_wrapper"
  )
}

predicate guardCall(IRGuardCondition guard, FunctionCall check, boolean inverted) {
  guard.getUnconvertedResultExpression() = check and inverted = false
  or
  exists(NotExpr neg |
    guard.getUnconvertedResultExpression() = neg and
    neg.getOperand().getUnconverted() = check and inverted = true
  )
}

from IRGuardCondition guard, FunctionCall check, FunctionCall controlled, Instruction ci,
     Variable v, VariableAccess used, int index, boolean branch, boolean inverted,
     boolean checkResult, string relationship
where
  check.fromSource() and controlled.fromSource() and
  guardCall(guard, check, inverted) and
  controlled.getEnclosingFunction() = check.getEnclosingFunction() and controlled != check and
  testedVariable(check, v, relationship) and
  index >= 0 and index < controlled.getNumberOfArguments() and
  used = controlled.getArgument(index).getUnconverted() and used.getTarget() = v and
  ci.getUnconvertedResultExpression() = controlled and guard.controls(ci.getBlock(), branch) and
  (if inverted = true then checkResult = branch.booleanNot() else checkResult = branch) and
  check.getTarget().hasDefinition()
select check.getLocation().getFile().getRelativePath() as guard_file,
  check.getLocation().getStartLine() as guard_line,
  check.getTarget().getName() as guard_function,
  checkResult.toString() as controlling_result, v.getName() as shared_variable,
  relationship as argument_relation,
  controlled.getLocation().getFile().getRelativePath() as call_file,
  controlled.getLocation().getStartLine() as call_line,
  controlled.getTarget().getName() as call_function,
  index as call_argument_index,
  check.getTarget().getDefinitionLocation().getFile().getRelativePath() as definition_file,
  check.getTarget().getDefinitionLocation().getStartLine() as definition_start,
  check.getTarget().getDefinition().getBlock().getLocation().getEndLine() as definition_end
