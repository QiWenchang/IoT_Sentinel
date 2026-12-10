/**
 * @name IoT possible direct writes between checks and calls
 * @description Intraprocedural may-reach evidence for direct writes or calls with pointer arguments.
 * @kind table
 * @id iot/cpp-guard-write-branch-evidence
 */
import cpp
import semmle.code.cpp.controlflow.ControlFlowGraph
import semmle.code.cpp.controlflow.IRGuards

predicate checkedVariable(FunctionCall check, Variable v) {
  exists(VariableAccess a | a = check.getAnArgument().getUnconverted() and a.getTarget() = v)
  or
  exists(FunctionCall wrapper, VariableAccess a |
    wrapper = check.getAnArgument().getUnconverted() and
    a = wrapper.getAnArgument().getUnconverted() and a.getTarget() = v
  )
}

/** Syntactic writes and potential call side effects; aliases and concurrency remain unknown. */
predicate possibleChange(Variable v, ControlFlowNode write, string kind) {
  exists(VariableAccess access |
    access.getTarget() = v and access.isModified() and write = access and kind = "variable"
  )
  or
  exists(ArrayExpr array, VariableAccess base |
    array.isModified() and base = array.getArrayBase().getUnconverted() and
    base.getTarget() = v and write = array and kind = "pointee_or_element"
  )
  or
  exists(Assignment assignment, PointerDereferenceExpr deref, VariableAccess base |
    deref = assignment.getLValue().getUnconverted() and
    base = deref.getOperand().getUnconverted() and base.getTarget() = v and
    write = deref and kind = "pointee_or_element"
  )
  or
  exists(FunctionCall callee, Expr arg, VariableAccess access |
    arg = callee.getAnArgument().getUnconverted() and
    arg.getFullyConverted().getType().getUnspecifiedType().getPointerIndirectionLevel() > 0 and
    (
      arg = access
      or
      exists(AddressOfExpr address |
        arg = address and address.getOperand().getUnconverted() = access
      )
    ) and
    access.getTarget() = v and write = callee and kind = "possible_call_side_effect"
  )
}

/** Only keep a change and use controlled by the same check branch. */
predicate sameGuardBranch(FunctionCall check, ControlFlowNode change, VariableAccess use) {
  exists(GuardCondition condition, boolean branch |
    (condition = check or exists(NotExpr neg | condition = neg and neg.getOperand().getUnconverted() = check)) and
    condition.controls(change.getBasicBlock(), branch) and condition.controls(use.getBasicBlock(), branch)
  )
}

from FunctionCall check, FunctionCall controlled, Variable v, VariableAccess used,
     ControlFlowNode write, int index, string kind
where
  check.fromSource() and controlled.fromSource() and controlled != check and
  check.getEnclosingFunction() = controlled.getEnclosingFunction() and
  checkedVariable(check, v) and index >= 0 and index < controlled.getNumberOfArguments() and
  used = controlled.getArgument(index).getUnconverted() and used.getTarget() = v and
  possibleChange(v, write, kind) and
  not (kind = "possible_call_side_effect" and (write = check or write = controlled)) and
  check.getASuccessor+() = write and write.getASuccessor+() = used and
  sameGuardBranch(check, write, used)
select check.getLocation().getFile().getRelativePath() as guard_file,
  check.getLocation().getStartLine() as guard_line, check.getTarget().getName() as guard_function,
  controlled.getLocation().getFile().getRelativePath() as call_file,
  controlled.getLocation().getStartLine() as call_line, controlled.getTarget().getName() as call_function,
  index as call_argument_index, v.getName() as shared_variable,
  write.getLocation().getFile().getRelativePath() as write_file,
  write.getLocation().getStartLine() as write_line,
  write.getLocation().getStartColumn() as write_column, kind as write_kind
