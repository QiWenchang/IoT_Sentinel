/**
 * Writes whose extent is set by a loop bound. Parsers of length-prefixed protocol fields often
 * copy element by element: the counter starts at a constant and only the bound comes from the
 * message, so neither the index nor a copy length carries the external value.
 * `loopBoundedWrite(bound)` holds when `bound` limits a loop that writes through its counter
 * or through a pointer it advances. Buffer sizes are not established.
 *
 * `terminatedCopy(probe, text)` is the other hand-written copy: a loop that goes on until the
 * source says stop, which is `strcpy` spelled out. Code for small devices often avoids the C
 * library and copies names and paths this way.
 */
import cpp
import semmle.code.cpp.controlflow.Guards

/** A variable the loop moves forward on every iteration. */
private predicate advancedIn(Loop loop, Variable v) {
  exists(Expr change |
    change.getEnclosingStmt().getParentStmt*() = loop and
    (
      change.(CrementOperation).getOperand().(VariableAccess).getTarget() = v or
      change.(AssignAddExpr).getLValue().(VariableAccess).getTarget() = v or
      change.(AssignPointerAddExpr).getLValue().(VariableAccess).getTarget() = v
    )
  )
}

/** A write in the loop body whose position depends on `cursor`. */
private predicate cursorWrite(Loop loop, Variable cursor, Expr write) {
  write.getEnclosingStmt().getParentStmt*() = loop.getStmt() and
  (
    exists(Assignment store, ArrayExpr element |
      store.getLValue() = element and write = element and
      element.getArrayOffset().getAChild*().(VariableAccess).getTarget() = cursor
    )
    or
    exists(Assignment store, PointerDereferenceExpr target |
      store.getLValue() = target and write = target and
      target.getOperand().getAChild*().(VariableAccess).getTarget() = cursor
    )
    or
    exists(FunctionCall copy |
      copy.getTarget().hasGlobalName(["sprintf", "vsprintf", "strcpy", "strcat", "memcpy", "memmove"]) and
      copy.getArgument(0).getAChild*().(VariableAccess).getTarget() = cursor and write = copy
    )
  )
}

/** The destination was allocated with a size that mentions the same bound variable. */
private predicate sizedByBound(Expr write, Variable boundVariable) {
  exists(Variable destination, FunctionCall allocation |
    write.getAChild*().(VariableAccess).getTarget() = destination and
    destination.getAnAssignedValue().getAChild*() = allocation and
    allocation.getTarget().getName().regexpMatch("(?i).*alloc.*") and
    allocation.getAnArgument().getAChild*().(VariableAccess).getTarget() = boundVariable
  )
}

predicate loopBoundedWrite(Expr bound) {
  exists(Loop loop, RelationalOperation limit, Variable counter, Variable cursor, Expr write |
    limit = loop.getCondition().getAChild*() and
    bound = limit.getAnOperand() and
    not bound.isConstant() and
    exists(Expr other | other = limit.getAnOperand() and other != bound |
      other.getAChild*().(VariableAccess).getTarget() = counter
    ) and
    counter instanceof StackVariable and
    advancedIn(loop, counter) and
    (cursor = counter or advancedIn(loop, cursor) and cursor instanceof StackVariable) and
    cursorWrite(loop, cursor, write) and
    // The loop has no second limit on the counter or cursor, in its condition or around the write.
    not exists(RelationalOperation second |
      second != limit and
      second.getAnOperand().getAChild*().(VariableAccess).getTarget() = [counter, cursor] and
      (
        second = loop.getCondition().getAChild*()
        or
        second.getEnclosingStmt().getParentStmt*() = loop.getStmt()
      )
    ) and
    not exists(Variable boundVariable |
      bound.getAChild*().(VariableAccess).getTarget() = boundVariable and sizedByBound(write, boundVariable)
    )
  )
}

/** A variable the position of the element or pointee `access` depends on. */
private Variable positionOf(Expr access) {
  result = access.(PointerDereferenceExpr).getOperand().getAChild*().(VariableAccess).getTarget()
  or
  result = access.(ArrayExpr).getAChild+().(VariableAccess).getTarget()
}

/** The variable that names the memory `access` belongs to: `s` in `*s`, `*s++`, `s[i]`. */
private Variable baseOf(Expr access) {
  result = access.(PointerDereferenceExpr).getOperand().getAChild*().(VariableAccess).getTarget()
  or
  result = access.(ArrayExpr).getArrayBase().getAChild*().(VariableAccess).getTarget()
}

/**
 * A copy loop that runs until the source says stop: `while (*s) *d++ = *s++`, or a copy up to a
 * delimiter. `probe` is the source element whose value keeps the loop going and `text` the
 * access to the source it is read through. The loop moves a position it writes through and
 * compares neither that position nor the one it reads through with any limit, so the amount
 * written is whatever the source holds. A loop that rewrites its own buffer in place is not a
 * copy, and a destination allocated from the source in the same function is left out.
 */
private predicate copyProbe(Loop loop, Expr probe, VariableAccess text) {
  exists(Variable reader, Variable writer, Expr write |
    probe = loop.getCondition().getAChild*() and
    not exists(Assignment store | store.getLValue() = probe) and
    // Text: the element tested is a character or byte, not a pointer in a list of arguments.
    probe.getUnspecifiedType() instanceof CharType and
    reader = positionOf(probe) and
    reader instanceof StackVariable and
    advancedIn(loop, reader) and
    text = probe.getAChild+() and text.getTarget() = baseOf(probe) and
    writer instanceof StackVariable and
    advancedIn(loop, writer) and
    cursorWrite(loop, writer, write) and
    not write instanceof FunctionCall and
    writer != reader and
    not baseOf(write) = baseOf(probe) and
    // Report the loop that does the copying, not the loops around it.
    not exists(Loop inner |
      inner != loop and
      inner.getEnclosingStmt().getParentStmt*() = loop.getStmt() and
      write.getEnclosingStmt().getParentStmt*() = inner.getStmt()
    ) and
    not exists(RelationalOperation limit |
      limit.getAnOperand().getAChild*().(VariableAccess).getTarget() = [reader, writer] and
      (
        limit = loop.getCondition().getAChild*()
        or
        limit.getEnclosingStmt().getParentStmt*() = loop.getStmt()
      )
    ) and
    // `d != end` stops the copy as well as `d < end` does.
    not exists(EqualityOperation stop, Expr other |
      stop = loop.getCondition().getAChild*() and
      stop.getAnOperand().(VariableAccess).getTarget() = [reader, writer] and
      other = stop.getAnOperand() and
      not other.(VariableAccess).getTarget() = [reader, writer] and
      not other.getValue() = "0"
    ) and
    not exists(Variable source | source = baseOf(probe) and sizedByBound(write, source))
  )
}

/** The first test of the source in the condition of a copy loop that runs until the source ends. */
predicate terminatedCopy(Expr probe, VariableAccess text) {
  exists(Loop loop |
    copyProbe(loop, probe, text) and
    // One result per loop: the first test of the source in its condition.
    probe =
      min(Expr first, Location at |
        copyProbe(loop, first, _) and at = first.getLocation()
      |
        first order by at.getStartLine(), at.getStartColumn()
      )
  )
}
