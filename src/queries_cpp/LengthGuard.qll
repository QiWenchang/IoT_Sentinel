/**
 * Heuristic barriers for memory-write candidates. Each predicate asks whether a relational
 * check on the relevant quantity controls the block of the write. None of them verifies the
 * direction or the bound of the comparison, so a wrong check still counts: these are
 * approximations for ranking and comparison, not proofs.
 */
import cpp
import semmle.code.cpp.controlflow.Guards
import semmle.code.cpp.controlflow.SSA
import semmle.code.cpp.valuenumbering.HashCons

/**
 * The expression itself, or a value it may hold. For a local variable only the definitions
 * that reach this use count, so a check on a value the variable held elsewhere in the
 * function does not count. Fields and globals fall back to any assignment in the function.
 */
private Expr valueOrigin(Expr value) {
  result = value
  or
  exists(SsaDefinition definition, StackVariable v |
    value = definition.getAUse(v) and
    result = definition.getAnUltimateDefiningValue(v)
  )
  or
  exists(Variable v |
    value.(VariableAccess).getTarget() = v and
    not v instanceof StackVariable and
    exists(Assignment a |
      a.getLValue().(VariableAccess).getTarget() = v and
      a.getEnclosingFunction() = value.getEnclosingFunction() and
      result = a.getRValue()
    )
  )
}

/**
 * A comparison that can act as validation. A loop condition against a non-constant bound
 * only describes the iteration (for example `i < start + count`), so it is excluded.
 */
private predicate validatingComparison(RelationalOperation comparison, Expr checked) {
  checked = comparison.getAnOperand() and
  not checked.isConstant() and
  not exists(Loop loop, Expr other |
    loop.getCondition() = comparison and
    other = comparison.getAnOperand() and other != checked and
    not other.isConstant()
  )
}

/** A value the expression may hold, followed back through intermediate local variables (`i = start; start = a - b`). */
private Expr deepOrigin(Expr value) {
  result = valueOrigin(value)
  or
  result = deepOrigin(valueOrigin(value)) and result != value
}

/**
 * A signed quantity produced by a subtraction, such as `len = wire_len - header_size`. It can be
 * negative, and a negative value passes a signed upper-bound check before it is converted to a
 * huge unsigned copy length.
 */
private predicate signedDifference(Expr length) {
  length.getUnspecifiedType().(IntegralType).isSigned() and
  (
    deepOrigin(length).getAChild*() instanceof SubExpr
    or
    exists(AssignSubExpr decrement |
      decrement.getLValue().(VariableAccess).getTarget() = length.(VariableAccess).getTarget() and
      decrement.getEnclosingFunction() = length.getEnclosingFunction()
    )
  )
}

/** The expression, or a term of it when it is a sum: `offset + len <= size` bounds both `offset` and `len`. */
private Expr term(Expr total) {
  result = total
  or
  result = term(total.(AddExpr).getAnOperand())
}

/** A controlling comparison of a value `length` may hold, made before the write. */
private predicate comparedBefore(Expr length, GuardCondition guard, Expr checked) {
  exists(Expr origin |
    validatingComparison(guard, checked) and
    origin = valueOrigin(length) and
    not origin.isConstant() and
    hashCons(term(checked)) = hashCons(origin) and
    guard.controls(length.getBasicBlock(), _)
  )
}

/** The comparison is against zero or a negative constant: it can rule out empty or negative values, never large ones. */
private predicate againstZero(RelationalOperation comparison, Expr checked) {
  exists(Expr other | other = comparison.getAnOperand() and other != checked and other.getValue().toInt() <= 0)
}

/** The comparison is carried out unsigned, or is against zero, so it also constrains negative values. */
private predicate excludesNegative(RelationalOperation comparison, Expr checked) {
  checked.getFullyConverted().getUnspecifiedType().(IntegralType).isUnsigned()
  or
  againstZero(comparison, checked)
}

/**
 * A copy length or array index that a comparison checks before the write. `len > 0` alone is
 * not such a check, and a signed difference also needs a check that rules out negative values.
 */
predicate guardedLength(Expr length) {
  exists(GuardCondition guard, Expr checked |
    comparedBefore(length, guard, checked) and not againstZero(guard, checked)
  ) and
  (
    not signedDifference(length)
    or
    exists(GuardCondition lower, Expr lowerChecked |
      comparedBefore(length, lower, lowerChecked) and excludesNegative(lower, lowerChecked)
    )
  )
  or
  measuresDestination(length)
}

/** A string whose length (`strlen` of the same expression) is compared before an unbounded write. */
predicate guardedStringLength(Expr text) {
  exists(GuardCondition guard, RelationalOperation comparison, FunctionCall measure |
    comparison = guard and
    measure.getTarget().hasGlobalName(["strlen", "strnlen", "wcslen"]) and
    (
      measure = comparison.getAnOperand().getAChild*()
      or
      exists(Variable v |
        v.getAnAssignedValue() = measure and
        comparison.getAnOperand().getAChild*().(VariableAccess).getTarget() = v and
        measure.getEnclosingFunction() = text.getEnclosingFunction()
      )
    ) and
    hashCons(measure.getArgument(0)) = hashCons(text) and
    // `len == 0` or `len <= 0` rules out an empty string, never a long one.
    not exists(Expr zero | zero = comparison.getAnOperand() and zero.getValue().toInt() <= 0) and
    guard.controls(text.getBasicBlock(), _)
  )
}

/** A `strlen` call the length is computed from: `strlen(s)`, `strlen(s) + 1`, or a local variable holding one. */
private FunctionCall measureIn(Expr length) {
  result = deepOrigin(length).getAChild*() and
  result.getTarget().hasGlobalName(["strlen", "strnlen", "wcslen", "__builtin_strlen"])
}

/** The buffer a length or index applies to: the first argument of the call it is passed to, or the array it indexes. */
private Expr writtenThrough(Expr length) {
  exists(FunctionCall call | call.getAnArgument() = length and result = call.getArgument(0) and result != length)
  or
  exists(ArrayExpr element | element.getArrayOffset() = length and result = element.getArrayBase())
}

/** The pointer an address is counted from: `p` in `p + 1`. */
private Expr startOf(Expr pointer) {
  not pointer instanceof PointerAddExpr and result = pointer
  or
  exists(Expr operand |
    operand = pointer.(PointerAddExpr).getAnOperand() and
    operand.getUnspecifiedType() instanceof DerivedType and
    result = startOf(operand)
  )
}

/**
 * The length is computed from the length of the text the destination already holds:
 * `strncat(d, s, size - strlen(d))`, `d[strlen(d) - 1] = 0`, `memmove(p, p + 1, strlen(p + 1) + 1)`.
 * What is measured is the destination itself, so the write stays inside the text that is there.
 */
private predicate measuresDestination(Expr length) {
  exists(FunctionCall measure |
    measure = measureIn(length) and
    hashCons(startOf(measure.getArgument(0))) = hashCons(startOf(writtenThrough(length)))
  )
}

/**
 * The write copies a string into a buffer that the same function allocated for that string:
 * `p = malloc(strlen(s) + 1); memcpy(p, s, strlen(s) + 1)`, also with the length kept in a
 * variable. The length of an external string is external, but here it sized the destination.
 */
predicate copiesIntoOwnAllocation(FunctionCall write, Expr length) {
  exists(FunctionCall measure, Variable destination, FunctionCall allocation, Expr size |
    measure = measureIn(length) and
    write.getArgument(0).getAChild*().(VariableAccess).getTarget() = destination and
    destination.getAnAssignedValue().getAChild*() = allocation and
    allocation.getEnclosingFunction() = write.getEnclosingFunction() and
    allocation.getTarget().getName().regexpMatch("(?i).*alloc.*") and
    size = allocation.getAnArgument() and
    (
      hashCons(measureIn(size).getArgument(0)) = hashCons(measure.getArgument(0))
      or
      exists(Variable held |
        held.getAnAccess() = size.getAChild*() and
        held.getAnAccess() = length.getAChild*() and
        held.getAnAssignedValue().getAChild*() = measure
      )
    )
  )
}

/**
 * A loop bound that is checked: either the bound expression itself, or every variable it is
 * computed from (`start + 2` is checked when `start` is).
 */
predicate guardedBound(Expr bound) {
  guardedLength(bound)
  or
  exists(VariableAccess leaf | leaf = bound.getAChild+()) and
  forall(VariableAccess leaf | leaf = bound.getAChild+() | guardedLength(leaf))
}

/**
 * As `guardedLength`, but a comparison with a constant does not count. For a read from a message the
 * number of bytes available is a runtime quantity, so a protocol maximum (`n > MAX_ITEMS`) does not
 * bound the read; only a comparison with another runtime value can.
 */
predicate guardedByQuantity(Expr length) {
  exists(GuardCondition guard, Expr checked, Expr other |
    comparedBefore(length, guard, checked) and
    other = guard.(RelationalOperation).getAnOperand() and
    other != checked and
    not other.isConstant()
  ) and
  (
    not signedDifference(length)
    or
    exists(GuardCondition lower, Expr lowerChecked |
      comparedBefore(length, lower, lowerChecked) and excludesNegative(lower, lowerChecked)
    )
  )
}

/** As `guardedBound`, with `guardedByQuantity` in place of `guardedLength`. */
predicate guardedBoundByQuantity(Expr bound) {
  guardedByQuantity(bound)
  or
  exists(VariableAccess leaf | leaf = bound.getAChild+()) and
  forall(VariableAccess leaf | leaf = bound.getAChild+() | guardedByQuantity(leaf))
}
