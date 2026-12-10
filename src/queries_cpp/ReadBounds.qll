/**
 * Reads whose position or extent an external value can decide: candidates for an out-of-bounds
 * read. A parser of a device protocol reads at offsets and for lengths that the message itself
 * states, so the question is always whether such a value was compared with the bytes available.
 *
 * Four shapes are described here; the length argument of the standard reading functions is the
 * fifth and is rendered by the query generator.
 *
 *  - `indexedRead(offset)`: the index of an array element that is read;
 *  - `pointerOffset(offset)`: the amount by which a pointer is moved;
 *  - `loopBoundedRead(bound)`: the integer bound of a loop that reads through its counter or cursor;
 *  - `sentinelScan(probe)`: a loop that reads until it meets a marker in the data and has no limit.
 *
 * Only reads of a fixed-size array whose index is proved in range are left out. For everything
 * else the buffer size is not established; the guards in LengthGuard.qll are applied by the caller.
 */
import cpp
import semmle.code.cpp.rangeanalysis.SimpleRangeAnalysis

/** `access`, or a member of it, is the target of a plain assignment: the element is stored, not read. */
private predicate storeTarget(Expr access) {
  exists(AssignExpr store, Expr target | target = store.getLValue() |
    target = access
    or
    memberOf(target) = access
  )
}

private Expr memberOf(Expr member) {
  result = member.(ValueFieldAccess).getQualifier()
  or
  result = memberOf(member.(ValueFieldAccess).getQualifier())
}

/** The index provably stays inside an array of known size (local range analysis). */
private predicate withinArray(ArrayExpr element) {
  exists(int size |
    size = element.getArrayBase().getUnspecifiedType().(ArrayType).getArraySize() and
    (
      lowerBound(element.getArrayOffset().getFullyConverted()) >= 0 and
      upperBound(element.getArrayOffset().getFullyConverted()) < size
      or
      // `value & mask` with a mask below the size; the range analysis skips it when `value` was promoted to int.
      exists(int mask |
        mask = element.getArrayOffset().(BitwiseAndExpr).getAnOperand().getValue().toInt() and
        mask >= 0 and mask < size
      )
    )
  )
}

/** A lookup in the character-class tables of the C library: what `isdigit`, `tolower` and the like expand to. */
private predicate characterClassLookup(ArrayExpr element) {
  exists(MacroInvocation use |
    use.getAnExpandedElement() = element and
    use.getMacroName()
        .regexpMatch("_*(is(alnum|alpha|ascii|blank|cntrl|digit|graph|lower|print|punct|space|upper|xdigit)|to(lower|upper|ascii))(_l)?")
  )
  or
  element.getArrayBase().getAChild*().(FunctionCall).getTarget().getName().regexpMatch("__ctype_(b|tolower|toupper)_loc")
}

/** The index of an array element that is read (or whose address is taken to be read from). */
predicate indexedRead(Expr offset) {
  exists(ArrayExpr element |
    offset = element.getArrayOffset() and
    not offset.isConstant() and
    not element.isUnevaluated() and
    not storeTarget(element) and
    not withinArray(element) and
    not characterClassLookup(element)
  )
}

/** The pointer expression is used only as a place to write to. */
private predicate writeDestination(Expr pointer) {
  exists(PointerDereferenceExpr target | target.getOperand() = pointer and storeTarget(target))
  or
  exists(FunctionCall writer |
    writer.getTarget().hasGlobalName(["memcpy", "memmove", "mempcpy", "memset", "strcpy", "strncpy", "stpcpy",
          "stpncpy", "strcat", "strncat", "sprintf", "snprintf", "vsprintf", "vsnprintf",
          "__builtin_memcpy", "__builtin_memmove", "__builtin_memset", "__memcpy_chk", "__memmove_chk",
          "__memset_chk", "__builtin___memcpy_chk", "__builtin___memmove_chk", "__builtin___memset_chk"]) and
    pointer = writer.getArgument(0)
    or
    writer.getTarget().hasGlobalName(["read", "recv", "recvfrom"]) and pointer = writer.getArgument(1)
  )
}

/** The integer amount by which a pointer is moved: `p + n`, `p - n`, `p += n`, `p -= n`. */
predicate pointerOffset(Expr offset) {
  not offset.isConstant() and
  offset.getUnspecifiedType() instanceof IntegralType and
  (
    exists(PointerArithmeticOperation move |
      (move instanceof PointerAddExpr or move instanceof PointerSubExpr) and
      offset = move.getAnOperand() and
      not move.isUnevaluated() and
      not writeDestination(move)
    )
    or
    exists(AssignPointerAddExpr move | offset = move.getRValue())
    or
    exists(AssignPointerSubExpr move | offset = move.getRValue())
  )
}

/** `later` is evaluated after `move`, or decides whether a loop around `move` goes on. */
private predicate checkedAfter(Expr move, RelationalOperation later) {
  later.getEnclosingFunction() = move.getEnclosingFunction() and
  (
    later.getLocation().getStartLine() >= move.getLocation().getStartLine()
    or
    exists(Loop loop | move.getEnclosingStmt().getParentStmt*() = loop and later = loop.getCondition().getAChild*())
  )
}

/**
 * The move by `offset` is followed by a check: the position it computes is compared (`end = p + n;
 * if (end > limit)`, `if (p + n > limit)`, a loop that tests the moved pointer), or the amount is
 * compared with another runtime quantity before the pointer is used. Like the guards in
 * LengthGuard.qll this does not verify that the comparison is the right one.
 */
predicate positionChecked(Expr offset) {
  exists(Expr move |
    offset = move.(PointerArithmeticOperation).getAnOperand() or
    offset = move.(AssignPointerAddExpr).getRValue() or
    offset = move.(AssignPointerSubExpr).getRValue()
  |
    exists(RelationalOperation check | check.getAnOperand() = move)
    or
    exists(Variable position, RelationalOperation check |
      (
        position.getAnAssignedValue() = move or
        move.(Assignment).getLValue().(VariableAccess).getTarget() = position
      ) and
      check.getAnOperand().(VariableAccess).getTarget() = position and
      checkedAfter(move, check)
    )
    or
    exists(Variable amount, RelationalOperation check, Expr other |
      offset.(VariableAccess).getTarget() = amount and
      check.getAnOperand().(VariableAccess).getTarget() = amount and
      other = check.getAnOperand() and
      not other.(VariableAccess).getTarget() = amount and
      not other.isConstant() and
      checkedAfter(move, check)
    )
  )
}

/** A variable the loop moves on every iteration. */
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

/** An element or pointee read whose position depends on `cursor`. */
private predicate cursorRead(Variable cursor, Expr read) {
  not storeTarget(read) and
  not read.isUnevaluated() and
  (
    read.(ArrayExpr).getArrayOffset().getAChild*().(VariableAccess).getTarget() = cursor
    or
    read.(ArrayExpr).getArrayBase().getAChild*().(VariableAccess).getTarget() = cursor
    or
    read.(PointerDereferenceExpr).getOperand().getAChild*().(VariableAccess).getTarget() = cursor
  )
}

/** A comparison of the counter or cursor, in the loop condition or inside the loop. */
private predicate limitIn(Loop loop, RelationalOperation limit, Variable v) {
  limit.getAnOperand().getAChild*().(VariableAccess).getTarget() = v and
  (
    limit = loop.getCondition().getAChild*()
    or
    limit.getEnclosingStmt().getParentStmt*() = loop.getStmt()
  )
}

/**
 * The integer bound of a loop that reads element by element through its counter, or through a
 * pointer it advances, with no second limit. A pointer bound (`p < end`) is not reported here:
 * where `end` is computed from an external length, that computation is a `pointerOffset`.
 */
predicate loopBoundedRead(Expr bound) {
  exists(Loop loop, RelationalOperation limit, Variable counter, Variable cursor, Expr read |
    limit = loop.getCondition().getAChild*() and
    bound = limit.getAnOperand() and
    not bound.isConstant() and
    bound.getUnspecifiedType() instanceof IntegralType and
    exists(Expr other | other = limit.getAnOperand() and other != bound |
      other.getAChild*().(VariableAccess).getTarget() = counter
    ) and
    counter instanceof StackVariable and
    advancedIn(loop, counter) and
    (cursor = counter or advancedIn(loop, cursor) and cursor instanceof StackVariable) and
    cursorRead(cursor, read) and
    read.getEnclosingStmt().getParentStmt*() = loop.getStmt() and
    not exists(RelationalOperation second | second != limit and limitIn(loop, second, [counter, cursor]))
  )
}

/** The loop also stops at a zero byte: the data is handled as a terminated string. */
private predicate stopsAtTerminator(Loop loop, Variable cursor) {
  exists(Expr read | cursorRead(cursor, read) and read = loop.getCondition().getAChild*() |
    read = loop.getCondition()
    or
    exists(BinaryLogicalOperation logic | logic.getAnOperand() = read)
    or
    exists(NotExpr negation | negation.getOperand() = read)
    or
    exists(EqualityOperation test | test.getAnOperand() = read and test.getAnOperand().getValue() = "0")
  )
}

/**
 * A value read through a cursor that decides whether the loop goes on, where the loop advances the
 * cursor and never compares it with anything: a scan for a marker (a continuation bit, a delimiter)
 * that runs off the end when the data does not contain one. Loops that also stop at a zero byte
 * are left out.
 */
predicate sentinelScan(Expr probe) {
  exists(Loop loop, Variable cursor |
    cursor instanceof StackVariable and
    advancedIn(loop, cursor) and
    cursorRead(cursor, probe) and
    (
      probe = loop.getCondition().getAChild*()
      or
      exists(IfStmt exit, BreakStmt leave |
        exit.getParentStmt+() = loop.getStmt() and
        probe = exit.getCondition().getAChild*() and
        leave.getParentStmt+() = exit and
        leave.getBreakable() = loop
      )
    ) and
    not limitIn(loop, _, cursor) and
    not stopsAtTerminator(loop, cursor)
  )
}

/**
 * `difference` takes something away from `length`: `len - 4`, `len -= header`. When `length` is
 * the number of bytes received and nothing compared it first, a message shorter than the parser
 * assumes makes the difference wrap around, and what was a trustworthy length becomes a huge one.
 */
predicate shortfall(Expr length, Expr difference) {
  difference.(SubExpr).getLeftOperand() = length
  or
  difference.(AssignSubExpr).getLValue() = length
}
