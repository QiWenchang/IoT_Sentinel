/**
 * @name IoT C/C++ in-place string rewriter candidates
 * @description Project functions with exactly one character-buffer parameter that they write through.
 *              Such a function may clean a string in place; whether it does is not decided here.
 * @kind table
 * @id iot/cpp-sanitizer-candidates
 */
import cpp

predicate characterBuffer(Parameter p) {
  p.getType().getPointerIndirectionLevel() = 1 and
  p.getType().getUnspecifiedType().stripType().getUnspecifiedType().toString() =
    ["char", "signed char", "unsigned char"]
}

/** The parameter itself, or a local pointer assigned from an expression that mentions it. */
Variable bufferAlias(Parameter p) {
  result = p
  or
  exists(LocalVariable alias | alias.getFunction() = p.getFunction() and result = alias |
    alias.getAnAssignedValue().getAChild*().(VariableAccess).getTarget() = p
  )
}

predicate writesThrough(Function f, Parameter p) {
  exists(Assignment store, Expr target, Variable v |
    store.getEnclosingFunction() = f and target = store.getLValue() and v = bufferAlias(p)
  |
    target.(PointerDereferenceExpr).getOperand().getAChild*().(VariableAccess).getTarget() = v
    or
    target.(ArrayExpr).getArrayBase().getAChild*().(VariableAccess).getTarget() = v
  )
}

from Function f, Parameter p, Location definition
where
  f.fromSource() and f.hasDefinition() and not f.isVarargs() and
  p = f.getAParameter() and characterBuffer(p) and
  not p.getType().getUnspecifiedType().(PointerType).getBaseType().isConst() and
  count(Parameter other | other = f.getAParameter() and characterBuffer(other)) = 1 and
  writesThrough(f, p) and
  definition = f.getDefinitionLocation() and
  exists(definition.getFile().getRelativePath())
select f.getName() as function_name, p.getIndex() as argument_index,
  definition.getFile().getRelativePath() as file, definition.getStartLine() as start_line,
  f.getBlock().getLocation().getEndLine() as end_line,
  count(FunctionCall call | call.fromSource() and call.getTarget() = f) as callers
