/**
 * @name IoT C/C++ entry-point parameter candidates
 * @description Parameters of functions that outside code may call: address-taken functions (possible callbacks),
 *              header-declared non-static functions (possible API) and main. Candidates only, not inputs.
 * @kind table
 * @id iot/cpp-entry-candidates
 */
import cpp

predicate addressTaken(Function f) {
  exists(FunctionAccess reference | reference.fromSource() and reference.getTarget() = f)
}

predicate headerDeclared(Function f) {
  not f.isStatic() and not f.isMember() and
  exists(Location declaration |
    declaration = f.getADeclarationLocation() and
    declaration.getFile().getRelativePath().regexpMatch(".*\\.(h|hh|hpp|hxx)")
  )
}

string entryKind(Function f) {
  f.hasGlobalName("main") and result = "main"
  or
  not f.hasGlobalName("main") and addressTaken(f) and result = "callback"
  or
  not f.hasGlobalName("main") and not addressTaken(f) and headerDeclared(f) and result = "api"
}

string parameterShape(Parameter p) {
  if
    p.getType().getPointerIndirectionLevel() >= 1 or
    p.getUnspecifiedType() instanceof DerivedType and not p.getUnspecifiedType() instanceof ReferenceType
  then result = "pointer"
  else
    if p.getType().getUnspecifiedType().resolveTypedefs().getUnspecifiedType() instanceof IntegralType
    then result = "integer"
    else result = "other"
}

/** Holds for a pointer or array of characters, bytes or void: the shape of a raw data buffer. */
int bytePointer(Parameter p) {
  if
    exists(DerivedType t |
      t = p.getUnspecifiedType() and
      (t instanceof PointerType or t instanceof ArrayType) and
      (
        t.getBaseType().getUnspecifiedType() instanceof CharType or
        t.getBaseType().getUnspecifiedType() instanceof VoidType
      )
    )
  then result = 1
  else result = 0
}

from Function f, Parameter p, Location definition
where
  f.fromSource() and f.hasDefinition() and
  definition = f.getDefinitionLocation() and
  exists(definition.getFile().getRelativePath()) and
  p = f.getAParameter()
select f.getName() as function_name, definition.getFile().getRelativePath() as file,
  definition.getStartLine() as line, entryKind(f) as kind, p.getIndex() as parameter_index,
  p.getName() as parameter_name, p.getType().toString() as parameter_type,
  p.getType().getPointerIndirectionLevel() as pointer_depth, parameterShape(p) as shape,
  count(FunctionCall call | call.fromSource() and call.getTarget() = f) as internal_callers,
  bytePointer(p) as byte_pointer
