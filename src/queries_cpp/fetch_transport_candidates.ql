/**
 * @name IoT C/C++ transport callback candidates
 * @description Function-pointer fields of project structs that project code calls. Device libraries reach the
 *              network, radio or serial line through such fields (a transport or port layer); which of them
 *              receive external bytes is not decided here.
 * @kind table
 * @id iot/cpp-transport-candidates
 */
import cpp

/** The struct's own name, or the typedef that names an anonymous struct. */
string structName(Class c) {
  not c.getName().matches("(unnamed%") and result = c.getName()
  or
  c.getName().matches("(unnamed%") and
  result = min(TypedefType alias | alias.getBaseType() = c | alias.getName())
}

int callsThrough(Field f) {
  result =
    count(ExprCall call, FieldAccess callee |
      call.fromSource() and callee.getTarget() = f and
      (call.getExpr() = callee or call.getExpr().(PointerDereferenceExpr).getOperand() = callee)
    )
}

string shape(Type t) {
  if t.getPointerIndirectionLevel() >= 1
  then result = "pointer"
  else
    if t.getUnspecifiedType() instanceof IntegralType
    then result = "integer"
    else result = "other"
}

from Field f, Class owner, FunctionPointerType signature, int index
where
  owner = f.getDeclaringType() and
  exists(structName(owner)) and
  exists(owner.getFile().getRelativePath()) and
  signature = f.getType().getUnspecifiedType() and
  callsThrough(f) > 0 and
  exists(signature.getParameterType(index))
select structName(owner) as struct_name, owner.getFile().getRelativePath() as file, f.getName() as field_name,
  callsThrough(f) as calls, index as parameter_index, signature.getParameterType(index).toString() as parameter_type,
  shape(signature.getParameterType(index)) as parameter_shape
