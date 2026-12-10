/** Address-taken functions' integer parameters are conditional inputs only. */
import cpp

predicate callbackSizeParameter(Function f, Parameter p) {
  f.fromSource() and f.hasDefinition() and
  exists(FunctionAccess reference | reference.fromSource() and reference.getTarget() = f) and
  p = f.getAParameter() and
  p.getType().getUnspecifiedType().resolveTypedefs().getUnspecifiedType() instanceof IntegralType
}
