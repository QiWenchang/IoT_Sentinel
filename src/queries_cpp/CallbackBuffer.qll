/** Address-taken functions' character-buffer parameters are conditional inputs. */
import cpp

predicate callbackBufferParameter(Function f, Parameter p) {
  f.fromSource() and f.hasDefinition() and
  exists(FunctionAccess reference | reference.fromSource() and reference.getTarget() = f) and
  p = f.getAParameter() and p.getType().getPointerIndirectionLevel() = 1 and
  p.getType().getUnspecifiedType().stripType().getUnspecifiedType().toString() =
    ["char", "signed char", "unsigned char"]
}
