/** Narrow, conditional model for integer parameters of declared C-style APIs. */
import cpp

predicate publicApiSizeParameter(Function f, Parameter p) {
  f.fromSource() and f.hasDefinition() and not f.isStatic() and not f.isMember() and
  exists(Location declaration |
    declaration = f.getADeclarationLocation() and
    declaration.getFile().getRelativePath().regexpMatch(".*\\.(h|hh|hpp|hxx)")
  ) and
  p = f.getAParameter() and
  p.getType().getUnspecifiedType().resolveTypedefs().getUnspecifiedType() instanceof IntegralType
}
