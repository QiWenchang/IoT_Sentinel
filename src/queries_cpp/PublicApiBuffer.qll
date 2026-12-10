/** Character buffers of header-declared APIs are conditional inputs only. */
import cpp

predicate publicApiBufferParameter(Function f, Parameter p) {
  f.fromSource() and f.hasDefinition() and not f.isStatic() and not f.isMember() and
  exists(Location declaration |
    declaration = f.getADeclarationLocation() and
    declaration.getFile().getRelativePath().regexpMatch(".*\\.(h|hh|hpp|hxx)")
  ) and
  p = f.getAParameter() and p.getType().getPointerIndirectionLevel() = 1 and
  p.getType().getUnspecifiedType().stripType().getUnspecifiedType().toString() =
    ["char", "signed char", "unsigned char"]
}
