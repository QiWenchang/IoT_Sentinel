/**
 * @name IoT C/C++ string field candidates
 * @description Character-pointer, character-array and project-string-type fields of project structs that are read in project code.
 *              A field may hold request or message data; whether it does is not decided here.
 * @kind table
 * @id iot/cpp-field-candidates
 */
import cpp

predicate stringField(Field f) {
  f.getType().getUnspecifiedType().stripType().getUnspecifiedType().toString() =
    ["char", "signed char", "unsigned char"] and
  (
    f.getType().getPointerIndirectionLevel() = 1
    or
    f.getUnspecifiedType() instanceof ArrayType and
    not f.getUnspecifiedType().(ArrayType).getBaseType().getUnspecifiedType() instanceof DerivedType
  )
}

/**
 * A project string type: a small struct that wraps one character pointer with its sizes
 * (`struct { char *ptr; size_t used; size_t size; }`). Servers keep request strings in such types.
 */
predicate stringContainer(Class c, Field data) {
  exists(c.getFile().getRelativePath()) and
  data.getDeclaringType() = c and
  stringField(data) and data.getType().getPointerIndirectionLevel() = 1 and
  count(Field other | other.getDeclaringType() = c) <= 4 and
  forall(Field other | other.getDeclaringType() = c and other != data |
    other.getUnspecifiedType() instanceof IntegralType
  )
}

/** A field that is such a string, held by value or through one pointer; `data` is the wrapped pointer. */
predicate containerField(Field f, Field data) {
  exists(Type t | t = f.getType().getUnspecifiedType() |
    stringContainer(t, data)
    or
    stringContainer(t.(PointerType).getBaseType().getUnspecifiedType(), data)
  )
}

int projectReads(Field f) {
  result =
    count(FieldAccess access |
      access.getTarget() = f and access.fromSource() and
      exists(access.getFile().getRelativePath()) and
      not exists(Assignment store | store.getLValue() = access)
    )
}

/** The struct's own name, or the typedef that names an anonymous struct (`typedef struct { ... } name_t;`). */
string structName(Class c) {
  not c.getName().matches("(unnamed%") and result = c.getName()
  or
  c.getName().matches("(unnamed%") and
  result = min(TypedefType alias | alias.getBaseType() = c | alias.getName())
}

from Field f, Class owner, string data
where
  owner = f.getDeclaringType() and
  exists(structName(owner)) and
  exists(owner.getFile().getRelativePath()) and
  projectReads(f) > 0 and
  (
    stringField(f) and data = ""
    or
    not stringField(f) and exists(Field inner | containerField(f, inner) and data = inner.getName())
  )
select structName(owner) as struct_name, owner.getFile().getRelativePath() as file, f.getName() as field_name,
  f.getType().toString() as field_type, projectReads(f) as reads, data as container_data_field
