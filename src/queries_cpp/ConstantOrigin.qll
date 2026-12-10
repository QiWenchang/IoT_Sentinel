/**
 * Compile-time constants that can end up as a secret or as a security setting: string literals,
 * constant byte tables and integer constants. Shared by the candidate listing and the generated query.
 */

import cpp

/** A call that fills its destination argument at run time (the variable is then not a fixed value). */
private predicate filledAtRunTime(Variable v) {
  exists(FunctionCall call, int position |
    call.getArgument(position).getAChild*() = v.getAnAccess() and
    (
      position = 0 and
      call.getTarget()
          .hasGlobalName([
              "memcpy", "memmove", "memset", "strcpy", "strncpy", "strcat", "strncat", "sprintf", "snprintf",
              "fgets", "bcopy", "strlcpy", "__memcpy_chk", "__strcpy_chk", "__builtin_memcpy"
            ])
      or
      position = 1 and call.getTarget().hasGlobalName(["read", "recv", "recvfrom", "pread"])
      or
      position = 0 and call.getTarget().hasGlobalName("fread")
      or
      call.getTarget()
          .getName()
          .regexpMatch("(?i).*(read|load|recv|rand|generate|derive|fill|fetch|decode|unhex|hex2bin|parse|get_|_get).*")
    )
  )
  or
  exists(Assignment store | store.getLValue() = v.getAnAccess())
  or
  exists(Assignment store, ArrayExpr element |
    store.getLValue() = element and element.getArrayBase().getAChild*() = v.getAnAccess()
  )
  or
  exists(CrementOperation change | change.getOperand() = v.getAnAccess())
}

/** A variable that holds the same non-empty text for the whole run: initialised with a literal and never written. */
predicate fixedText(Variable v) {
  v.getInitializer().getExpr().getUnconverted().(StringLiteral).getValue().length() > 0 and
  not filledAtRunTime(v) and
  not v instanceof Parameter
}

/** A variable that holds a fixed table of bytes: an initialiser list of constants, never written. */
predicate fixedBytes(Variable v) {
  exists(ArrayAggregateLiteral table |
    table = v.getInitializer().getExpr() and
    table.getArraySize() >= 4 and
    forall(Expr element | element = table.getAnElementExpr(_) | exists(element.getValue())) and
    // a table of only zeroes is usually a buffer that is filled later
    exists(Expr element | element = table.getAnElementExpr(_) | element.getValue() != "0")
  ) and
  v.getUnspecifiedType().(ArrayType).getBaseType().getSize() = 1 and
  not filledAtRunTime(v) and
  not v instanceof Parameter
}

/** `e` is, by itself, a fixed non-empty string. */
predicate textConstant(Expr e) {
  e.getUnconverted().(StringLiteral).getValue().length() > 0
  or
  fixedText(e.getUnconverted().(VariableAccess).getTarget())
  or
  // C++: a string object built directly from a literal
  exists(ConstructorCall make |
    (make = e or make = e.getUnconverted()) and
    make.getTarget().getDeclaringType().getName().matches("basic_string%") and
    make.getArgument(0).getUnconverted().(StringLiteral).getValue().length() > 0
  )
}

/** `e` is, by itself, a fixed table of bytes. */
predicate bytesConstant(Expr e) { fixedBytes(e.getUnconverted().(VariableAccess).getTarget()) }

/** `e` is a fixed secret-shaped value: text or bytes. */
predicate secretConstant(Expr e) { textConstant(e) or bytesConstant(e) }

/** `e` is an integer, enumeration or boolean with a value known at compile time. */
predicate numberConstant(Expr e, int value) {
  value = e.getValue().toInt() and
  (
    e.getUnspecifiedType() instanceof IntegralType or
    e.getUnspecifiedType() instanceof Enum
  )
}

/** The struct's own name, or the typedef that names an anonymous struct. */
string recordName(Class c) {
  not c.getName().matches("(unnamed%") and result = c.getName()
  or
  c.getName().matches("(unnamed%") and
  result = min(TypedefType alias | alias.getBaseType() = c | alias.getName())
}

/** `value` is stored into field `f`, by assignment or in an initialiser list. */
predicate storedInto(Field f, Expr value) {
  exists(Assignment store | store.getLValue().(FieldAccess).getTarget() = f and value = store.getRValue())
  or
  exists(ClassAggregateLiteral init | value = init.getAFieldExpr(f))
}

/** A comparison routine for strings or byte ranges; `left` and `right` are the compared operands. */
predicate comparison(FunctionCall call, Expr left, Expr right) {
  (
    call.getTarget()
        .hasGlobalName([
            "strcmp", "strncmp", "strcasecmp", "strncasecmp", "memcmp", "bcmp", "CRYPTO_memcmp", "timingsafe_bcmp",
            "timingsafe_memcmp", "consttime_memequal", "mbedtls_ct_memcmp", "wcscmp", "stricmp", "strnicmp",
            "__builtin_strcmp", "__builtin_memcmp", "__builtin_strncmp"
          ])
    or
    call.getTarget().getName().regexpMatch("(?i).*(str|mem|string|buf|safe|secure|const|ct_).*(cmp|equal|compare).*") and
    call.getNumberOfArguments() >= 2
  ) and
  left = call.getArgument(0) and
  right = call.getArgument(1)
}

/** The identifier an operand reads: a variable or field name. */
string operandName(Expr e) {
  result = e.getUnconverted().(VariableAccess).getTarget().getName()
  or
  result = e.getUnconverted().(ArrayExpr).getArrayBase().(VariableAccess).getTarget().getName()
  or
  result = e.getUnconverted().(AddressOfExpr).getOperand().(VariableAccess).getTarget().getName()
  or
  result = e.getUnconverted().(PointerDereferenceExpr).getOperand().(VariableAccess).getTarget().getName()
}
