/**
 * @name IoT C/C++ constant slots
 * @description Places where a compile-time constant is handed to something whose name suggests a secret
 *              (a credential or a key) or a security setting (a verification switch). The listing is a
 *              broad lexical pre-selection; which slots really are secrets or settings is decided later.
 *              Constant values of secrets are never listed.
 * @kind table
 * @id iot/cpp-constant-slots
 */

import cpp
import ConstantOrigin

bindingset[name]
predicate secretWord(string name) {
  name.regexpMatch("(?i).*(passw|passphrase|pwd|secret|psk|token|credential|apikey|api_key|privkey|private|hmac|cipher|crypt|aes|salt|login|username|user_name|key).*")
  or
  name.regexpMatch("(?i)(.*[^a-z])?(iv|pin|pass|user|seed|nonce|auth|cred)([^a-z].*)?")
}

bindingset[name]
predicate settingWord(string name) {
  name.regexpMatch("(?i).*(verif|cert|peer|insecure|hostname|common_name|commonname|x509|trust|skip|ssl|tls|selfsign|self_sign|expired|crl|authmode|auth_mode|validat|check_ca|chain).*")
}

string kindOf(Expr e) {
  textConstant(e) and result = "string"
  or
  bytesConstant(e) and result = "bytes"
}

string declaredIn(Function f) {
  if exists(f.getDefinition().getFile().getRelativePath())
  then result = f.getDefinition().getFile().getRelativePath()
  else result = "external"
}

string parameterName(Function f, int index) {
  exists(f.getParameter(index)) and
  if f.getParameter(index).getName() != ""
  then result = f.getParameter(index).getName()
  else result = "arg" + index.toString()
}

/** A macro whose expansion is exactly this expression, when there is one. */
string spelled(Expr e) {
  result = min(MacroInvocation use | use.getExpr() = e | use.getMacroName())
  or
  not exists(MacroInvocation use | use.getExpr() = e) and result = e.getValue()
}

predicate secretArgument(Function f, int index, string kind, FunctionCall call) {
  call.getTarget() = f and
  call.fromSource() and
  kind = kindOf(call.getArgument(index)) and
  not comparison(call, _, _) and
  (secretWord(f.getName()) or secretWord(parameterName(f, index)))
}

predicate secretField(Field f, string kind, Expr value) {
  storedInto(f, value) and
  kind = kindOf(value) and
  secretWord(f.getName()) and
  exists(recordName(f.getDeclaringType()))
}

predicate secretComparison(Function scope, string name, string kind, FunctionCall call) {
  exists(Expr constant, Expr other |
    (comparison(call, constant, other) or comparison(call, other, constant)) and
    kind = kindOf(constant) and
    not secretConstant(other) and
    name = operandName(other) and
    scope = call.getEnclosingFunction() and
    (secretWord(name) or secretWord(scope.getName()))
  )
}

/** A function that hands out a fixed secret: its name says what it returns and it returns a constant. */
predicate secretReturn(Function f, string kind, ReturnStmt exit) {
  exit.getEnclosingFunction() = f and
  kind = kindOf(exit.getExpr()) and
  secretWord(f.getName()) and
  f.fromSource()
}

predicate settingArgument(Function f, int index, FunctionCall call, string value) {
  call.getTarget() = f and
  call.fromSource() and
  numberConstant(call.getArgument(index), _) and
  value = spelled(call.getArgument(index)) and
  (settingWord(f.getName()) or settingWord(parameterName(f, index)))
}

predicate settingField(Field f, Expr stored, string value) {
  storedInto(f, stored) and
  numberConstant(stored, _) and
  value = spelled(stored) and
  settingWord(f.getName()) and
  exists(recordName(f.getDeclaringType()))
}

from string slot, string owner, string name, int position, string type, string kind, string values, int uses, string file
where
  exists(Function f |
    slot = "argument" and
    owner = f.getName() and
    name = parameterName(f, position) and
    file = declaredIn(f) and
    type = f.getParameter(position).getType().toString() and
    values = "" and
    secretArgument(f, position, kind, _) and
    uses = count(FunctionCall call | secretArgument(f, position, kind, call))
  )
  or
  exists(Field f |
    slot = "field" and
    owner = recordName(f.getDeclaringType()) and
    name = f.getName() and
    position = -1 and
    file = "" and
    type = f.getType().toString() and
    values = "" and
    secretField(f, kind, _) and
    uses = count(Expr value | secretField(f, kind, value))
  )
  or
  exists(Function scope |
    slot = "comparison" and
    owner = scope.getName() and
    position = -1 and
    file = "" and
    type = "" and
    values = "" and
    secretComparison(scope, name, kind, _) and
    uses = count(FunctionCall call | secretComparison(scope, name, kind, call))
  )
  or
  exists(Function f |
    slot = "return" and
    owner = f.getName() and
    name = "value" and
    position = -1 and
    file = "" and
    type = f.getType().toString() and
    values = "" and
    secretReturn(f, kind, _) and
    uses = count(ReturnStmt exit | secretReturn(f, kind, exit))
  )
  or
  exists(Function f |
    slot = "argument" and
    kind = "integer" and
    owner = f.getName() and
    name = parameterName(f, position) and
    file = declaredIn(f) and
    type = f.getParameter(position).getType().toString() and
    settingArgument(f, position, _, _) and
    uses = count(FunctionCall call | settingArgument(f, position, call, _)) and
    values = concat(string v | settingArgument(f, position, _, v) | v, " " order by v)
  )
  or
  exists(Field f |
    slot = "field" and
    kind = "integer" and
    owner = recordName(f.getDeclaringType()) and
    name = f.getName() and
    position = -1 and
    file = "" and
    type = f.getType().toString() and
    settingField(f, _, _) and
    uses = count(Expr stored | settingField(f, stored, _)) and
    values = concat(string v | settingField(f, _, v) | v, " " order by v)
  )
select slot, owner, name, position, type, kind, values, uses, file
