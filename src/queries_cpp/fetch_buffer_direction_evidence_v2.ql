/**
 * @name IoT buffer parameter usage observations with local alias evidence
 * @description Syntactic observations only; do not infer trust or suppress findings.
 * @kind table
 * @id iot/cpp-buffer-direction-evidence-v2
 */
import cpp
import semmle.code.cpp.ir.dataflow.DataFlow
import PublicApiBuffer
import CallbackBuffer

predicate entry(Function f, Parameter p, string scope) {
  publicApiBufferParameter(f, p) and scope = "public_api"
  or
  callbackBufferParameter(f, p) and scope = "address_taken"
}

predicate observation(Parameter p, Expr site, string kind) {
  exists(ArrayExpr access, VariableAccess base |
    base = access.getArrayBase().getUnconverted() and base.getTarget() = p and
    site = access and kind = "element_access"
  )
  or
  exists(PointerDereferenceExpr access, VariableAccess base |
    base = access.getOperand().getUnconverted() and base.getTarget() = p and
    site = access and kind = "pointee_access"
  )
  or
  exists(Expr access, VariableAccess base |
    (
      access instanceof ArrayExpr and base = access.(ArrayExpr).getArrayBase().getUnconverted()
      or
      access instanceof PointerDereferenceExpr and base = access.(PointerDereferenceExpr).getOperand().getUnconverted()
    ) and base.getTarget() = p and
    not exists(Assignment assignment |
      assignment.getLValue().getUnconverted() = access and not assignment instanceof AssignOperation
    ) and
    site = access and kind = "possible_value_read"
  )
  or
  exists(Assignment assignment, Expr lhs, VariableAccess base |
    lhs = assignment.getLValue().getUnconverted() and
    (
      lhs instanceof ArrayExpr and base = lhs.(ArrayExpr).getArrayBase().getUnconverted()
      or
      lhs instanceof PointerDereferenceExpr and base = lhs.(PointerDereferenceExpr).getOperand().getUnconverted()
    ) and base.getTarget() != p and
    DataFlow::localFlow(DataFlow::parameterNode(p), DataFlow::exprNode(base)) and
    site = lhs and kind = "possible_alias_write"
  )
  or
  exists(Assignment assignment, Expr lhs, VariableAccess base |
    lhs = assignment.getLValue().getUnconverted() and
    (
      lhs instanceof ArrayExpr and base = lhs.(ArrayExpr).getArrayBase().getUnconverted()
      or
      lhs instanceof PointerDereferenceExpr and base = lhs.(PointerDereferenceExpr).getOperand().getUnconverted()
    ) and base.getTarget() = p and site = lhs and kind = "direct_write"
  )
  or
  exists(FunctionCall call, VariableAccess arg, int i |
    arg = call.getArgument(i).getUnconverted() and arg.getTarget() = p and
    site = call and kind = "passed_to_call_arg_" + i.toString()
  )
}

from Function f, Parameter p, string scope, string kind, Expr site
where entry(f, p, scope) and observation(p, site, kind)
select scope as entry_scope, f.getName() as function_name,
  f.getDefinitionLocation().getFile().getRelativePath() as definition_file,
  f.getDefinitionLocation().getStartLine() as definition_line,
  p.getIndex() as parameter_index, p.getName() as parameter_name,
  kind as observation, site.getLocation().getFile().getRelativePath() as observation_file,
  site.getLocation().getStartLine() as observation_line,
  site.getLocation().getStartColumn() as observation_column,
  site.toString() as expression
