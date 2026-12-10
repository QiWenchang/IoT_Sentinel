/**
 * @name IoT callback object flow and argument positions
 * @description Possible initialized callback object flow to a field dispatch, without reachability or attacker-control proof.
 * @kind table
 * @id iot/cpp-callback-argument-evidence
 */
import cpp
import semmle.code.cpp.ir.dataflow.DataFlow

predicate registeredCallback(LocalVariable var, Field field, FunctionAccess value) {
  exists(ClassAggregateLiteral init |
    var.getInitializer().getExpr().getUnconverted() = init and
    init.getAFieldExpr(field).getUnconverted() = value
  )
}

module Config implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node node) {
    exists(AddressOfExpr addr, LocalVariable var, Field field, FunctionAccess value, FunctionCall call |
      registeredCallback(var, field, value) and addr.getAddressable() = var and
      call.getAnArgument().getUnconverted() = addr and node.asExpr() = addr
    )
  }
  predicate isSink(DataFlow::Node node) {
    exists(VariableCall call, FieldAccess access |
      call.getExpr() = access and node.asExpr() = access.getQualifier()
    )
  }
}
module Flow = DataFlow::Global<Config>;

from AddressOfExpr addr, LocalVariable var, FieldAccess access, Field field,
     FunctionAccess value, Function target, VariableCall call, FunctionCall registration,
     Parameter param, Expr argument, int i
where
  addr.getAddressable() = var and registration.getAnArgument().getUnconverted() = addr and
  call.getExpr() = access and access.getTarget() = field and
  registeredCallback(var, field, value) and target = value.getTarget() and
  target.hasDefinition() and target.getDefinition().fromSource() and
  Flow::flow(DataFlow::exprNode(addr), DataFlow::exprNode(access.getQualifier())) and
  param = target.getParameter(i) and argument = call.getArgument(i)
select call.getLocation().getFile().getRelativePath() as call_file,
  call.getLocation().getStartLine() as call_line, target.getName() as callback,
  target.getDefinitionLocation().getFile().getRelativePath() as definition_file,
  target.getDefinitionLocation().getStartLine() as definition_line,
  i as argument_index, argument.toString() as argument_expression,
  param.getName() as parameter_name,
  value.getLocation().getFile().getRelativePath() as assignment_file,
  value.getLocation().getStartLine() as assignment_line,
  registration.getLocation().getFile().getRelativePath() as registration_file,
  registration.getLocation().getStartLine() as registration_line
