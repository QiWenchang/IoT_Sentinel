/**
 * @name IoT C/C++ possible callback registrations with object flow
 * @description Match callback field initialization to a field call when the initialized object's address has static data flow to the call.
 * @kind table
 * @id iot/cpp-callback-object-flow-table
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
      registeredCallback(var, field, value) and
      addr.getAddressable() = var and call.getAnArgument().getUnconverted() = addr and
      node.asExpr() = addr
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
     FunctionAccess value, Function target, VariableCall call, FunctionCall registration
where
  addr.getAddressable() = var and registration.getAnArgument().getUnconverted() = addr and
  call.getExpr() = access and access.getTarget() = field and
  registeredCallback(var, field, value) and target = value.getTarget() and
  target.hasDefinition() and target.getDefinition().fromSource() and
  Flow::flow(DataFlow::exprNode(addr), DataFlow::exprNode(access.getQualifier()))
select call.getLocation().getFile().getRelativePath() as call_file,
  call.getLocation().getStartLine() as call_line,
  target.getName() as callee,
  target.getDefinitionLocation().getFile().getRelativePath() as definition_file,
  target.getDefinitionLocation().getStartLine() as definition_start,
  target.getDefinition().getBlock().getLocation().getEndLine() as definition_end,
  value.getLocation().getFile().getRelativePath() as assignment_file,
  value.getLocation().getStartLine() as assignment_line,
  registration.getLocation().getFile().getRelativePath() as registration_file,
  registration.getLocation().getStartLine() as registration_line
