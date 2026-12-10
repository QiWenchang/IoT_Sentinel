/**
 * @name IoT C/C++ callback registration object flow
 * @description Trace a locally initialized callback-bearing object to an indirect field call; paths remain static candidates.
 * @kind path-problem
 * @problem.severity recommendation
 * @precision low
 * @id iot/cpp-callback-object-flow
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
import Flow::PathGraph

from Flow::PathNode source, Flow::PathNode sink, AddressOfExpr addr,
     LocalVariable var, FieldAccess access, Field field, FunctionAccess value,
     VariableCall call
where
  Flow::flowPath(source, sink) and
  source.getNode().asExpr() = addr and addr.getAddressable() = var and
  sink.getNode().asExpr() = access.getQualifier() and call.getExpr() = access and
  access.getTarget() = field and registeredCallback(var, field, value)
select sink.getNode(), source, sink,
  "Callback-bearing object may reach this field call; its initializer assigns " + value.getTarget().getName() + "."
