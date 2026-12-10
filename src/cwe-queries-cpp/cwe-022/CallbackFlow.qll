/** Bounded experimental callback input-to-output propagation inference. */
import cpp
import semmle.code.cpp.ir.dataflow.TaintTracking

private predicate registeredCallback(LocalVariable var, Field field, FunctionAccess value) {
  exists(ClassAggregateLiteral init |
    var.getInitializer().getExpr().getUnconverted() = init and
    init.getAFieldExpr(field).getUnconverted() = value
  )
}

private predicate fieldCallback(Function target) {
  exists(Field field, FunctionAccess value |
    value = field.getAnAssignedValue().getUnconverted() and
    target = value.getTarget() and target.hasDefinition() and target.getDefinition().fromSource()
  )
}

private module SummaryConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node node) {
    exists(Parameter param | node.asParameter(1) = param and fieldCallback(param.getFunction()))
  }
  predicate isSink(DataFlow::Node node) {
    exists(Parameter param | node.isFinalValueOfParameter(param, 1) and fieldCallback(param.getFunction()))
  }
}
private module Summary = TaintTracking::Global<SummaryConfig>;

private module ObjectConfig implements DataFlow::ConfigSig {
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
private module ObjectFlow = DataFlow::Global<ObjectConfig>;

/**
 * A possible callback step inferred from source rather than configured by name.
 * This is context-insensitive: unrelated callback instances may be conflated.
 * It does not establish reachability, exclusive targets, or sanitizer correctness.
 */
predicate inferredCallbackStep(DataFlow::Node inputNode, DataFlow::Node outputNode) {
  exists(VariableCall call, FieldAccess access, Field field, LocalVariable var,
         FunctionAccess value, AddressOfExpr addr, FunctionCall registration,
         Function target, Parameter inputParam, Parameter outputParam,
         DataFlow::Node parameterNode, DataFlow::Node finalNode |
    call.getExpr() = access and access.getTarget() = field and
    registeredCallback(var, field, value) and target = value.getTarget() and
    addr.getAddressable() = var and registration.getAnArgument().getUnconverted() = addr and
    ObjectFlow::flow(DataFlow::exprNode(addr), DataFlow::exprNode(access.getQualifier())) and
    inputParam.getFunction() = target and outputParam.getFunction() = target and inputParam != outputParam and
    parameterNode.asParameter(1) = inputParam and finalNode.isFinalValueOfParameter(outputParam, 1) and
    Summary::flow(parameterNode, finalNode) and
    inputNode.asIndirectExpr() = call.getArgument(inputParam.getIndex()) and
    outputNode.asDefiningArgument() = call.getArgument(outputParam.getIndex())
  )
}
