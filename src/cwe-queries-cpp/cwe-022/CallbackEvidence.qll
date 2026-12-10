/** Conservative, evidence-based callback propagation candidates. */
import cpp
import semmle.code.cpp.ir.dataflow.TaintTracking

predicate registeredCallback(LocalVariable var, Field field, FunctionAccess value) {
  exists(ClassAggregateLiteral init |
    var.getInitializer().getExpr().getUnconverted() = init and
    init.getAFieldExpr(field).getUnconverted() = value
  )
}

module CallbackObjectConfig implements DataFlow::ConfigSig {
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
module CallbackObjectFlow = DataFlow::Global<CallbackObjectConfig>;

/** A possible target based on local initialization and static flow of its containing object. */
predicate possibleRegisteredTarget(VariableCall call, Function target) {
  exists(LocalVariable var, Field field, FunctionAccess value, AddressOfExpr addr,
         FunctionCall registration, FieldAccess access |
    addr.getAddressable() = var and registration.getAnArgument().getUnconverted() = addr and
    call.getExpr() = access and access.getTarget() = field and
    registeredCallback(var, field, value) and target = value.getTarget() and
    target.fromSource() and target.hasDefinition() and
    CallbackObjectFlow::flow(DataFlow::exprNode(addr), DataFlow::exprNode(access.getQualifier()))
  )
}

/** A local may-taint summary; missing results do not establish input independence. */
predicate callbackMayPropagate(Function target, int inputIndex, int outputIndex) {
  exists(DataFlow::Node source, DataFlow::Node sink |
    inputIndex != outputIndex and source.asParameter(1) = target.getParameter(inputIndex) and
    sink.isFinalValueOfParameter(target.getParameter(outputIndex), 1) and
    TaintTracking::localTaint(source, sink)
  )
}

/** Assumes one-level buffer semantics; limited to callbacks with observed evidence. */
predicate evidencedCallbackStep(DataFlow::Node input, DataFlow::Node output) {
  exists(VariableCall call, Function target, int inputIndex, int outputIndex |
    possibleRegisteredTarget(call, target) and callbackMayPropagate(target, inputIndex, outputIndex) and
    inputIndex >= 0 and inputIndex < call.getNumberOfArguments() and
    outputIndex >= 0 and outputIndex < call.getNumberOfArguments() and
    input.asIndirectExpr() = call.getArgument(inputIndex) and
    output.asDefiningArgument() = call.getArgument(outputIndex)
  )
}
