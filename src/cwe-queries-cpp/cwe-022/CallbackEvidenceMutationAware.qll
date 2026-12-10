/** Experimental may-flow candidates including same-pointer callee assignments. */
import cpp
import semmle.code.cpp.ir.dataflow.TaintTracking
import semmle.code.cpp.controlflow.Dominance

predicate registeredCallback(LocalVariable var, Field field, FunctionAccess value, FunctionCall registration) {
  exists(ClassAggregateLiteral init |
    var.getInitializer().getExpr().getUnconverted() = init and
    init.getAFieldExpr(field).getUnconverted() = value
  )
  or
  exists(AssignExpr assignment, DotFieldAccess access |
    assignment.getLValue().getUnconverted() = access and access.getTarget() = field and
    access.getQualifier().getUnconverted().(VariableAccess).getTarget() = var and
    assignment.getRValue().getUnconverted() = value and
    strictlyDominates(assignment, registration)
  )
}

module CallbackObjectConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node node) {
    exists(AddressOfExpr addr, LocalVariable var, Field field, FunctionAccess value, FunctionCall call |
      registeredCallback(var, field, value, call) and addr.getAddressable() = var and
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
    registeredCallback(var, field, value, registration) and target = value.getTarget() and
    target.fromSource() and target.hasDefinition() and
    CallbackObjectFlow::flow(DataFlow::exprNode(addr), DataFlow::exprNode(access.getQualifier()))
  )
  or
  exists(AssignExpr assignment, PointerFieldAccess written, FieldAccess invoked,
         FunctionAccess value, VariableAccess lhsObject, VariableAccess callObject |
    call.getExpr() = invoked and assignment.getLValue().getUnconverted() = written and
    written.getTarget() = invoked.getTarget() and
    written.getQualifier().getUnconverted() = lhsObject and
    invoked.getQualifier().getUnconverted() = callObject and
    lhsObject.getTarget() = callObject.getTarget() and
    assignment.getRValue().getUnconverted() = value and target = value.getTarget() and
    target.fromSource() and target.hasDefinition() and strictlyDominates(assignment, call)
  )
}

predicate callbackParameter(Parameter p) {
  exists(FunctionAccess ref | ref.getTarget() = p.getFunction() and p.getFunction().fromSource())
}

module CallbackBodyConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node node) {
    exists(Parameter p | callbackParameter(p) and node.asParameter(1) = p)
  }
  predicate isSink(DataFlow::Node node) {
    exists(Parameter p | callbackParameter(p) and node.isFinalValueOfParameter(p, 1))
  }
}
module CallbackBodyFlow = TaintTracking::Global<CallbackBodyConfig>;

/** A cross-function may-taint summary; missing results do not establish input independence. */
predicate callbackMayPropagate(Function target, int inputIndex, int outputIndex) {
  exists(DataFlow::Node source, DataFlow::Node sink |
    inputIndex != outputIndex and source.asParameter(1) = target.getParameter(inputIndex) and
    sink.isFinalValueOfParameter(target.getParameter(outputIndex), 1) and
    CallbackBodyFlow::flow(source, sink)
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
