/**
 * UNSOUND EXPERIMENT: a callee may change the field after object passing.
 * Do not use this model to suppress findings or decide that a path is safe.
 */
import cpp
import semmle.code.cpp.ir.dataflow.TaintTracking
import semmle.code.cpp.controlflow.Dominance

/**
 * A deliberately narrow, locally observed overwrite: an unescaped local object receives only direct
 * function values for this field, and a different such assignment dominates
 * the registration after the earlier assignment. This does not establish the
 * field value at the later indirect call, because a callee may change it.
 */
predicate definitelyReplaced(AssignExpr earlier, LocalVariable var, Field field,
                             FunctionAccess oldValue, FunctionCall registration) {
  exists(AssignExpr replacement, DotFieldAccess changed, FunctionAccess newValue, AddressOfExpr addr |
    addr.getAddressable() = var and registration.getAnArgument().getUnconverted() = addr and
    replacement.getLValue().getUnconverted() = changed and changed.getTarget() = field and
    changed.getQualifier().getUnconverted().(VariableAccess).getTarget() = var and
    replacement.getRValue().getUnconverted() = newValue and newValue.getTarget() != oldValue.getTarget() and
    strictlyDominates(earlier, replacement) and strictlyDominates(replacement, registration) and
    not exists(VariableAccess use |
      use.getTarget() = var and
      not exists(AssignExpr write, DotFieldAccess fieldWrite |
        write.getLValue().getUnconverted() = fieldWrite and
        fieldWrite.getQualifier().getUnconverted() = use
      ) and
      not addr.getOperand().getUnconverted() = use
    ) and
    not exists(AssignExpr write, DotFieldAccess fieldWrite |
      write.getLValue().getUnconverted() = fieldWrite and fieldWrite.getTarget() = field and
      fieldWrite.getQualifier().getUnconverted().(VariableAccess).getTarget() = var and
      not write.getRValue().getUnconverted() instanceof FunctionAccess
    )
  )
}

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
    strictlyDominates(assignment, registration) and
    not definitelyReplaced(assignment, var, field, value, registration)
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
