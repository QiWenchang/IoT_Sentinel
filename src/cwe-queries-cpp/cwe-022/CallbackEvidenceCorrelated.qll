/** Experimental callback candidates including field assignments and helper calls. */
import cpp
import semmle.code.cpp.ir.dataflow.TaintTracking
import semmle.code.cpp.controlflow.Dominance
import semmle.code.cpp.controlflow.ControlFlowGraph

/** A local object's address can reach an argument through a local pointer alias. */
predicate registrationObject(FunctionCall registration, LocalVariable var, Expr objectArg) {
  exists(AddressOfExpr addr |
    addr.getAddressable() = var and addr.getEnclosingFunction() = registration.getEnclosingFunction() and
    objectArg = registration.getAnArgument() and
    DataFlow::localFlow(DataFlow::exprNode(addr), DataFlow::exprNode(objectArg))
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
    strictlyDominates(assignment, registration)
  )
  or
  exists(AssignExpr assignment, DotFieldAccess access |
    assignment.getLValue().getUnconverted() = access and access.getTarget() = field and
    access.getQualifier().getUnconverted().(VariableAccess).getTarget() = var and
    assignment.getRValue().getUnconverted() = value and
    assignment.getEnclosingFunction() = registration.getEnclosingFunction() and
    assignment.getASuccessor+() = registration
  )
}

module CallbackObjectConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node node) {
    exists(AddressOfExpr addr, LocalVariable var, Field field, FunctionAccess value, FunctionCall call |
      registeredCallback(var, field, value, call) and addr.getAddressable() = var and
      call.getAnArgument().getUnconverted() = addr and node.asExpr() = addr
    )
    or
    exists(Expr objectArg, LocalVariable var, Field field, FunctionAccess value, FunctionCall call |
      registrationObject(call, var, objectArg) and registeredCallback(var, field, value, call) and
      node.asExpr() = objectArg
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
  exists(LocalVariable var, Field field, FunctionAccess value, Expr objectArg,
         FunctionCall registration, FieldAccess access |
    registrationObject(registration, var, objectArg) and
    call.getExpr() = access and access.getTarget() = field and
    registeredCallback(var, field, value, registration) and target = value.getTarget() and
    target.fromSource() and target.hasDefinition() and
    CallbackObjectFlow::flow(DataFlow::exprNode(objectArg), DataFlow::exprNode(access.getQualifier()))
  )
  or
  exists(LocalVariable var, Field field, FunctionAccess initialValue, Expr objectArg,
         FunctionCall registration, FieldAccess invoked, AssignExpr assignment,
         PointerFieldAccess written, FunctionAccess newValue,
         VariableAccess writtenObject, VariableAccess calledObject |
    registrationObject(registration, var, objectArg) and
    registeredCallback(var, field, initialValue, registration) and
    call.getExpr() = invoked and invoked.getTarget() = field and
    CallbackObjectFlow::flow(DataFlow::exprNode(objectArg), DataFlow::exprNode(invoked.getQualifier())) and
    assignment.getLValue().getUnconverted() = written and written.getTarget() = field and
    written.getQualifier().getUnconverted() = writtenObject and
    invoked.getQualifier().getUnconverted() = calledObject and
    writtenObject.getTarget() = calledObject.getTarget() and
    assignment.getRValue().getUnconverted() = newValue and target = newValue.getTarget() and
    assignment.getEnclosingFunction() = call.getEnclosingFunction() and
    assignment.getASuccessor+() = call and target.fromSource() and target.hasDefinition()
  )
}

/** Expose the same possible target together with its registration and object argument. */
predicate possibleRegisteredTargetAt(VariableCall call, Function target,
                                     FunctionCall registration, Expr objectArg) {
  exists(LocalVariable var, Field field, FunctionAccess value, FieldAccess access |
    registrationObject(registration, var, objectArg) and
    call.getExpr() = access and access.getTarget() = field and
    registeredCallback(var, field, value, registration) and target = value.getTarget() and
    target.fromSource() and target.hasDefinition() and
    CallbackObjectFlow::flow(DataFlow::exprNode(objectArg), DataFlow::exprNode(access.getQualifier()))
  )
  or
  exists(LocalVariable var, Field field, FunctionAccess initialValue, FieldAccess invoked,
         AssignExpr assignment, PointerFieldAccess written, FunctionAccess newValue,
         VariableAccess writtenObject, VariableAccess calledObject |
    registrationObject(registration, var, objectArg) and
    registeredCallback(var, field, initialValue, registration) and
    call.getExpr() = invoked and invoked.getTarget() = field and
    CallbackObjectFlow::flow(DataFlow::exprNode(objectArg), DataFlow::exprNode(invoked.getQualifier())) and
    assignment.getLValue().getUnconverted() = written and written.getTarget() = field and
    written.getQualifier().getUnconverted() = writtenObject and
    invoked.getQualifier().getUnconverted() = calledObject and
    writtenObject.getTarget() = calledObject.getTarget() and
    assignment.getRValue().getUnconverted() = newValue and target = newValue.getTarget() and
    assignment.getEnclosingFunction() = call.getEnclosingFunction() and
    assignment.getASuccessor+() = call and target.fromSource() and target.hasDefinition()
  )
}

/** Candidate non-object inputs passed alongside a locally observed callback object. */
predicate callbackRegistrationInput(FunctionCall registration, Expr argument) {
  exists(LocalVariable var, Field field, FunctionAccess value, Expr objectArg |
    registrationObject(registration, var, objectArg) and
    registeredCallback(var, field, value, registration) and
    argument = registration.getAnArgument() and argument != objectArg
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
