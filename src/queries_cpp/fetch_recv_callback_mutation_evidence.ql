/**
 * @name IoT recv to callback with alias and assignment evidence
 * @description Additional may-target observations, without excluding prior candidates or proving runtime reachability.
 * @kind table
 * @id iot/cpp-recv-callback-mutation-evidence
 */
import cpp
import semmle.code.cpp.ir.dataflow.TaintTracking
import semmle.code.cpp.controlflow.ControlFlowGraph
import semmle.code.cpp.controlflow.Dominance

/** The local object's address may flow to this direct-call argument. */
predicate objectArgument(FunctionCall registration, LocalVariable var, Expr arg) {
  exists(AddressOfExpr addr |
    addr.getAddressable() = var and addr.getEnclosingFunction() = registration.getEnclosingFunction() and
    arg = registration.getAnArgument() and
    DataFlow::localFlow(DataFlow::exprNode(addr), DataFlow::exprNode(arg))
  )
}

/** Preserve initial values; also report direct local assignments that may precede the call. */
predicate registeredCallback(LocalVariable var, Field field, FunctionAccess value,
                             FunctionCall registration, string evidence) {
  exists(ClassAggregateLiteral init |
    var.getInitializer().getExpr().getUnconverted() = init and
    init.getAFieldExpr(field).getUnconverted() = value and evidence = "initializer"
  )
  or
  exists(AssignExpr assignment, DotFieldAccess access |
    assignment.getLValue().getUnconverted() = access and access.getTarget() = field and
    access.getQualifier().getUnconverted().(VariableAccess).getTarget() = var and
    assignment.getRValue().getUnconverted() = value and
    assignment.getEnclosingFunction() = registration.getEnclosingFunction() and
    assignment.getASuccessor+() = registration and
    (
      strictlyDominates(assignment, registration) and evidence = "assignment_dominates_registration"
      or
      not strictlyDominates(assignment, registration) and evidence = "assignment_may_reach_registration"
    )
  )
}

/** May-write on the very same pointer variable in the indirect-call function. */
predicate calleeCallback(VariableCall call, Field field, FunctionAccess value, string evidence) {
  exists(AssignExpr assignment, PointerFieldAccess written, FieldAccess invoked,
         VariableAccess writtenObject, VariableAccess calledObject |
    call.getExpr() = invoked and invoked.getTarget() = field and
    assignment.getLValue().getUnconverted() = written and written.getTarget() = field and
    written.getQualifier().getUnconverted() = writtenObject and
    invoked.getQualifier().getUnconverted() = calledObject and
    writtenObject.getTarget() = calledObject.getTarget() and
    assignment.getRValue().getUnconverted() = value and
    assignment.getEnclosingFunction() = call.getEnclosingFunction() and
    assignment.getASuccessor+() = call and
    evidence = "callee_assignment_may_reach_dispatch"
  )
}

module ObjectConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node node) {
    exists(Expr objectArg, LocalVariable var, Field field, FunctionAccess value, FunctionCall call, string evidence |
      objectArgument(call, var, objectArg) and registeredCallback(var, field, value, call, evidence) and
      node.asExpr() = objectArg
    )
  }
  predicate isSink(DataFlow::Node node) {
    exists(VariableCall call, FieldAccess access |
      call.getExpr() = access and node.asExpr() = access.getQualifier()
    )
  }
}
module ObjectFlow = DataFlow::Global<ObjectConfig>;

/** A non-object argument at a direct call that receives an initialized callback object. */
predicate registrationInput(FunctionCall call, Expr arg) {
  exists(Expr objectArg, LocalVariable var, Field field, FunctionAccess value, string evidence |
    objectArgument(call, var, objectArg) and registeredCallback(var, field, value, call, evidence) and
    arg = call.getAnArgument() and arg != objectArg
  )
}

module InputConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node node) {
    exists(FunctionCall recvCall |
      recvCall.getTarget().hasGlobalName("recv") and
      node.asDefiningArgument(1) = recvCall.getArgument(1)
    )
  }
  predicate isSink(DataFlow::Node node) {
    exists(FunctionCall call, Expr arg |
      registrationInput(call, arg) and node.asIndirectExpr(1) = arg
    )
  }
}
module InputFlow = TaintTracking::Global<InputConfig>;

module RelayConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node node) {
    exists(FunctionCall call, Expr arg |
      registrationInput(call, arg) and node.asIndirectExpr(1) = arg
    )
  }
  predicate isSink(DataFlow::Node node) {
    exists(VariableCall call, int i |
      i >= 0 and i < call.getNumberOfArguments() and
      node.asIndirectExpr(1) = call.getArgument(i)
    )
  }
}
module RelayFlow = TaintTracking::Global<RelayConfig>;

from FunctionCall recvCall, DataFlow::Node input, DataFlow::Node relay, DataFlow::Node output,
     Expr objectArg, LocalVariable var, FieldAccess access, Field field,
     FunctionAccess value, Function target, VariableCall call, FunctionCall registration,
     Parameter param, Expr argument, Expr relayArgument, int i, int relayIndex, string evidence
where
  recvCall.getTarget().hasGlobalName("recv") and
  input.asDefiningArgument(1) = recvCall.getArgument(1) and
  objectArgument(registration, var, objectArg) and
  call.getExpr() = access and access.getTarget() = field and
  (registeredCallback(var, field, value, registration, evidence) or
   calleeCallback(call, field, value, evidence)) and target = value.getTarget() and
  target.hasDefinition() and target.getDefinition().fromSource() and
  ObjectFlow::flow(DataFlow::exprNode(objectArg), DataFlow::exprNode(access.getQualifier())) and
  param = target.getParameter(i) and argument = call.getArgument(i) and
  relayArgument = registration.getArgument(relayIndex) and registrationInput(registration, relayArgument) and
  relay.asIndirectExpr(1) = relayArgument and output.asIndirectExpr(1) = argument and
  InputFlow::flow(input, relay) and RelayFlow::flow(relay, output)
select recvCall.getLocation().getFile().getRelativePath() as source_file,
  recvCall.getLocation().getStartLine() as source_line,
  registration.getEnclosingFunction().getName() as registration_enclosing_function,
  registration.getLocation().getFile().getRelativePath() as registration_file,
  registration.getLocation().getStartLine() as registration_line,
  relayIndex as registration_input_index,
  call.getEnclosingFunction().getName() as dispatch_function,
  call.getLocation().getFile().getRelativePath() as call_file,
  call.getLocation().getStartLine() as call_line,
  target.getName() as callback,
  target.getDefinitionLocation().getFile().getRelativePath() as definition_file,
  target.getDefinitionLocation().getStartLine() as definition_line,
  i as argument_index, param.getName() as parameter_name,
  evidence as assignment_evidence,
  value.getLocation().getFile().getRelativePath() as assignment_file,
  value.getLocation().getStartLine() as assignment_line
