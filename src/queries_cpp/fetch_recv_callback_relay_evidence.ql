/**
 * @name IoT recv to callback argument through registration call evidence
 * @description Joins possible object flow and recv taint through one registration argument; context correlation and runtime reachability are not established.
 * @kind table
 * @id iot/cpp-recv-callback-relay-evidence
 */
import cpp
import semmle.code.cpp.ir.dataflow.TaintTracking

predicate registeredCallback(LocalVariable var, Field field, FunctionAccess value) {
  exists(ClassAggregateLiteral init |
    var.getInitializer().getExpr().getUnconverted() = init and
    init.getAFieldExpr(field).getUnconverted() = value
  )
}

module ObjectConfig implements DataFlow::ConfigSig {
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
module ObjectFlow = DataFlow::Global<ObjectConfig>;

/** A non-object argument at a direct call that receives an initialized callback object. */
predicate registrationInput(FunctionCall call, Expr arg) {
  exists(AddressOfExpr addr, LocalVariable var, Field field, FunctionAccess value |
    registeredCallback(var, field, value) and addr.getAddressable() = var and
    call.getAnArgument().getUnconverted() = addr and arg = call.getAnArgument() and
    arg.getUnconverted() != addr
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
     AddressOfExpr addr, LocalVariable var, FieldAccess access, Field field,
     FunctionAccess value, Function target, VariableCall call, FunctionCall registration,
     Parameter param, Expr argument, Expr relayArgument, int i, int relayIndex
where
  recvCall.getTarget().hasGlobalName("recv") and
  input.asDefiningArgument(1) = recvCall.getArgument(1) and
  addr.getAddressable() = var and registration.getAnArgument().getUnconverted() = addr and
  call.getExpr() = access and access.getTarget() = field and
  registeredCallback(var, field, value) and target = value.getTarget() and
  target.hasDefinition() and target.getDefinition().fromSource() and
  ObjectFlow::flow(DataFlow::exprNode(addr), DataFlow::exprNode(access.getQualifier())) and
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
  value.getLocation().getFile().getRelativePath() as assignment_file,
  value.getLocation().getStartLine() as assignment_line
