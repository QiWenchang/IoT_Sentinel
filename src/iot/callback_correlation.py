"""Render opt-in registration-input callback evidence; not a context-sensitive proof."""


def render_preamble(source_clauses):
    return '''module CallbackSourceConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node node) {
''' + source_clauses + '''
  }
  predicate isSink(DataFlow::Node node) {
    exists(FunctionCall registration, Expr argument |
      callbackRegistrationInput(registration, argument) and node.asIndirectExpr(1) = argument
    )
  }
}
module CallbackSourceFlow = TaintTracking::Global<CallbackSourceConfig>;

module CallbackRelayConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node node) {
    exists(FunctionCall registration, Expr argument |
      callbackRegistrationInput(registration, argument) and node.asIndirectExpr(1) = argument
    )
  }
  predicate isSink(DataFlow::Node node) {
    exists(VariableCall call, int i |
      i >= 0 and i < call.getNumberOfArguments() and node.asIndirectExpr(1) = call.getArgument(i)
    )
  }
}
module CallbackRelayFlow = TaintTracking::Global<CallbackRelayConfig>;

'''


def render_correlated_step():
    return '''    exists(VariableCall call, Function target, FunctionCall registration,
           Expr objectArg, Expr registrationArg, DataFlow::Node source, DataFlow::Node relay,
           int inputIndex, int outputIndex |
      possibleRegisteredTargetAt(call, target, registration, objectArg) and
      registrationArg = registration.getAnArgument() and registrationArg != objectArg and
      relay.asIndirectExpr(1) = registrationArg and
      inputIndex != outputIndex and inputIndex >= 0 and inputIndex < call.getNumberOfArguments() and
      outputIndex >= 0 and outputIndex < call.getNumberOfArguments() and
      input.asIndirectExpr(1) = call.getArgument(inputIndex) and
      output.asDefiningArgument(1) = call.getArgument(outputIndex) and
      callbackMayPropagate(target, inputIndex, outputIndex) and
      CallbackSourceFlow::flow(source, relay) and CallbackRelayFlow::flow(relay, input)
    )'''
