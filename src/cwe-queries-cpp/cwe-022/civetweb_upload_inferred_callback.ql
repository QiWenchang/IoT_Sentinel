/**
 * @name CivetWeb decoded upload filename reaches file path (inferred callback experiment)
 * @description Uses callback parameter summaries and object flow as possible extra steps; source and sink are manually targeted and sanitizers are not modeled.
 * @kind path-problem
 * @problem.severity warning
 * @security-severity 7.5
 * @precision low
 * @id iot/civetweb-upload-inferred-callback
 * @tags security
 *       external/cwe/cwe-022
 */
import cpp
import semmle.code.cpp.ir.dataflow.TaintTracking

predicate registeredCallback(LocalVariable var, Field field, FunctionAccess value) {
  exists(ClassAggregateLiteral init |
    var.getInitializer().getExpr().getUnconverted() = init and
    init.getAFieldExpr(field).getUnconverted() = value
  )
}

predicate fieldCallback(Function target) {
  exists(Field field, FunctionAccess value |
    value = field.getAnAssignedValue().getUnconverted() and
    target = value.getTarget() and target.hasDefinition() and target.getDefinition().fromSource()
  )
}

module CallbackSummaryConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node node) {
    exists(Parameter param | node.asParameter(1) = param and fieldCallback(param.getFunction()))
  }
  predicate isSink(DataFlow::Node node) {
    exists(Parameter param | node.isFinalValueOfParameter(param, 1) and fieldCallback(param.getFunction()))
  }
}
module CallbackSummary = TaintTracking::Global<CallbackSummaryConfig>;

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

module Config implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node node) {
    exists(FunctionCall call |
      call.getTarget().hasGlobalName("mg_url_decode") and
      call.getEnclosingFunction().getName() = "url_encoded_field_found" and
      call.getArgument(2).toString() = "filename_dec" and
      node.asDefiningArgument() = call.getArgument(2)
    )
  }
  predicate isSink(DataFlow::Node node) {
    exists(FunctionCall call |
      call.getTarget().hasGlobalName("mg_fopen") and
      call.getEnclosingFunction().getName() = "mg_handle_form_request" and
      node.asIndirectExpr() = call.getArgument(1)
    )
  }
  predicate isAdditionalFlowStep(DataFlow::Node inputNode, DataFlow::Node outputNode) {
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
      CallbackSummary::flow(parameterNode, finalNode) and
      inputNode.asIndirectExpr() = call.getArgument(inputParam.getIndex()) and
      outputNode.asDefiningArgument() = call.getArgument(outputParam.getIndex())
    )
  }
}
module Flow = TaintTracking::Global<Config>;
import Flow::PathGraph
from Flow::PathNode source, Flow::PathNode sink
where Flow::flowPath(source, sink)
select sink.getNode(), source, sink,
  "Conditional candidate: inferred callback input-to-output data flow may affect this path."
