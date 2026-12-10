/**
 * @name Copy may exceed a buffer sized by a narrowed length
 * @description Syntactically related length narrowing, allocation and copy are evidence for review, not proof of attacker control or overflow.
 * @kind problem
 * @problem.severity warning
 * @precision low
 * @id iot/cpp-heap-narrowed-copy-candidate
 * @tags security
 *       external/cwe/cwe-122
 *       external/cwe/cwe-197
 */
import cpp

/** Compare variable/field chains, including the root object; this is not alias analysis. */
predicate sameAccess(Expr left, Expr right) {
  exists(VariableAccess l, VariableAccess r |
    l = left.getUnconverted() and r = right.getUnconverted() and
    l.getTarget() = r.getTarget() and
    (
      not exists(l.getQualifier()) and not exists(r.getQualifier())
      or
      exists(Expr lq, Expr rq |
        lq = l.getQualifier() and rq = r.getQualifier() and sameAccess(lq, rq)
      )
    )
  )
}

from AssignExpr narrowing, AssignExpr allocation, FunctionCall allocCall, FunctionCall copy
where
  narrowing.getEnclosingFunction() = allocation.getEnclosingFunction() and
  allocation.getEnclosingFunction() = copy.getEnclosingFunction() and
  narrowing.getLocation().getStartLine() < allocation.getLocation().getStartLine() and
  allocation.getLocation().getStartLine() < copy.getLocation().getStartLine() and
  narrowing.getLValue().getType().getUnspecifiedType().resolveTypedefs().getUnspecifiedType() instanceof IntegralType and
  narrowing.getRValue().getUnconverted().getType().getUnspecifiedType().resolveTypedefs().getUnspecifiedType() instanceof IntegralType and
  narrowing.getLValue().getType().getSize() > 0 and
  narrowing.getLValue().getType().getSize() < narrowing.getRValue().getUnconverted().getType().getSize() and
  allocCall = allocation.getRValue().getUnconverted() and allocCall.getTarget().hasGlobalName("malloc") and
  sameAccess(narrowing.getLValue(), allocCall.getArgument(0)) and
  copy.getTarget().hasGlobalName("memcpy") and
  sameAccess(allocation.getLValue(), copy.getArgument(0)) and
  sameAccess(narrowing.getRValue(), copy.getArgument(2))
select copy, "A copy uses the original length after a narrower assignment at $@ and allocation at $@; compare the declarations at $@ and $@, then check bounds and input control.",
  narrowing, "the narrower assignment", allocCall, "the allocation",
  narrowing.getRValue().getUnconverted().(VariableAccess).getTarget(), "the original length declaration",
  narrowing.getLValue().getUnconverted().(VariableAccess).getTarget(), "the narrow length declaration"
