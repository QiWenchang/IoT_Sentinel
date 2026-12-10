/**
 * Where received bytes land. Which functions receive is not left to a model: the socket and TLS
 * read calls are known, and so is the position of their buffer argument.
 *
 *  - `receiveCall(call, buffer, network)`: a call that fills its argument `buffer` with received
 *    bytes, either a standard receiving function or a project function that hands one of its
 *    parameters on to one (`pull(conn, buf, len)` around `recv`). A helper that also sends the
 *    same parameter is not such a function.
 *  - `receiveBufferField(field, network)`: a struct member that is passed as such a buffer. A
 *    server keeps its receive buffer in the connection object and parses it elsewhere, often
 *    through a pointer computed before the receive call, so the data cannot be followed from the
 *    call; every read of the member is a read of received bytes.
 */
import cpp

/** Standard receiving functions that take the buffer as their second argument. */
private predicate standardReceive(string name, boolean network) {
  name =
    [
      "recv", "recvfrom", "__recv_chk", "__recvfrom_chk", // sockets
      "SSL_read", "SSL_peek", "BIO_read", "mbedtls_ssl_read", "wolfSSL_read", "gnutls_record_recv", // TLS
      "lwip_recv", "lwip_recvfrom", "lwip_read", "zsock_recv", "zsock_recvfrom", "FreeRTOS_recv", // embedded stacks
      "FreeRTOS_recvfrom"
    ] and
  network = true
  or
  // A descriptor read: a socket, a serial port or a file. The surface is not known from the call.
  name = ["read", "pread", "__read_chk", "__pread_chk"] and network = false
}

/** The pointer a buffer expression starts from: `p` in `p`, `p + n`, `&p[n]`, `(char *)p`, also through a local variable. */
private Expr bufferRoot(Expr buffer) {
  result = buffer
  or
  result = bufferRoot(buffer.(PointerAddExpr).getAnOperand().getFullyConverted())
  or
  result = bufferRoot(buffer.(AddressOfExpr).getOperand().(ArrayExpr).getArrayBase().getFullyConverted())
  or
  result = bufferRoot(buffer.(Conversion).getExpr())
  or
  result = bufferRoot(buffer.(VariableAccess).getTarget().(LocalVariable).getAnAssignedValue().getFullyConverted())
}

/** Functions that send the buffer in argument 1 rather than fill it. */
private predicate standardSend(string name) {
  name =
    [
      "send", "sendto", "write", "pwrite", "__write_chk", "SSL_write", "BIO_write", "mbedtls_ssl_write",
      "wolfSSL_write", "gnutls_record_send", "lwip_send", "lwip_sendto", "lwip_write", "zsock_send",
      "zsock_sendto", "FreeRTOS_send", "FreeRTOS_sendto"
    ]
}

/**
 * A project function that passes one of its parameters on as the buffer of a receiving call.
 * A helper that also sends the same parameter (one function for both directions, chosen by a
 * flag) is left out: its call sites cannot be told apart, and half of them only write.
 */
private predicate receiveWrapper(Function wrapper, int index, boolean network) {
  exists(FunctionCall inner, int position |
    inner.getEnclosingFunction() = wrapper and
    receivePosition(inner, position, network) and
    bufferRoot(inner.getArgument(position).getFullyConverted()) = wrapper.getParameter(index).getAnAccess()
  ) and
  not exists(FunctionCall out |
    out.getEnclosingFunction() = wrapper and
    standardSend(out.getTarget().getName()) and
    bufferRoot(out.getArgument(1).getFullyConverted()) = wrapper.getParameter(index).getAnAccess()
  )
}

private predicate receivePosition(FunctionCall call, int position, boolean network) {
  exists(string name | standardReceive(name, network) and call.getTarget().hasGlobalName(name)) and position = 1
  or
  receiveWrapper(call.getTarget(), position, network)
}

/** `call` fills its argument `buffer` with received bytes. */
predicate receiveCall(FunctionCall call, Expr buffer, boolean network) {
  exists(int position | receivePosition(call, position, network) and buffer = call.getArgument(position))
}

/** A struct member that is passed as the buffer of a receiving call. */
predicate receiveBufferField(Field field, boolean network) {
  exists(FunctionCall call, Expr buffer |
    receiveCall(call, buffer, network) and
    bufferRoot(buffer.getFullyConverted()).(FieldAccess).getTarget() = field
  ) and
  (
    field.getUnspecifiedType() instanceof PointerType or
    field.getUnspecifiedType() instanceof ArrayType
  )
}
