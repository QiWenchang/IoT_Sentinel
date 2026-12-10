"""IoT attack-surface knowledge used by the detector.

Three things live here, and they are what makes the analysis IoT-specific:

* ``SURFACES``: the ways untrusted data reaches a device, each with the position an
  attacker needs. Every source in a generated query carries one, so a finding says
  which part of the device's attack surface it starts from.
* ``MODELS``: built-in sources for network stacks, device protocols and firmware
  interfaces that never call ``recv``: packet buffers of RTOS stacks, message
  structures of device protocols, management-interface getters, bus messages.
* ``CONFIG_STORES``: key-value configuration stores. A value written under a key and
  read back under the same key is a second-order channel between the management
  interface and privileged code.

The models were written from the public interfaces of the named stacks and their struct, field and
function names were checked against the upstream headers of those projects. A model whose
names do not occur in the analysed project matches nothing. A model says where data
enters, not that an attacker controls it in a given product.
"""

# Attacker positions, most exposed first; used to order findings.
POSITIONS = ('remote', 'proximity', 'authenticated', 'second-order', 'local', 'physical', 'unknown')

SURFACES = {
    'network.packet': {
        'position': 'remote',
        'title': 'Frames and packets handed up by a driver or network stack',
        'hint': 'raw Ethernet/IP/6LoWPAN/UDP/TCP data in a stack buffer (pbuf, net_buf, pktsnip, uip_buf), packet-input hooks'},
    'network.service': {
        'position': 'remote',
        'title': 'Messages of a network service the device runs or consumes',
        'hint': 'DHCP, DNS, mDNS, UPnP/SSDP, MQTT, CoAP, LwM2M, Modbus, PPP, SNMP, TR-069, NTP, TFTP requests, replies and options'},
    'web.management': {
        'position': 'authenticated',
        'title': 'Parameters of the web or REST management interface',
        'hint': 'CGI/form/query variables, URI, headers and uploads handled by the device web server'},
    'wireless.link': {
        'position': 'proximity',
        'title': 'Data from a short-range radio link',
        'hint': 'BLE advertising/GATT/L2CAP, Zigbee, Thread, 802.15.4, Wi-Fi management frames, provisioning payloads'},
    'cloud.update': {
        'position': 'remote',
        'title': 'Cloud commands and firmware or configuration images',
        'hint': 'cloud/broker messages addressed to the device, OTA images, downloaded configuration'},
    'ipc.bus': {
        'position': 'local',
        'title': 'Messages from other processes on the device',
        'hint': 'ubus/blobmsg, D-Bus, netlink or UNIX-socket control messages'},
    'config.store': {
        'position': 'second-order',
        'title': 'Values read back from the configuration store',
        'hint': 'nvram, uci or flash key-value settings that the management interface can set earlier'},
    'peripheral.io': {
        'position': 'physical',
        'title': 'Data from a peripheral or debug port',
        'hint': 'UART/serial, AT-command responses, USB, I2C/SPI sensor data, removable storage'},
    'local.cli': {
        'position': 'local',
        'title': 'Command line, environment and local files',
        'hint': 'argv, environment variables, files read from the local filesystem'},
    'other': {
        'position': 'unknown',
        'title': 'External data whose surface is not identified',
        'hint': 'use only when none of the others fits'},
}

# kind: field (struct, field), global (name), return (function); role: data or length.
MODELS = [
    # lwIP
    {'kind': 'field', 'struct': 'pbuf', 'field': 'payload', 'role': 'data', 'surface': 'network.packet', 'stack': 'lwIP'},
    {'kind': 'field', 'struct': 'pbuf', 'field': 'len', 'role': 'length', 'surface': 'network.packet', 'stack': 'lwIP'},
    {'kind': 'field', 'struct': 'pbuf', 'field': 'tot_len', 'role': 'length', 'surface': 'network.packet', 'stack': 'lwIP'},
    # uIP / Contiki / Contiki-NG
    {'kind': 'global', 'name': 'uip_buf', 'role': 'data', 'surface': 'network.packet', 'stack': 'uIP/Contiki'},
    {'kind': 'global', 'name': 'uip_aligned_buf', 'role': 'data', 'surface': 'network.packet', 'stack': 'uIP/Contiki'},
    # In Contiki-NG uip_buf is a macro for the u8 member of the aligned buffer union.
    {'kind': 'field', 'struct': 'uip_buf_t', 'field': 'u8', 'role': 'data', 'surface': 'network.packet', 'stack': 'Contiki-NG'},
    {'kind': 'global', 'name': 'uip_appdata', 'role': 'data', 'surface': 'network.packet', 'stack': 'uIP/Contiki'},
    {'kind': 'global', 'name': 'uip_len', 'role': 'length', 'surface': 'network.packet', 'stack': 'uIP/Contiki'},
    {'kind': 'return', 'function': 'packetbuf_dataptr', 'role': 'data', 'surface': 'wireless.link', 'stack': 'Contiki'},
    {'kind': 'return', 'function': 'packetbuf_hdrptr', 'role': 'data', 'surface': 'wireless.link', 'stack': 'Contiki'},
    {'kind': 'return', 'function': 'packetbuf_datalen', 'role': 'length', 'surface': 'wireless.link', 'stack': 'Contiki'},
    # Zephyr
    {'kind': 'field', 'struct': 'net_buf', 'field': 'data', 'role': 'data', 'surface': 'network.packet', 'stack': 'Zephyr'},
    {'kind': 'field', 'struct': 'net_buf', 'field': 'len', 'role': 'length', 'surface': 'network.packet', 'stack': 'Zephyr'},
    {'kind': 'field', 'struct': 'net_buf_simple', 'field': 'data', 'role': 'data', 'surface': 'wireless.link', 'stack': 'Zephyr'},
    {'kind': 'field', 'struct': 'net_buf_simple', 'field': 'len', 'role': 'length', 'surface': 'wireless.link', 'stack': 'Zephyr'},
    {'kind': 'return', 'function': 'net_buf_simple_pull_mem', 'role': 'data', 'surface': 'wireless.link', 'stack': 'Zephyr'},
    {'kind': 'return', 'function': 'net_buf_pull_mem', 'role': 'data', 'surface': 'network.packet', 'stack': 'Zephyr'},
    {'kind': 'return', 'function': 'net_pkt_get_data', 'role': 'data', 'surface': 'network.packet', 'stack': 'Zephyr'},
    # RIOT GNRC
    {'kind': 'field', 'struct': 'gnrc_pktsnip', 'field': 'data', 'role': 'data', 'surface': 'network.packet', 'stack': 'RIOT'},
    {'kind': 'field', 'struct': 'gnrc_pktsnip', 'field': 'size', 'role': 'length', 'surface': 'network.packet', 'stack': 'RIOT'},
    {'kind': 'field', 'struct': 'gnrc_pktsnip_t', 'field': 'data', 'role': 'data', 'surface': 'network.packet', 'stack': 'RIOT'},
    {'kind': 'field', 'struct': 'gnrc_pktsnip_t', 'field': 'size', 'role': 'length', 'surface': 'network.packet', 'stack': 'RIOT'},
    {'kind': 'field', 'struct': 'coap_pkt_t', 'field': 'payload', 'role': 'data', 'surface': 'network.service', 'stack': 'RIOT nanocoap'},
    {'kind': 'field', 'struct': 'coap_pkt_t', 'field': 'payload_len', 'role': 'length', 'surface': 'network.service', 'stack': 'RIOT nanocoap'},
    # FreeRTOS-Plus-TCP
    {'kind': 'field', 'struct': 'xNETWORK_BUFFER', 'field': 'pucEthernetBuffer', 'role': 'data', 'surface': 'network.packet', 'stack': 'FreeRTOS-Plus-TCP'},
    {'kind': 'field', 'struct': 'xNETWORK_BUFFER', 'field': 'xDataLength', 'role': 'length', 'surface': 'network.packet', 'stack': 'FreeRTOS-Plus-TCP'},
    {'kind': 'field', 'struct': 'NetworkBufferDescriptor_t', 'field': 'pucEthernetBuffer', 'role': 'data', 'surface': 'network.packet', 'stack': 'FreeRTOS-Plus-TCP'},
    {'kind': 'field', 'struct': 'NetworkBufferDescriptor_t', 'field': 'xDataLength', 'role': 'length', 'surface': 'network.packet', 'stack': 'FreeRTOS-Plus-TCP'},
    # NetX Duo (Azure RTOS / Eclipse ThreadX)
    {'kind': 'field', 'struct': 'NX_PACKET', 'field': 'nx_packet_prepend_ptr', 'role': 'data', 'surface': 'network.packet', 'stack': 'NetX Duo'},
    {'kind': 'field', 'struct': 'NX_PACKET', 'field': 'nx_packet_length', 'role': 'length', 'surface': 'network.packet', 'stack': 'NetX Duo'},
    # Mynewt NimBLE
    {'kind': 'field', 'struct': 'os_mbuf', 'field': 'om_data', 'role': 'data', 'surface': 'wireless.link', 'stack': 'NimBLE'},
    {'kind': 'field', 'struct': 'os_mbuf', 'field': 'om_len', 'role': 'length', 'surface': 'wireless.link', 'stack': 'NimBLE'},
    # MQTT clients
    {'kind': 'field', 'struct': 'mosquitto_message', 'field': 'payload', 'role': 'data', 'surface': 'cloud.update', 'stack': 'libmosquitto'},
    {'kind': 'field', 'struct': 'mosquitto_message', 'field': 'topic', 'role': 'data', 'surface': 'cloud.update', 'stack': 'libmosquitto'},
    {'kind': 'field', 'struct': 'mosquitto_message', 'field': 'payloadlen', 'role': 'length', 'surface': 'cloud.update', 'stack': 'libmosquitto'},
    {'kind': 'field', 'struct': 'MQTTMessage', 'field': 'payload', 'role': 'data', 'surface': 'cloud.update', 'stack': 'Paho embedded'},
    {'kind': 'field', 'struct': 'MQTTMessage', 'field': 'payloadlen', 'role': 'length', 'surface': 'cloud.update', 'stack': 'Paho embedded'},
    {'kind': 'field', 'struct': 'MQTTClient_message', 'field': 'payload', 'role': 'data', 'surface': 'cloud.update', 'stack': 'Paho'},
    {'kind': 'field', 'struct': 'MQTTClient_message', 'field': 'payloadlen', 'role': 'length', 'surface': 'cloud.update', 'stack': 'Paho'},
    {'kind': 'field', 'struct': 'esp_mqtt_event_t', 'field': 'data', 'role': 'data', 'surface': 'cloud.update', 'stack': 'ESP-IDF'},
    {'kind': 'field', 'struct': 'esp_mqtt_event_t', 'field': 'topic', 'role': 'data', 'surface': 'cloud.update', 'stack': 'ESP-IDF'},
    {'kind': 'field', 'struct': 'esp_mqtt_event_t', 'field': 'data_len', 'role': 'length', 'surface': 'cloud.update', 'stack': 'ESP-IDF'},
    # Web management interfaces of router firmware
    {'kind': 'return', 'function': 'websGetVar', 'role': 'data', 'surface': 'web.management', 'stack': 'GoAhead'},
    {'kind': 'return', 'function': 'webcgi_get', 'role': 'data', 'surface': 'web.management', 'stack': 'Tomato'},
    {'kind': 'return', 'function': 'webcgi_safeget', 'role': 'data', 'surface': 'web.management', 'stack': 'Tomato'},
    {'kind': 'return', 'function': 'get_cgi', 'role': 'data', 'surface': 'web.management', 'stack': 'DD-WRT/Asuswrt'},
    {'kind': 'return', 'function': 'cgiGetValue', 'role': 'data', 'surface': 'web.management', 'stack': 'cgilib'},
    # OpenWrt bus messages
    {'kind': 'return', 'function': 'blobmsg_get_string', 'role': 'data', 'surface': 'ipc.bus', 'stack': 'OpenWrt libubox'},
    {'kind': 'return', 'function': 'blobmsg_data', 'role': 'data', 'surface': 'ipc.bus', 'stack': 'OpenWrt libubox'},
    {'kind': 'return', 'function': 'blob_data', 'role': 'data', 'surface': 'ipc.bus', 'stack': 'OpenWrt libubox'},
    {'kind': 'return', 'function': 'blobmsg_data_len', 'role': 'length', 'surface': 'ipc.bus', 'stack': 'OpenWrt libubox'},
    {'kind': 'return', 'function': 'blob_len', 'role': 'length', 'surface': 'ipc.bus', 'stack': 'OpenWrt libubox'},
    # Configuration stores (also listed in CONFIG_STORES for the second-order step)
    {'kind': 'return', 'function': 'nvram_get', 'role': 'data', 'surface': 'config.store', 'stack': 'nvram'},
    {'kind': 'return', 'function': 'nvram_safe_get', 'role': 'data', 'surface': 'config.store', 'stack': 'nvram'},
    {'kind': 'return', 'function': 'nvram_bufget', 'role': 'data', 'surface': 'config.store', 'stack': 'nvram'},
    {'kind': 'return', 'function': 'uci_lookup_option_string', 'role': 'data', 'surface': 'config.store', 'stack': 'OpenWrt uci'},
]

# (function, key argument, value argument) for setters; (function, key argument) for getters returning the value.
CONFIG_STORES = {
    'setters': [('nvram_set', 0, 1), ('nvram_safe_set', 0, 1), ('nvram_bufset', 1, 2), ('nvram_set_temp', 0, 1)],
    'getters': [('nvram_get', 0), ('nvram_safe_get', 0), ('nvram_bufget', 1)],
}


def struct_named(name, variable='owner'):
    """QL condition: the class is called ``name`` directly or through a typedef.

    ``typedef struct { ... } name_t;`` leaves the struct itself unnamed, which is the usual
    style in embedded code, so matching the struct name alone would miss it.
    """
    return (f'({variable}.hasName("{name}") or '
            f'exists(TypedefType alias | alias.hasName("{name}") and alias.getBaseType() = {variable}))')


def surface_of(value):
    """A known surface id, or ``other``."""
    return value if value in SURFACES else 'other'


def position_rank(surface):
    return POSITIONS.index(SURFACES[surface_of(surface)]['position'])


def catalogue_for_prompt():
    """The surface list as given to the model, so it can tag each selection."""
    return [{'surface': name, 'meaning': info['title'], 'examples': info['hint']}
            for name, info in SURFACES.items()]


POINTER_READ_PREAMBLE = '''/** An lvalue inside the object `pointer` points to: `p->f`, `*p`, `p[i]`, and nested members such as `p->f[0].g`. */
private Expr locatedThrough(Expr pointer) {
  result.(PointerFieldAccess).getQualifier() = pointer or
  result.(PointerDereferenceExpr).getOperand() = pointer or
  result.(ArrayExpr).getArrayBase() = pointer or
  result.(ValueFieldAccess).getQualifier() = locatedThrough(pointer) or
  result.(ArrayExpr).getArrayBase() = locatedThrough(pointer)
}

'''


def render_pointer_read_step():
    """A flow step from a pointer to external data to what is reached through it.

    Stack buffers expose their data as ``void *`` and protocol code casts it to a header
    struct before reading fields. Tracking only the pointed-to bytes loses that cast, so a
    pointer to external data is itself a source; a value read through it is external, and so
    is a pointer to a part of it (``&msg->body``, ``&pkt->options[0].data``), which is how
    handlers step from one protocol layer to the next. Needs POINTER_READ_PREAMBLE.
    """
    return ('    exists(Expr pointer | input.asExpr() = pointer |\n'
            '      output.asExpr() = locatedThrough(pointer) or\n'
            '      output.asIndirectExpr(1) = locatedThrough(pointer) or\n'
            '      output.asExpr().(AddressOfExpr).getOperand() = locatedThrough(pointer)\n'
            '    )')


# Wire formats are big-endian and device code converts every multi-byte field it reads. Without
# optimisation the libc and stack conversion routines are external calls or compiler builtins, and
# a taint analysis that does not know them loses every length field at its first use.
BYTE_ORDER_FUNCTIONS = (
    'ntohs', 'ntohl', 'ntohll', 'htons', 'htonl', 'htonll',                      # sockets API
    'be16toh', 'be32toh', 'be64toh', 'le16toh', 'le32toh', 'le64toh',            # endian.h
    'htobe16', 'htobe32', 'htobe64', 'htole16', 'htole32', 'htole64',
    'betoh16', 'betoh32', 'betoh64', 'letoh16', 'letoh32', 'letoh64',            # BSD spellings
    'bswap_16', 'bswap_32', 'bswap_64', '__bswap_16', '__bswap_32', '__bswap_64',
    '__builtin_bswap16', '__builtin_bswap32', '__builtin_bswap64',
    'lwip_ntohs', 'lwip_ntohl', 'lwip_htons', 'lwip_htonl',                      # lwIP
    'uip_ntohs', 'uip_ntohl', 'uip_htons', 'uip_htonl',                          # uIP / Contiki-NG
    'FreeRTOS_ntohs', 'FreeRTOS_ntohl', 'FreeRTOS_htons', 'FreeRTOS_htonl',      # FreeRTOS+TCP
)


def render_byte_order_step():
    """A flow step through byte-order conversions that have no body in the analysed program."""
    names = ', '.join(f'"{name}"' for name in BYTE_ORDER_FUNCTIONS)
    return ('    exists(FunctionCall conversion |\n'
            f'      conversion.getTarget().hasGlobalName([{names}]) and\n'
            '      not conversion.getTarget().hasDefinition() and\n'
            '      input.asExpr() = conversion.getArgument(0) and output.asExpr() = conversion\n'
            '    )')


# File APIs of RTOSes and embedded filesystems: (function, index of the path argument, stack). On a device
# these are the file-system boundary, but they are compiled as part of the firmware, so a selection made
# among external library functions never sees them. Signatures checked against the upstream headers.
FILE_SINKS = (
    ('fs_open', 1, 'Zephyr'), ('fs_opendir', 1, 'Zephyr'), ('fs_unlink', 0, 'Zephyr'), ('fs_mkdir', 0, 'Zephyr'),
    ('fs_stat', 0, 'Zephyr'), ('fs_rename', 0, 'Zephyr'), ('fs_rename', 1, 'Zephyr'),
    ('f_open', 1, 'FatFs'), ('f_opendir', 1, 'FatFs'), ('f_unlink', 0, 'FatFs'), ('f_mkdir', 0, 'FatFs'),
    ('f_stat', 0, 'FatFs'), ('f_rename', 0, 'FatFs'), ('f_rename', 1, 'FatFs'), ('f_chdir', 0, 'FatFs'),
    ('lfs_file_open', 2, 'LittleFS'), ('lfs_file_opencfg', 2, 'LittleFS'), ('lfs_dir_open', 2, 'LittleFS'),
    ('lfs_remove', 1, 'LittleFS'), ('lfs_mkdir', 1, 'LittleFS'), ('lfs_stat', 1, 'LittleFS'),
    ('lfs_rename', 1, 'LittleFS'), ('lfs_rename', 2, 'LittleFS'),
    ('SPIFFS_open', 1, 'SPIFFS'), ('SPIFFS_creat', 1, 'SPIFFS'), ('SPIFFS_remove', 1, 'SPIFFS'),
    ('SPIFFS_stat', 1, 'SPIFFS'), ('SPIFFS_rename', 1, 'SPIFFS'), ('SPIFFS_rename', 2, 'SPIFFS'),
    ('ff_fopen', 0, 'FreeRTOS-Plus-FAT'), ('ff_remove', 0, 'FreeRTOS-Plus-FAT'), ('ff_mkdir', 0, 'FreeRTOS-Plus-FAT'),
    ('ff_rmdir', 0, 'FreeRTOS-Plus-FAT'), ('ff_stat', 0, 'FreeRTOS-Plus-FAT'), ('ff_chdir', 0, 'FreeRTOS-Plus-FAT'),
    ('ff_rename', 0, 'FreeRTOS-Plus-FAT'), ('ff_rename', 1, 'FreeRTOS-Plus-FAT'),
)


def render_file_sinks():
    """One path-sink clause for the embedded file APIs, and its mapping entries."""
    rows = '\n        or\n'.join(f'        name = "{name}" and position = {index}' for name, index, _ in FILE_SINKS)
    clause = ('    exists(FunctionCall call, string name, int position |\n'
              '      (\n' + rows + '\n      ) and\n'
              '      call.getTarget().hasGlobalName(name) and\n'
              '      node.asIndirectExpr(1) = call.getArgument(position)\n    )')
    mapping = [{'id': f'iot.file.{name}.arg{index}', 'function': name, 'role': 'sink',
                'access': {'kind': 'argument', 'index': index, 'indirection': 1}, 'mapped': True, 'stack': stack}
               for name, index, stack in FILE_SINKS]
    return clause, mapping


def render_format_wrapper_step():
    """A flow step through formatting routines the firmware brings itself (``snprintk``, ``mg_snprintf``, ``os_snprintf``).

    Firmware rarely links the C library's printf family; its own variant is variadic, writes
    through its first parameter, and its body walks a ``va_list`` that data flow does not
    follow. Any argument after the destination may end up in the written text.
    """
    return ('    exists(FunctionCall format, int position |\n'
            '      format.getTarget().getName().regexpMatch("(?i).*s[a-z]*n?printf?k?(_[a-z]+)?") and\n'
            '      format.getTarget().isVarargs() and\n'
            '      not format.getTarget().hasGlobalOrStdName(["sprintf", "snprintf", "vsprintf", "vsnprintf", "swprintf"]) and\n'
            '      format.getTarget().getParameter(0).getType().getPointerIndirectionLevel() = 1 and\n'
            '      not format.getTarget().getParameter(0).getType().(PointerType).getBaseType().isConst() and\n'
            '      position >= 1 and\n'
            '      (input.asIndirectExpr(1) = format.getArgument(position) or input.asExpr() = format.getArgument(position)) and\n'
            '      output.asDefiningArgument(1) = format.getArgument(0)\n'
            '    )')


def render_scatter_read():
    """A source clause for scatter input: the buffers a program hands to ``recvmsg`` or ``readv``.

    Daemons that need the receiving interface or ancillary data (DHCP, router advertisements,
    discovery protocols, raw sockets) receive with ``recvmsg`` into an ``iovec``; the call names
    only a ``msghdr``, so the bytes are later read through ``iov_base`` with no visible link to
    the receive call. A read of ``iov_base`` is external when the same vector is attached to a
    message header or passed to a vectored read, in a program that makes such a receive call.
    """
    clause = ('''    exists(FieldAccess base, Variable vector, Expr holder |
      base.getTarget().hasName("iov_base") and
      base.getTarget().getDeclaringType().hasName("iovec") and
      holder = base.getQualifier() and
      (holder.(VariableAccess).getTarget() = vector or
       holder.(ArrayExpr).getArrayBase().(VariableAccess).getTarget() = vector) and
      not exists(Assignment store | store.getLValue() = base) and
      (
        exists(Assignment attach |
          attach.getLValue().(FieldAccess).getTarget().hasName("msg_iov") and
          attach.getRValue().getAChild*().(VariableAccess).getTarget() = vector
        )
        or
        exists(FunctionCall read |
          read.getTarget().hasGlobalName(["readv", "preadv"]) and
          read.getArgument(1).getAChild*().(VariableAccess).getTarget() = vector
        )
      ) and
      exists(FunctionCall receive | receive.getTarget().hasGlobalName(["recvmsg", "recvmmsg", "readv", "preadv"])) and
      (node.asIndirectExpr(1) = base or node.asExpr() = base)
    )''')
    mapping = {'id': 'iot.scatter.iovec.iov_base', 'function': 'recvmsg/readv iovec.iov_base', 'role': 'source',
               'access': {'kind': 'field', 'indirection': 1}, 'mapped': True, 'trust_boundary': 'unknown',
               'surface': 'network.service', 'stack': 'POSIX sockets'}
    return clause, mapping


def render_receive_sources():
    """Source clauses for received bytes that do not depend on a model (see Receive.qll), with their mappings.

    The buffer a receiving call fills, and every read of a struct member that is passed as such a
    buffer. Calls that are known to read from the network are tagged with the network surface; a
    plain ``read`` may be a socket, a serial port or a file, so its surface stays open.
    """
    clauses, mapping = [], []
    for network, surface in (('true', 'network.service'), ('false', 'other')):
        clauses.append('    exists(FunctionCall call, Expr buffer |\n'
                       f'      receiveCall(call, buffer, {network}) and\n'
                       '      node.asDefiningArgument(1) = buffer\n    )')
        mapping.append({'id': f'iot.receive.call.{surface}', 'function': '<receiving call or a wrapper around one>',
                        'role': 'source', 'access': {'kind': 'argument', 'index': 'buffer', 'indirection': 1},
                        'mapped': True, 'trust_boundary': 'unknown', 'surface': surface, 'stack': 'sockets and TLS'})
        clauses.append('    exists(FieldAccess access, Field field |\n'
                       f'      receiveBufferField(field, {network}) and access.getTarget() = field and\n'
                       '      not exists(Assignment store | store.getLValue() = access) and\n'
                       '      node.asIndirectExpr(1) = access\n    )')
        mapping.append({'id': f'iot.receive.field.{surface}', 'function': '<struct member used as a receive buffer>',
                        'role': 'source', 'access': {'kind': 'field', 'indirection': 1},
                        'mapped': True, 'trust_boundary': 'unknown', 'surface': surface, 'stack': 'sockets and TLS'})
    return clauses, mapping


def render_text_length_step():
    """A flow step from an external string to its measured length.

    ``strlen`` returns a number that the library models as unrelated to the bytes of the string, so a
    copy sized by the length of an external string looked like a copy with a harmless length. For a
    write the length of an external string is as external as the string.
    """
    return ('    exists(FunctionCall measure |\n'
            '      measure.getTarget().hasGlobalName(["strlen", "strnlen", "wcslen", "__builtin_strlen"]) and\n'
            '      input.asIndirectExpr(1) = measure.getArgument(0) and output.asExpr() = measure\n'
            '    )')


def render_variadic_step():
    """A flow step from the variable arguments of a call to the values the callee takes with ``va_arg``.

    Record builders and message formatters of protocol code are variadic (a format letter per field, then
    the values); data flow stops at ``va_arg``. Which argument a given ``va_arg`` receives is not
    established: any variable argument may reach any of them.
    """
    return ('    exists(FunctionCall call, Function callee, int position, BuiltInVarArg taken |\n'
            '      callee = call.getTarget() and callee.isVarargs() and\n'
            '      position >= callee.getNumberOfParameters() and\n'
            '      taken.getEnclosingFunction() = callee and\n'
            '      (\n'
            '        input.asExpr() = call.getArgument(position) and output.asExpr() = taken\n'
            '        or\n'
            '        input.asIndirectExpr(1) = call.getArgument(position) and output.asIndirectExpr(1) = taken\n'
            '      )\n'
            '    )')


def render_process_input_sink():
    """A command-injection sink clause: text written to the input of a program started with ``popen``.

    Firmware drives helper programs (a shell, ``xauth``, ``iptables-restore``, ``sendmail``) by opening
    them for writing and printing lines to them. The command line is constant; what the program is told
    to do is in the text it reads.
    """
    clause = ('    exists(FunctionCall open, Variable stream, FunctionCall write, int position, int streamAt |\n'
              '      open.getTarget().hasGlobalName(["popen", "_popen"]) and\n'
              '      open.getArgument(1).getValue().matches("w%") and\n'
              '      stream.getAnAssignedValue() = open and\n'
              '      (\n'
              '        write.getTarget().hasGlobalName(["fprintf", "__fprintf_chk"]) and streamAt = 0 and position >= 1\n'
              '        or\n'
              '        write.getTarget().hasGlobalName(["fputs", "fputs_unlocked"]) and streamAt = 1 and position = 0\n'
              '        or\n'
              '        write.getTarget().hasGlobalName(["fwrite", "fwrite_unlocked"]) and streamAt = 3 and position = 0\n'
              '      ) and\n'
              '      write.getArgument(streamAt) = stream.getAnAccess() and\n'
              '      not write.getArgument(position) instanceof StringLiteral and\n'
              '      node.asIndirectExpr(1) = write.getArgument(position)\n    )')
    mapping = {'id': 'iot.process.input', 'function': 'fprintf/fputs/fwrite to a popen("w") stream', 'role': 'sink',
               'access': {'kind': 'argument', 'index': 'written text', 'indirection': 1}, 'mapped': True}
    return clause, mapping


def render_models(cwe, barriers=False):
    """QL source clauses for the built-in models, with one mapping entry (including the surface) per clause.

    A length model is a source as it stands for memory writes. For out-of-bounds reads it is a source only
    where something is subtracted from it without a prior check (see ``shortfall`` in ReadBounds.qll).
    """
    clauses, mapping = [], []
    scalar = ('      node.asExpr() = {0}\n    )' if cwe != 'CWE-125' else
              '      exists(Expr difference | shortfall({0}, difference) and node.asExpr() = difference)'
              + (' and\n      not guardedLength({0})' if barriers else '') + '\n    )')
    for model in MODELS:
        if model['role'] == 'length' and cwe not in ('CWE-122', 'CWE-125'):
            continue
        data = model['role'] == 'data'
        if model['kind'] == 'field':
            name = f"{model['struct']}.{model['field']}"
            clause = ('    exists(FieldAccess access, Class owner |\n'
                      f'      access.getTarget().hasName("{model["field"]}") and\n'
                      '      owner = access.getTarget().getDeclaringType() and\n'
                      f'      {struct_named(model["struct"])} and\n'
                      '      not exists(Assignment store | store.getLValue() = access) and\n'
                      + ('      (node.asIndirectExpr(1) = access or node.asExpr() = access)\n    )' if data else
                         scalar.format('access')))
        elif model['kind'] == 'global':
            name = model['name']
            clause = ('    exists(VariableAccess access |\n'
                      f'      access.getTarget().(GlobalVariable).hasName("{model["name"]}") and\n'
                      '      not exists(Assignment store | store.getLValue() = access) and\n'
                      + ('      (node.asIndirectExpr(1) = access or node.asExpr() = access)\n    )' if data else
                         scalar.format('access')))
        else:
            name = model['function']
            clause = ('    exists(FunctionCall call |\n'
                      f'      call.getTarget().hasGlobalName("{model["function"]}") and\n'
                      + ('      (node.asIndirectExpr(1) = call or node.asExpr() = call)\n    )' if data else
                         scalar.format('call')))
        clauses.append(clause)
        mapping.append({'id': f"iot.{model['kind']}.{name}", 'function': name, 'role': 'source',
                        'access': {'kind': model['kind'], 'indirection': 1 if model['role'] == 'data' else 0,
                                   **({'derived': 'difference'} if not data and cwe == 'CWE-125' else {})},
                        'mapped': True, 'trust_boundary': 'unknown', 'surface': model['surface'], 'stack': model['stack']})
    clause, entry = render_scatter_read()
    clauses.append(clause)
    mapping.append(entry)
    receive_clauses, receive_mapping = render_receive_sources()
    clauses += receive_clauses
    mapping += receive_mapping
    return clauses, mapping


def render_config_store_step():
    """A flow step from a value stored under a constant key to a later read of the same key."""
    def alternatives(rows, template):
        return '\n      or\n'.join(template.format(*row) for row in rows)
    setters = alternatives(CONFIG_STORES['setters'],
                           '      set.getTarget().hasGlobalName("{0}") and keyOf = set.getArgument({1}) and stored = set.getArgument({2})')
    getters = alternatives(CONFIG_STORES['getters'],
                           '      get.getTarget().hasGlobalName("{0}") and keyAt = get.getArgument({1})')
    return ('    exists(FunctionCall set, FunctionCall get, Expr keyOf, Expr stored, Expr keyAt, string key |\n'
            '      (\n' + setters + '\n      ) and\n'
            '      (\n' + getters + '\n      ) and\n'
            '      key = keyOf.getValue() and key = keyAt.getValue() and\n'
            '      input.asIndirectExpr(1) = stored and output.asIndirectExpr(1) = get\n'
            '    )')
