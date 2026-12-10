"""Render a narrow, validated source/sink specification into C/C++ CodeQL."""
import json
import hashlib
from pathlib import Path
from .taint_spec import validate_specs, MEMORY_CLASSES
from .format_models import render_predicate
from .callback_correlation import render_preamble, render_correlated_step
from .entry_labels import render_sources
from .field_labels import render_sources as render_field_sources, render_extent_barrier
from . import transport_labels
from . import domain


# Standard functions that write as many bytes as their third argument says.
LENGTH_WRITERS = ('memcpy', 'memmove', 'mempcpy', 'bcopy', 'memset', 'strncpy', 'stpncpy', 'strncat', 'wmemcpy', 'wmemmove',
                  '__builtin_memcpy', '__builtin_memmove', '__builtin_memset', '__builtin_strncpy',
                  '__memcpy_chk', '__memmove_chk', '__memset_chk', '__strncpy_chk',
                  '__builtin___memcpy_chk', '__builtin___memmove_chk', '__builtin___memset_chk', '__builtin___strncpy_chk',
                  'read', 'recv', 'recvfrom', 'pread')

# Standard functions that read as many bytes from a buffer as a length argument says: index of that argument.
LENGTH_READERS = {
    2: ('memcpy', 'memmove', 'mempcpy', 'bcopy', 'wmemcpy', 'wmemmove', 'memcmp', 'bcmp', 'wmemcmp', 'memchr', 'memrchr',
        '__builtin_memcpy', '__builtin_memmove', '__builtin_memcmp', '__builtin_memchr',
        '__memcpy_chk', '__memmove_chk', '__builtin___memcpy_chk', '__builtin___memmove_chk',
        'write', 'send', 'sendto', 'pwrite', 'fwrite'),
    1: ('memmem', 'fwrite'),
    3: ('memmem', 'memccpy'),
}


def generate(specs, candidates, cwe, output_dir, format_models=None, callback_evidence=False, argv_source=False,
             public_api_source=False, callback_size_source=False, callback_buffer_source=False, public_api_buffer_source=False,
             callback_expanded=False, callback_correlated=False, barriers=False, entry_sources=None,
             memory_sinks=False, field_sources=None, iot_models=False, transport_sources=None):
    if not isinstance(iot_models, bool):
        raise ValueError('iot_models must be boolean')
    if iot_models and callback_correlated:
        raise ValueError('IoT models cannot be combined with the registration-correlated callback mode')
    if not isinstance(barriers, bool):
        raise ValueError('barriers must be boolean')
    if not isinstance(memory_sinks, bool):
        raise ValueError('memory_sinks must be boolean')
    if memory_sinks and cwe not in MEMORY_CLASSES:
        raise ValueError('memory sinks are supported only for CWE-122 (writes) and CWE-125 (reads)')
    if entry_sources is not None and (argv_source or public_api_source or callback_size_source or
                                      callback_buffer_source or public_api_buffer_source):
        raise ValueError('model-selected entries replace the static conditional source models')
    if not isinstance(callback_evidence, bool):
        raise ValueError('callback_evidence must be boolean')
    if callback_evidence and cwe != 'CWE-22':
        raise ValueError('callback evidence is currently supported only for CWE-22')
    if not isinstance(callback_expanded, bool):
        raise ValueError('callback_expanded must be boolean')
    if callback_expanded and not callback_evidence:
        raise ValueError('expanded callback targets require callback evidence')
    if not isinstance(callback_correlated, bool):
        raise ValueError('callback_correlated must be boolean')
    if callback_correlated and not callback_expanded:
        raise ValueError('correlated callback flow requires expanded callback targets')
    if not isinstance(argv_source, bool):
        raise ValueError('argv_source must be boolean')
    if argv_source and cwe not in {'CWE-22', 'CWE-78'}:
        raise ValueError('argv source is currently supported only for CWE-22 and CWE-78')
    if not isinstance(public_api_source, bool):
        raise ValueError('public_api_source must be boolean')
    if public_api_source and cwe != 'CWE-122':
        raise ValueError('public API integer source is currently supported only for CWE-122')
    if not isinstance(callback_size_source, bool):
        raise ValueError('callback_size_source must be boolean')
    if callback_size_source and cwe != 'CWE-122':
        raise ValueError('callback integer source is currently supported only for CWE-122')
    if not isinstance(callback_buffer_source, bool):
        raise ValueError('callback_buffer_source must be boolean')
    if callback_buffer_source and cwe not in {'CWE-22', 'CWE-78'}:
        raise ValueError('callback buffer source is currently supported only for CWE-22 and CWE-78')
    if not isinstance(public_api_buffer_source, bool):
        raise ValueError('public_api_buffer_source must be boolean')
    if public_api_buffer_source and cwe not in {'CWE-22', 'CWE-78'}:
        raise ValueError('public API buffer source is currently supported only for CWE-22 and CWE-78')
    if sum((argv_source, public_api_source, callback_size_source, callback_buffer_source, public_api_buffer_source)) > 1:
        raise ValueError('conditional source models must be selected individually')
    specs = validate_specs(specs, candidates, cwe, allow_missing_source=argv_source or public_api_source or callback_size_source or callback_buffer_source or public_api_buffer_source or entry_sources is not None or field_sources is not None or iot_models or transport_sources is not None,
                           allow_sanitizer=barriers, allow_missing_sink=memory_sinks or (iot_models and cwe in ('CWE-22', 'CWE-78')))
    output = Path(output_dir)
    output.mkdir(parents=True, exist_ok=True)
    # A reused output directory must describe only the model in this query.
    for name in ('argv-model.json', 'public-api-model.json', 'public-api-buffer-model.json', 'callback-size-model.json', 'callback-buffer-model.json', 'callback-model.json', 'format-models.json',
                 'PublicApiSize.qll', 'PublicApiBuffer.qll', 'CallbackSize.qll', 'CallbackBuffer.qll', 'CallbackEvidenceExtended.qll',
                 'LengthGuard.qll', 'LoopWrite.qll', 'ReadBounds.qll', 'Receive.qll', 'barrier-model.json', 'entry-model.json', 'memory-sink-model.json', 'field-model.json', 'iot-model.json', 'transport-model.json'):
        path = output / name
        if path.is_file() or path.is_symlink():
            path.unlink()
    clauses = {'source': [], 'sink': []}
    mapping = []
    source_surfaces = []  # attack surface of each source clause, in the same order
    sanitizers = sorted({(spec['function'], spec['access']['index']) for spec in specs if spec['role'] == 'sanitizer'})
    for spec in specs:
        access = spec['access']
        if spec['role'] == 'sanitizer':
            mapping.append({'id': spec['id'], 'function': spec['function'], 'role': 'sanitizer', 'access': access, 'mapped': True})
            continue
        if access['kind'] == 'return' and access['indirection'] == 0:
            condition = 'node.asExpr() = call'
        elif access['kind'] == 'return':
            condition = f"node.asIndirectExpr({access['indirection']}) = call"
        elif spec['role'] == 'source':
            condition = f"node.asDefiningArgument({access['indirection']}) = call.getArgument({access['index']})"
        elif access['indirection'] == 0:
            condition = f"node.asExpr() = call.getArgument({access['index']})"
        else:
            condition = f"node.asIndirectExpr({access['indirection']}) = call.getArgument({access['index']})"
        if barriers and spec['role'] == 'sink' and cwe in MEMORY_CLASSES and access['indirection'] == 0:
            guard = 'guardedByQuantity' if cwe == 'CWE-125' else 'guardedLength'
            condition += f" and\n      not {guard}(call.getArgument({access['index']}))"
        if sanitizers and spec['role'] == 'sink':
            condition += f" and\n      not sanitizedBefore(call, {access['index']})"
        if spec.get('call_condition') == 'shell_execl_dash_c':
            condition += (' and\n      call.getArgument(0).getUnconverted().(StringLiteral).getValue() = '
                          '["/bin/sh", "/bin/bash", "/bin/dash", "/bin/ash", "/usr/bin/bash"] and\n'
                          '      call.getArgument(2).getUnconverted().(StringLiteral).getValue() = "-c"')
        clauses[spec['role']].append('    exists(FunctionCall call |\n'
                                    f'      call.getTarget().hasGlobalName("{spec["function"]}") and\n'
                                    f'      {condition}\n    )')
        if spec['role'] == 'source':
            source_surfaces.append('network.service' if spec['trust_boundary'] == 'network' else 'other')
        mapping.append({'id': spec['id'], 'function': spec['function'], 'role': spec['role'],
                        'access': access, 'mapped': True, **({'call_condition': spec['call_condition']} if 'call_condition' in spec else {})})
    if entry_sources is not None:
        entry_clauses, entry_mapping, entry_surfaces = render_sources(entry_sources, cwe, barriers)
        clauses['source'] += entry_clauses
        mapping += entry_mapping
        source_surfaces += entry_surfaces
        (output / 'entry-model.json').write_text(json.dumps({
            'mode': 'model-selected-entries-v1', 'entries': entry_sources,
            'warning': 'Entry parameters are model-selected assumptions about callers; external control is not established.'
        }, indent=2) + '\n', encoding='utf-8')
    if field_sources is not None:
        field_clauses, field_mapping, field_surfaces = render_field_sources(field_sources)
        clauses['source'] += field_clauses
        mapping += field_mapping
        source_surfaces += field_surfaces
        (output / 'field-model.json').write_text(json.dumps({
            'mode': 'model-selected-fields-v1', 'fields': field_sources,
            'warning': 'Request fields are model-selected assumptions; every read of a selected field is treated as external data.'
        }, indent=2) + '\n', encoding='utf-8')
    if transport_sources is not None:
        transport_in, transport_out, transport_mapping = transport_labels.render(transport_sources, cwe, barriers)
        clauses['source'] += transport_in
        clauses['sink'] += transport_out
        mapping += transport_mapping
        source_surfaces += [item['surface'] for item in transport_mapping if item['role'] == 'source']
        (output / 'transport-model.json').write_text(json.dumps({
            'mode': 'model-selected-transports-v1', 'callbacks': transport_sources,
            'warning': 'Transport receive callbacks are model-selected assumptions; the buffer filled at each call through '
                       'a selected field is treated as external data and its bound as a write length.'
        }, indent=2) + '\n', encoding='utf-8')
    if iot_models:
        model_clauses, model_mapping = domain.render_models(cwe, barriers)
        clauses['source'] += model_clauses
        mapping += model_mapping
        source_surfaces += [item['surface'] for item in model_mapping]
        (output / 'iot-model.json').write_text(json.dumps({
            'mode': 'iot-attack-surface-v1', 'surfaces': domain.SURFACES, 'models': domain.MODELS,
            'config_stores': domain.CONFIG_STORES,
            'warning': 'Built-in models say where data enters a device stack or firmware interface; '
                       'they do not establish that an attacker controls it in a given product.'
        }, indent=2) + '\n', encoding='utf-8')
    if iot_models and cwe == 'CWE-22':
        file_clause, file_mapping = domain.render_file_sinks()
        clauses['sink'].append(file_clause)
        mapping += file_mapping
    if iot_models and cwe == 'CWE-78':
        input_clause, input_mapping = domain.render_process_input_sink()
        clauses['sink'].append(input_clause)
        mapping.append(input_mapping)
    if cwe == 'CWE-134':
        # The format argument of every formatting call: the printf and syslog families, functions declared
        # with a format attribute, and project wrappers that pass their own format parameter on to one of
        # those (log and trace functions in firmware are almost always such wrappers).
        clauses['sink'].append(
            '    exists(FormattingFunctionCall call |\n'
            '      node.asIndirectExpr(1) = call.getArgument(call.getFormatParameterIndex())\n    )')
        # Printf-style interfaces of third-party libraries carry no format attribute and their bodies are
        # not in the build (a database client's command call, a logging library): a variadic function
        # whose last named parameter is a string called "format" or "fmt" takes a format there.
        clauses['sink'].append(
            '    exists(FunctionCall call, Function callee, int last |\n'
            '      callee = call.getTarget() and callee.isVarargs() and\n'
            '      last = callee.getNumberOfParameters() - 1 and\n'
            '      callee.getParameter(last).getName().regexpMatch("(?i)(fmt|format|fmtstr|fmt_str|format_str|format_string)") and\n'
            '      callee.getParameter(last).getType().getUnspecifiedType().(PointerType).getBaseType().getUnspecifiedType() instanceof CharType and\n'
            '      node.asIndirectExpr(1) = call.getArgument(last)\n    )')
        mapping.append({'id': 'builtin.format.named_parameter', 'function': '<variadic function with a format parameter>',
                        'role': 'sink', 'access': {'kind': 'format argument', 'indirection': 1}, 'mapped': True})
        mapping.append({'id': 'builtin.format.argument', 'function': '<printf-style function or project wrapper>',
                        'role': 'sink', 'access': {'kind': 'format argument', 'indirection': 1}, 'mapped': True})
    if memory_sinks and cwe == 'CWE-125':
        # Reads whose extent or position a value decides: the length argument of the standard reading
        # functions, and the four shapes of ReadBounds.qll.
        for position, names in sorted(LENGTH_READERS.items()):
            quoted = ', '.join(f'"{name}"' for name in names)
            clauses['sink'].append(
                '    exists(FunctionCall call |\n'
                f'      call.getTarget().hasGlobalName([{quoted}]) and\n'
                f'      node.asExpr() = call.getArgument({position})'
                + (f' and\n      not guardedByQuantity(call.getArgument({position}))' if barriers else '') + '\n    )')
        # A comparison with a constant bounds a read only where the size of what is read is constant too,
        # and ReadBounds settles that case by range analysis; elsewhere a runtime quantity is needed.
        guards = {'value': ' and\n      not guardedByQuantity(value)' if barriers else '',
                  'position': ' and\n      not guardedByQuantity(value) and\n      not positionChecked(value)' if barriers else '',
                  'bound': ' and\n      not guardedBoundByQuantity(value)' if barriers else ''}
        clauses['sink'] += [
            '    exists(Expr value |\n      indexedRead(value) and node.asExpr() = value' + guards['value'] + '\n    )',
            '    exists(Expr value |\n      pointerOffset(value) and node.asExpr() = value' + guards['position'] + '\n    )',
            '    exists(Expr value |\n      loopBoundedRead(value) and node.asExpr() = value' + guards['bound'] + '\n    )',
            '    exists(Expr value |\n      sentinelScan(value) and node.asExpr() = value\n    )']
        mapping += [
            {'id': 'builtin.memory.length_read', 'function': 'memcpy/memcmp/memchr/send/write/fwrite/...',
             'role': 'sink', 'access': {'kind': 'argument', 'index': 'length', 'indirection': 0}, 'mapped': True},
            {'id': 'builtin.memory.indexed_read', 'function': '<array element read>',
             'role': 'sink', 'access': {'kind': 'array offset', 'indirection': 0}, 'mapped': True},
            {'id': 'builtin.memory.pointer_offset', 'function': '<pointer moved by a value>',
             'role': 'sink', 'access': {'kind': 'pointer offset', 'indirection': 0}, 'mapped': True},
            {'id': 'builtin.memory.loop_bounded_read', 'function': '<loop reading through its counter or cursor>',
             'role': 'sink', 'access': {'kind': 'loop bound', 'indirection': 0}, 'mapped': True},
            {'id': 'builtin.memory.sentinel_scan', 'function': '<loop reading until a marker, without a limit>',
             'role': 'sink', 'access': {'kind': 'loop condition', 'indirection': 0}, 'mapped': True}]
    if cwe == 'CWE-125':
        read_library = (Path(__file__).resolve().parent.parent / 'queries_cpp/ReadBounds.qll').read_bytes()
        (output / 'ReadBounds.qll').write_bytes(read_library)
        if memory_sinks:
            (output / 'memory-sink-model.json').write_text(json.dumps({
                'mode': 'memory-read-sinks-v1', 'read_library_sha256': hashlib.sha256(read_library).hexdigest(),
                'warning': 'An external value used as a read length, an index, a pointer offset or a loop bound, and a '
                           'scan that ends only at a marker in the data, are candidates only; buffer sizes are not established.'
            }, indent=2) + '\n', encoding='utf-8')
    if memory_sinks and cwe == 'CWE-122':
        # The length argument of the standard memory-writing functions. These are known, so they do not
        # depend on the model recalling them; projects reach them under several spellings (bcopy through
        # a memcpy macro, fortified and builtin variants).
        length_guard = (' and\n      not guardedLength(call.getArgument(position)) and\n'
                        '      not copiesIntoOwnAllocation(call, call.getArgument(position))') if barriers else ''
        length_names = ', '.join(f'"{name}"' for name in LENGTH_WRITERS)
        clauses['sink'].append(
            '    exists(FunctionCall call, int position |\n'
            f'      call.getTarget().hasGlobalName([{length_names}]) and position = 2 and\n'
            '      node.asExpr() = call.getArgument(position)' + length_guard + '\n    )')
        mapping.append({'id': 'builtin.memory.length_write', 'function': '/'.join(LENGTH_WRITERS[:6]) + '/...',
                        'role': 'sink', 'access': {'kind': 'argument', 'index': 2, 'indirection': 0}, 'mapped': True})
        text_guard = ' and\n      not guardedStringLength(call.getArgument({index}))' if barriers else ''
        index_guard = ' and\n      not guardedLength(write.getArrayOffset())' if barriers else ''
        bound_guard = ' and\n      not guardedBound(bound)' if barriers else ''
        clauses['sink'] += [
            '    exists(FunctionCall call |\n'
            '      call.getTarget().hasGlobalName(["strcpy", "strcat"]) and\n'
            '      node.asIndirectExpr(1) = call.getArgument(1)' + text_guard.format(index='1') + '\n    )',
            '    exists(FunctionCall call, int position |\n'
            '      call.getTarget().hasGlobalName(["sprintf", "vsprintf"]) and position >= 2 and\n'
            '      node.asIndirectExpr(1) = call.getArgument(position)' + text_guard.format(index='position') + '\n    )',
            '    exists(ArrayExpr write |\n'
            '      exists(Assignment store | store.getLValue() = write) and\n'
            '      node.asExpr() = write.getArrayOffset()' + index_guard + '\n    )',
            '    exists(Expr bound |\n'
            '      loopBoundedWrite(bound) and node.asExpr() = bound' + bound_guard + '\n    )',
            '    exists(Expr probe, VariableAccess text |\n'
            '      terminatedCopy(probe, text) and node.asExpr() = probe'
            + (' and\n      not guardedStringLength(text)' if barriers else '') + '\n    )']
        loop_library = (Path(__file__).resolve().parent.parent / 'queries_cpp/LoopWrite.qll').read_bytes()
        (output / 'LoopWrite.qll').write_bytes(loop_library)
        mapping.append({'id': 'builtin.memory.loop_bounded_write', 'function': '<loop writing through its counter or cursor>',
                        'role': 'sink', 'access': {'kind': 'loop bound', 'indirection': 0}, 'mapped': True})
        mapping.append({'id': 'builtin.memory.terminated_copy', 'function': '<copy loop that runs until the source ends>',
                        'role': 'sink', 'access': {'kind': 'loop condition', 'indirection': 0}, 'mapped': True})
        mapping.append({'id': 'builtin.memory.unbounded_string_write', 'function': 'strcpy/strcat/sprintf/vsprintf',
                        'role': 'sink', 'access': {'kind': 'argument', 'index': 'copied string', 'indirection': 1}, 'mapped': True})
        mapping.append({'id': 'builtin.memory.indexed_write', 'function': '<array element assignment>',
                        'role': 'sink', 'access': {'kind': 'array offset', 'indirection': 0}, 'mapped': True})
        (output / 'memory-sink-model.json').write_text(json.dumps({
            'mode': 'memory-write-sinks-v3', 'loop_library_sha256': hashlib.sha256(loop_library).hexdigest(),
            'warning': 'An external string reaching an unbounded copy (a library call or a hand-written loop that '
                       'runs until the source ends), an external value used as a written array index, '
                       'or an external bound of a loop that writes element by element '
                       'is a candidate only; buffer sizes and bounds are not established.'
        }, indent=2) + '\n', encoding='utf-8')
    if argv_source:
        clauses['source'].append('''    exists(Function entry |
      entry.hasGlobalName("main") and entry.fromSource() and entry.hasDefinition() and
      entry.getParameter(1).getType().getPointerIndirectionLevel() = 2 and
      entry.getParameter(1).getType().getUnspecifiedType().stripType().getUnspecifiedType().toString() = "char" and
      node.asParameter(2) = entry.getParameter(1)
    )''')
        mapping.append({'id': 'builtin.main.argv', 'function': 'main', 'role': 'source',
                        'access': {'kind': 'parameter', 'index': 1, 'indirection': 2},
                        'mapped': True, 'trust_boundary': 'unknown'})
        (output / 'argv-model.json').write_text(json.dumps({
            'mode': 'main-argv-v1',
            'warning': 'Command-line arguments are conditional inputs; attacker control and network reachability are not established.'
        }, indent=2) + '\n', encoding='utf-8')
    if public_api_source:
        library = Path(__file__).resolve().parent.parent / 'queries_cpp/PublicApiSize.qll'
        library_bytes = library.read_bytes()
        (output / 'PublicApiSize.qll').write_bytes(library_bytes)
        clauses['source'].append('''    exists(Function entry, Parameter parameter |
      publicApiSizeParameter(entry, parameter) and node.asParameter(0) = parameter
    )''')
        mapping.append({'id': 'builtin.public_api.integer_parameter', 'function': '<header-declared API>',
                        'role': 'source', 'access': {'kind': 'parameter', 'index': 'any integral', 'indirection': 0},
                        'mapped': True, 'trust_boundary': 'unknown'})
        (output / 'public-api-model.json').write_text(json.dumps({
            'mode': 'public-api-integer-v1', 'library_sha256': hashlib.sha256(library_bytes).hexdigest(),
            'warning': 'External control, application reachability, allocation size, and heap bounds are not established.'
        }, indent=2) + '\n', encoding='utf-8')
    if callback_size_source:
        library = Path(__file__).resolve().parent.parent / 'queries_cpp/CallbackSize.qll'
        library_bytes = library.read_bytes()
        (output / 'CallbackSize.qll').write_bytes(library_bytes)
        clauses['source'].append('''    exists(Function entry, Parameter parameter |
      callbackSizeParameter(entry, parameter) and node.asParameter(0) = parameter
    )''')
        mapping.append({'id': 'builtin.address_taken.integer_parameter', 'function': '<address-taken function>',
                        'role': 'source', 'access': {'kind': 'parameter', 'index': 'any integral', 'indirection': 0},
                        'mapped': True, 'trust_boundary': 'unknown'})
        (output / 'callback-size-model.json').write_text(json.dumps({
            'mode': 'address-taken-integer-v1', 'library_sha256': hashlib.sha256(library_bytes).hexdigest(),
            'warning': 'Dispatch, external control, application reachability and heap bounds are not established.'
        }, indent=2) + '\n', encoding='utf-8')
    if callback_buffer_source:
        library = Path(__file__).resolve().parent.parent / 'queries_cpp/CallbackBuffer.qll'
        library_bytes = library.read_bytes()
        (output / 'CallbackBuffer.qll').write_bytes(library_bytes)
        clauses['source'].append('''    exists(Function entry, Parameter parameter |
      callbackBufferParameter(entry, parameter) and node.asParameter(1) = parameter
    )''')
        mapping.append({'id': 'builtin.address_taken.string_parameter', 'function': '<address-taken function>',
                        'role': 'source', 'access': {'kind': 'parameter', 'index': 'any character buffer', 'indirection': 1},
                        'mapped': True, 'trust_boundary': 'unknown'})
        (output / 'callback-buffer-model.json').write_text(json.dumps({
            'mode': 'address-taken-string-v1', 'library_sha256': hashlib.sha256(library_bytes).hexdigest(),
            'warning': 'Dispatch, external control, application reachability and sanitization are not established.'
        }, indent=2) + '\n', encoding='utf-8')
    if public_api_buffer_source:
        library = Path(__file__).resolve().parent.parent / 'queries_cpp/PublicApiBuffer.qll'
        library_bytes = library.read_bytes()
        (output / 'PublicApiBuffer.qll').write_bytes(library_bytes)
        clauses['source'].append('''    exists(Function entry, Parameter parameter |
      publicApiBufferParameter(entry, parameter) and node.asParameter(1) = parameter
    )''')
        mapping.append({'id': 'builtin.public_api.string_parameter', 'function': '<header-declared API>',
                        'role': 'source', 'access': {'kind': 'parameter', 'index': 'any character buffer', 'indirection': 1},
                        'mapped': True, 'trust_boundary': 'unknown'})
        (output / 'public-api-buffer-model.json').write_text(json.dumps({
            'mode': 'public-api-string-v1', 'library_sha256': hashlib.sha256(library_bytes).hexdigest(),
            'warning': 'Exported visibility, external control, application reachability and sanitization are not established.'
        }, indent=2) + '\n', encoding='utf-8')
    rule, cwe_tag = {'CWE-78': ('iot/cpp-seed-command-injection', '078'),
                     'CWE-22': ('iot/cpp-seed-path-traversal', '022'),
                     'CWE-122': ('iot/cpp-candidate-copy-length', '122'),
                     'CWE-125': ('iot/cpp-candidate-read-bounds', '125'),
                     'CWE-134': ('iot/cpp-candidate-format-string', '134')}[cwe]
    source = '\n    or\n'.join(clauses['source']) or '    none()'
    surface_predicate = None
    if iot_models:
        # Every source carries the attack surface it belongs to, so a result can say where it starts.
        source_surfaces += ['other'] * (len(clauses['source']) - len(source_surfaces))
        tagged = '\n    or\n'.join(f'    (\n{clause}\n    ) and surface = "{domain.surface_of(surface)}"'
                                    for clause, surface in zip(clauses['source'], source_surfaces)) or '    none()'
        surface_predicate = ('/** A source and the device attack surface it belongs to. */\n'
                             'predicate iotSource(DataFlow::Node node, string surface) {\n' + tagged + '\n}\n')
        source = '    iotSource(node, _)'
    sink = '\n    or\n'.join(clauses['sink'])
    precision = 'low' if cwe in MEMORY_CLASSES else 'medium'
    severity = '' if cwe in MEMORY_CLASSES else ' * @security-severity 7.5\n'
    message = ('A designated source may decide how far or where memory is read; input control and bounds require review.'
               if cwe == 'CWE-125' else
               'A designated source may influence a memory write; input control and bounds require review.' if memory_sinks else
               'A designated source may influence a copy length; input control and bounds require review.'
               if cwe == 'CWE-122' else 'A designated source may reach a format string; input control requires review.'
               if cwe == 'CWE-134' else 'Data may reach a sensitive argument.')
    query = f'''/**
 * @name IoT generated candidate flow
 * @description Candidate data flow from validated specifications.
 * @kind path-problem
 * @problem.severity warning
{severity} * @precision {precision}
 * @id {rule}
 * @tags security
 *       external/cwe/cwe-{cwe_tag}
 */
import cpp
import semmle.code.cpp.ir.dataflow.TaintTracking
module Config implements DataFlow::ConfigSig {{
  predicate isSource(DataFlow::Node node) {{
{source}
  }}
  predicate isSink(DataFlow::Node node) {{
{sink}
  }}
}}
module Flow = TaintTracking::Global<Config>;
import Flow::PathGraph
from Flow::PathNode source, Flow::PathNode sink
where Flow::flowPath(source, sink)
select sink.getNode(), source, sink, "{message}"
'''
    if cwe == 'CWE-134':
        query = query.replace('import semmle.code.cpp.ir.dataflow.TaintTracking\n',
                              'import semmle.code.cpp.ir.dataflow.TaintTracking\nimport semmle.code.cpp.commons.Printf\n', 1)
    if public_api_source:
        query = query.replace('import semmle.code.cpp.ir.dataflow.TaintTracking\n',
                              'import semmle.code.cpp.ir.dataflow.TaintTracking\nimport PublicApiSize\n', 1)
    if callback_size_source:
        query = query.replace('import semmle.code.cpp.ir.dataflow.TaintTracking\n',
                              'import semmle.code.cpp.ir.dataflow.TaintTracking\nimport CallbackSize\n', 1)
    if callback_buffer_source:
        query = query.replace('import semmle.code.cpp.ir.dataflow.TaintTracking\n',
                              'import semmle.code.cpp.ir.dataflow.TaintTracking\nimport CallbackBuffer\n', 1)
    if public_api_buffer_source:
        query = query.replace('import semmle.code.cpp.ir.dataflow.TaintTracking\n',
                              'import semmle.code.cpp.ir.dataflow.TaintTracking\nimport PublicApiBuffer\n', 1)
    if memory_sinks and cwe == 'CWE-122':
        query = query.replace('import semmle.code.cpp.ir.dataflow.TaintTracking\n',
                              'import semmle.code.cpp.ir.dataflow.TaintTracking\nimport LoopWrite\n', 1)
    if cwe == 'CWE-125':
        query = query.replace('import semmle.code.cpp.ir.dataflow.TaintTracking\n',
                              'import semmle.code.cpp.ir.dataflow.TaintTracking\nimport ReadBounds\n', 1)
    if barriers:
        if cwe in MEMORY_CLASSES:
            library_bytes = (Path(__file__).resolve().parent.parent / 'queries_cpp/LengthGuard.qll').read_bytes()
            (output / 'LengthGuard.qll').write_bytes(library_bytes)
            query = query.replace('import semmle.code.cpp.ir.dataflow.TaintTracking\n',
                                  'import semmle.code.cpp.ir.dataflow.TaintTracking\nimport LengthGuard\n', 1)
            model = {'mode': 'length-guard-v1', 'library_sha256': hashlib.sha256(library_bytes).hexdigest()}
        else:
            model = {'mode': 'in-place-sanitizer-v1', 'sanitizers': [{'function': f, 'argument': i} for f, i in sanitizers]}
        if sanitizers:
            calls = '\n  or\n'.join(f'  call.getTarget().hasGlobalName("{f}") and index = {i}' for f, i in sanitizers)
            query = query.replace('module Config implements DataFlow::ConfigSig {', f'''/** Calls the specification designates as cleaning a string buffer in place (an assumption). */
predicate sanitizerCall(FunctionCall call, int index) {{
{calls}
}}
/** The sink argument reads a variable that a sanitizer call rewrote earlier on every path in the same function. */
predicate sanitizedBefore(FunctionCall sink, int sinkIndex) {{
  exists(FunctionCall clean, int cleanIndex, Variable buffer |
    sanitizerCall(clean, cleanIndex) and
    clean.getArgument(cleanIndex).(VariableAccess).getTarget() = buffer and
    sink.getArgument(sinkIndex).(VariableAccess).getTarget() = buffer and
    clean.getEnclosingFunction() = sink.getEnclosingFunction() and
    strictlyDominates(clean, sink)
  )
}}
module Config implements DataFlow::ConfigSig {{''', 1)
            query = query.replace('import semmle.code.cpp.ir.dataflow.TaintTracking\n',
                                  'import semmle.code.cpp.ir.dataflow.TaintTracking\nimport semmle.code.cpp.controlflow.Dominance\n', 1)
            query = query.replace('\n}\nmodule Flow', '''
  predicate isBarrier(DataFlow::Node node) {
    exists(FunctionCall call, int index |
      sanitizerCall(call, index) and node.asDefiningArgument(1) = call.getArgument(index)
    )
  }
}
module Flow''', 1)
        model['warning'] = ('Barriers are approximations: a guard or sanitizer that is wrong or incomplete still removes '
                            'the candidate. Compare with a run without barriers before drawing conclusions.')
        (output / 'barrier-model.json').write_text(json.dumps(model, indent=2) + '\n', encoding='utf-8')
        query = query.replace('@id ' + rule, '@id ' + rule + '-barriers')
        query = query.replace('@precision medium', '@precision low')
        rule = rule + '-barriers'
    extent_barrier = render_extent_barrier(field_sources) if cwe == 'CWE-125' and field_sources else None
    if extent_barrier:
        query = query.replace('\n}\nmodule Flow', '\n  predicate isBarrier(DataFlow::Node node) {\n' + extent_barrier + '\n  }\n}\nmodule Flow', 1)
    if surface_predicate:
        query = query.replace('module Config implements DataFlow::ConfigSig {',
                              surface_predicate + 'module Config implements DataFlow::ConfigSig {', 1)
        query = query.replace(
            'from Flow::PathNode source, Flow::PathNode sink\nwhere Flow::flowPath(source, sink)\n'
            f'select sink.getNode(), source, sink, "{message}"',
            'from Flow::PathNode source, Flow::PathNode sink, string surfaces\nwhere\n  Flow::flowPath(source, sink) and\n'
            '  surfaces =\n    concat(string surface |\n'
            '      exists(Flow::PathNode origin | Flow::flowPath(origin, sink) and iotSource(origin.getNode(), surface))\n'
            '    |\n      surface, ", " order by surface\n    )\n'
            f'select sink.getNode(), source, sink, "{message} Attack surface: " + surfaces + ";"', 1)
    flow_predicate = None
    if format_models is not None:
        flow_predicate = render_predicate(format_models, candidates)
    extra_steps = []
    if iot_models:
        extra_steps.append(domain.render_config_store_step())
        extra_steps.append(domain.render_format_wrapper_step())
        extra_steps.append(domain.render_variadic_step())
        if cwe == 'CWE-122':
            extra_steps.append(domain.render_text_length_step())
        receive_library = (Path(__file__).resolve().parent.parent / 'queries_cpp/Receive.qll').read_bytes()
        (output / 'Receive.qll').write_bytes(receive_library)
        query = query.replace('import semmle.code.cpp.ir.dataflow.TaintTracking\n',
                              'import semmle.code.cpp.ir.dataflow.TaintTracking\nimport Receive\n', 1)
    if iot_models or entry_sources is not None or field_sources is not None or transport_sources is not None:
        extra_steps.append(domain.render_pointer_read_step())
        query = query.replace('module Config implements DataFlow::ConfigSig {',
                              domain.POINTER_READ_PREAMBLE + 'module Config implements DataFlow::ConfigSig {', 1)
        extra_steps.append(domain.render_byte_order_step())
    for step in extra_steps:
        if flow_predicate:
            flow_predicate = flow_predicate.replace('\n  }\n', '\n    or\n' + step + '\n  }\n', 1)
        else:
            flow_predicate = ('  predicate isAdditionalFlowStep(DataFlow::Node input, DataFlow::Node output) {\n'
                              + step + '\n  }\n')
    if callback_evidence:
        # A self-contained copy keeps a generated query reproducible and allows
        # CodeQL to resolve its QL module from the generated pack directory.
        library_name = ('CallbackEvidenceCorrelated.qll' if callback_correlated else
                        'CallbackEvidenceExpanded.qll' if callback_expanded else 'CallbackEvidenceExtended.qll')
        library = Path(__file__).resolve().parent.parent / 'cwe-queries-cpp/cwe-022' / library_name
        library_bytes = library.read_bytes()
        (output / 'CallbackEvidenceExtended.qll').write_bytes(library_bytes)
        query = query.replace('import semmle.code.cpp.ir.dataflow.TaintTracking\n',
                              'import semmle.code.cpp.ir.dataflow.TaintTracking\nimport CallbackEvidenceExtended\n', 1)
        callback_step = render_correlated_step() if callback_correlated else '    evidencedCallbackStep(input, output)'
        if callback_correlated:
            query = query.replace('module Config implements DataFlow::ConfigSig {',
                                  render_preamble(source) + 'module Config implements DataFlow::ConfigSig {', 1)
        if flow_predicate:
            flow_predicate = flow_predicate.replace('\n  }\n', '\n    or\n' + callback_step + '\n  }\n', 1)
        else:
            flow_predicate = ('  predicate isAdditionalFlowStep(DataFlow::Node input, DataFlow::Node output) {\n'
                              + callback_step + '\n  }\n')
        (output / 'callback-model.json').write_text(json.dumps({
            'mode': ('registration_correlated_may_flow_v1' if callback_correlated else
                     'expanded_may_flow_v1' if callback_expanded else 'extended_may_flow'),
            'library_sha256': hashlib.sha256(library_bytes).hexdigest(),
            'warning': 'Possible callback target and taint propagation; not proof of runtime reachability or safety.'
        }, indent=2) + '\n', encoding='utf-8')
    if flow_predicate or argv_source or public_api_source or callback_size_source or callback_buffer_source or public_api_buffer_source or entry_sources is not None or memory_sinks or field_sources is not None or iot_models or transport_sources is not None:
        query = query.replace('@precision medium', '@precision low')
        query = query.replace(' * @security-severity 7.5\n', '')
        suffix = (('-assumed-format' if format_models is not None else '') +
                  ('-callback-evidence' if callback_evidence else '') + ('-argv-source' if argv_source else '') +
                  ('-expanded-targets' if callback_expanded else '') +
                  ('-registration-correlated' if callback_correlated else '') +
                  ('-public-api-source' if public_api_source else '') +
                  ('-callback-size-source' if callback_size_source else '') +
                  ('-callback-buffer-source' if callback_buffer_source else '') +
                  ('-public-api-buffer-source' if public_api_buffer_source else '') +
                  ('-model-entries' if entry_sources is not None else '') +
                  ('-model-fields' if field_sources is not None else '') +
                  ('-model-transports' if transport_sources is not None else '') +
                  ('-memory-sinks' if memory_sinks else '') +
                  ('-iot' if iot_models else ''))
        query = query.replace('@id ' + rule, '@id ' + rule + suffix)
        query = query.replace('@description Candidate data flow from validated specifications.',
                              '@description Candidate flow with optional approximate propagation models.')
    if flow_predicate:
        query = query.replace('\n}\nmodule Flow', '\n' + flow_predicate + '}\nmodule Flow', 1)
    if format_models is not None:
        (output / 'format-models.json').write_text(json.dumps(format_models, indent=2, sort_keys=True) + '\n', encoding='utf-8')
    (output / 'qlpack.yml').write_text('name: iot-iris/generated\nversion: 0.0.1\ndependencies:\n  codeql/cpp-all: "5.6.1"\n', encoding='utf-8')
    (output / 'mapping.json').write_text(json.dumps(mapping, indent=2, sort_keys=True) + '\n', encoding='utf-8')
    path = output / 'generated.ql'
    path.write_text(query, encoding='utf-8')
    return path
