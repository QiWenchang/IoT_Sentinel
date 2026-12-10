"""IoT attack-surface catalogue, built-in models and the configuration-store step. Needs no CodeQL."""
import json
from pathlib import Path
import re
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'src'))
from iot import domain, entry_labels, field_labels
from iot.query_generator import generate

SINK = {'id': 'snk', 'function': 'system', 'role': 'sink', 'cwe_ids': ['CWE-78'],
        'access': {'kind': 'argument', 'index': 0, 'direction': 'input', 'indirection': 1}, 'origin': 'llm',
        'evidence': ['shell'], 'confidence': 0.9, 'trust_boundary': 'not_applicable'}
RECV = {'id': 'src', 'function': 'recv', 'role': 'source', 'cwe_ids': ['CWE-78'],
        'access': {'kind': 'argument', 'index': 1, 'direction': 'output', 'indirection': 1}, 'origin': 'llm',
        'evidence': ['socket'], 'confidence': 0.9, 'trust_boundary': 'network'}
CALLS = {'system': {0}, 'recv': {0, 1, 2, 3}, 'memcpy': {0, 1, 2}}
NAME = re.compile(r'^[A-Za-z_][A-Za-z0-9_]*$')


class CatalogueTests(unittest.TestCase):
    def test_every_surface_has_a_known_position_and_models_use_known_surfaces(self):
        for name, info in domain.SURFACES.items():
            self.assertIn(info['position'], domain.POSITIONS, name)
            self.assertTrue(info['title'] and info['hint'])
        for model in domain.MODELS:
            self.assertIn(model['surface'], domain.SURFACES, model)
            self.assertIn(model['role'], ('data', 'length'))
            self.assertIn(model['kind'], ('field', 'global', 'return'))
            for key in ('struct', 'field', 'name', 'function'):
                if key in model:
                    self.assertRegex(model[key], NAME)
        for function, *indices in domain.CONFIG_STORES['setters'] + domain.CONFIG_STORES['getters']:
            self.assertRegex(function, NAME)
            self.assertTrue(all(type(i) is int and i >= 0 for i in indices))

    def test_unknown_surface_becomes_other_and_exposure_orders_surfaces(self):
        self.assertEqual(domain.surface_of('made.up'), 'other')
        self.assertEqual(domain.surface_of(None), 'other')
        ordered = sorted(domain.SURFACES, key=domain.position_rank)
        self.assertLess(ordered.index('network.packet'), ordered.index('web.management'))
        self.assertLess(ordered.index('web.management'), ordered.index('config.store'))
        self.assertLess(ordered.index('config.store'), ordered.index('peripheral.io'))
        self.assertEqual({item['surface'] for item in domain.catalogue_for_prompt()}, set(domain.SURFACES))

    def test_length_models_only_apply_to_copy_length_queries(self):
        string_clauses, string_mapping = domain.render_models('CWE-78')
        length_clauses, length_mapping = domain.render_models('CWE-122')
        # + scatter input, + four receive clauses (call and member, network and unknown surface)
        self.assertEqual(len(string_clauses), 5 + sum(m['role'] == 'data' for m in domain.MODELS))
        self.assertEqual(len(length_clauses), 5 + len(domain.MODELS))
        self.assertTrue(all('surface' in item and 'stack' in item for item in length_mapping))
        joined = '\n'.join(length_clauses)
        self.assertIn('owner.hasName("pbuf") or exists(TypedefType alias | alias.hasName("pbuf")', joined)
        self.assertIn('alias.hasName("coap_pkt_t") and alias.getBaseType() = owner', joined)
        self.assertIn('(GlobalVariable).hasName("uip_buf")', joined)
        self.assertIn('hasGlobalName("nvram_get")', joined)
        self.assertIn('node.asExpr() = access', joined)

    def test_config_store_step_links_equal_constant_keys(self):
        step = domain.render_config_store_step()
        self.assertIn('hasGlobalName("nvram_set") and keyOf = set.getArgument(0) and stored = set.getArgument(1)', step)
        self.assertIn('hasGlobalName("nvram_safe_get") and keyAt = get.getArgument(0)', step)
        self.assertIn('key = keyOf.getValue() and key = keyAt.getValue()', step)


class IotGeneratorTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.out = Path(self.temp.name)

    def test_iot_mode_tags_every_source_and_adds_the_store_step(self):
        entries = [{'function': 'on_gatt_write', 'file': 'src/ble.c', 'parameter': 1, 'role': 'data', 'kind': 'callback',
                    'depth': 1, 'surface': 'wireless.link', 'evidence': ''}]
        fields = [{'struct': 'request', 'field': 'query', 'surface': 'web.management', 'evidence': ''}]
        query = generate([RECV, SINK], CALLS, 'CWE-78', self.out, entry_sources=entries, field_sources=fields,
                         iot_models=True).read_text()
        self.assertIn('predicate iotSource(DataFlow::Node node, string surface)', query)
        self.assertIn(') and surface = "network.service"', query)   # the recv call, by its trust boundary
        self.assertIn(') and surface = "wireless.link"', query)     # the selected entry
        self.assertIn(') and surface = "web.management"', query)    # the selected field
        self.assertIn(') and surface = "config.store"', query)      # a built-in model
        self.assertIn('    iotSource(node, _)', query)
        self.assertIn('predicate isAdditionalFlowStep(DataFlow::Node input, DataFlow::Node output)', query)
        self.assertIn('Attack surface: " + surfaces + ";"', query)
        self.assertIn('-iot', query)
        self.assertEqual(query.count('and surface = "'), 8 + sum(m['role'] == 'data' for m in domain.MODELS))
        model = json.loads((self.out / 'iot-model.json').read_text())
        self.assertEqual(set(model['surfaces']), set(domain.SURFACES))

    def test_iot_mode_needs_no_model_source_and_default_mode_is_unchanged(self):
        query = generate([SINK], CALLS, 'CWE-78', self.out, iot_models=True).read_text()
        self.assertIn('iotSource', query)
        plain = generate([RECV, SINK], CALLS, 'CWE-78', self.out).read_text()
        for text in ('iotSource', 'Attack surface', 'nvram', 'pbuf', '-iot'):
            self.assertNotIn(text, plain)
        self.assertFalse((self.out / 'iot-model.json').exists())
        with self.assertRaisesRegex(ValueError, 'at least one source'):
            generate([SINK], CALLS, 'CWE-78', self.out)

    def test_selection_steps_keep_a_valid_surface_and_send_the_catalogue(self):
        candidates = {('on_packet', 'src/net.c'): {'kind': 'callback', 'line': 1, 'callers': 0,
                                                    'parameters': {0: {'name': 'data', 'type': 'char *', 'depth': 1, 'shape': 'pointer'}}}}
        chosen, _ = entry_labels.validate_entries(
            [{'function': 'on_packet', 'file': 'src/net.c', 'parameter': 0, 'role': 'data', 'surface': 'network.packet'}], candidates)
        self.assertEqual(chosen[0]['surface'], 'network.packet')
        chosen, _ = entry_labels.validate_entries(
            [{'function': 'on_packet', 'file': 'src/net.c', 'parameter': 0, 'role': 'data', 'surface': 'invented'}], candidates)
        self.assertEqual(chosen[0]['surface'], 'other')
        body = entry_labels.build_body([('on_packet', 'src/net.c')], candidates, 'deepseek-flash')
        self.assertIn('"wireless.link"', body['messages'][1]['content'])
        structs = {'request': {'file': 'a.h', 'fields': {'query': {'type': 'char *', 'reads': 2}}}}
        chosen, _ = field_labels.validate_fields([{'struct': 'request', 'field': 'query'}], structs)
        self.assertEqual(chosen[0]['surface'], 'other')
        self.assertIn('attack_surfaces', field_labels.build_body(['request'], structs, 'deepseek-flash')['messages'][1]['content'])


    def test_pointer_step_reaches_values_and_addresses_of_nested_members(self):
        step = domain.render_pointer_read_step()
        self.assertIn('output.asExpr() = locatedThrough(pointer)', step)
        self.assertIn('(AddressOfExpr).getOperand() = locatedThrough(pointer)', step)
        self.assertIn('(ValueFieldAccess).getQualifier() = locatedThrough(pointer)', domain.POINTER_READ_PREAMBLE)

    def test_scatter_input_needs_an_attached_vector_and_a_receive_call(self):
        clause, entry = domain.render_scatter_read()
        self.assertIn('hasName("msg_iov")', clause)
        self.assertIn('hasGlobalName(["recvmsg", "recvmmsg", "readv", "preadv"])', clause)
        self.assertEqual(entry['surface'], 'network.service')

    def test_embedded_file_apis_are_path_sinks_only_for_path_queries(self):
        clause, mapping = domain.render_file_sinks()
        for row in ('name = "fs_open" and position = 1', 'name = "f_open" and position = 1',
                    'name = "lfs_file_open" and position = 2', 'name = "ff_fopen" and position = 0'):
            self.assertIn(row, clause)
        self.assertEqual(len(mapping), len(domain.FILE_SINKS))
        sink = {'id': 'snk', 'function': 'fopen', 'role': 'sink', 'cwe_ids': ['CWE-22'],
                'access': {'kind': 'argument', 'index': 0, 'direction': 'input', 'indirection': 1}, 'origin': 'manual',
                'evidence': ['path'], 'confidence': 1.0, 'trust_boundary': 'not_applicable'}
        with tempfile.TemporaryDirectory() as directory:
            path = generate([sink], {'fopen': {0, 1}}, 'CWE-22', Path(directory) / 'p', iot_models=True).read_text()
            self.assertIn('name = "fs_open" and position = 1', path)
            self.assertIn('isVarargs()', path)
            command = generate([{**sink, 'function': 'system', 'cwe_ids': ['CWE-78']}], {'system': {0}}, 'CWE-78',
                               Path(directory) / 'c', iot_models=True).read_text()
            self.assertNotIn('fs_open', command)

    def test_received_bytes_are_sources_without_a_model_selection(self):
        clauses, mapping = domain.render_receive_sources()
        self.assertEqual([item['surface'] for item in mapping], ['network.service', 'network.service', 'other', 'other'])
        self.assertIn('receiveCall(call, buffer, true)', clauses[0])
        self.assertIn('node.asDefiningArgument(1) = buffer', clauses[0])
        # A member used as a receive buffer: its bytes are external, the pointer stored in it is not.
        self.assertIn('receiveBufferField(field, true)', clauses[1])
        self.assertIn('node.asIndirectExpr(1) = access', clauses[1])
        self.assertNotIn('node.asExpr() = access', clauses[1])
        with tempfile.TemporaryDirectory() as directory:
            sink = {**SINK, 'function': 'memcpy', 'cwe_ids': ['CWE-122'],
                    'access': {'kind': 'argument', 'index': 2, 'direction': 'input', 'indirection': 0}}
            out = Path(directory) / 'q'
            query = generate([sink], CALLS, 'CWE-122', out, iot_models=True, memory_sinks=True, barriers=True).read_text()
            self.assertIn('import Receive', query)
            self.assertTrue((out / 'Receive.qll').is_file())
            library = (out / 'Receive.qll').read_text()
            for name in ('"recv"', '"SSL_read"', '"mbedtls_ssl_read"', '"zsock_recv"', '"FreeRTOS_recv"'):
                self.assertIn(name, library)
            self.assertIn('standardSend(out.getTarget().getName())', library)   # two-way helpers are left out

    def test_text_length_and_variadic_steps_are_added_in_iot_mode(self):
        self.assertIn('input.asIndirectExpr(1) = measure.getArgument(0) and output.asExpr() = measure',
                      domain.render_text_length_step())
        self.assertIn('BuiltInVarArg', domain.render_variadic_step())
        sink = {**SINK, 'function': 'memcpy', 'cwe_ids': ['CWE-122'],
                'access': {'kind': 'argument', 'index': 2, 'direction': 'input', 'indirection': 0}}
        with tempfile.TemporaryDirectory() as directory:
            length = generate([sink], CALLS, 'CWE-122', Path(directory) / 'l', iot_models=True, memory_sinks=True).read_text()
            self.assertIn('"strlen"', length)
            self.assertIn('BuiltInVarArg', length)
            self.assertIn('terminatedCopy(probe, text)', length)
            command = generate([SINK], CALLS, 'CWE-78', Path(directory) / 'c', iot_models=True).read_text()
            self.assertIn('BuiltInVarArg', command)
            self.assertNotIn('output.asExpr() = measure', command)   # a length is not a command
            plain = generate([{**RECV, 'cwe_ids': ['CWE-122']}, sink], CALLS, 'CWE-122', Path(directory) / 'p',
                             memory_sinks=True).read_text()
            self.assertNotIn('BuiltInVarArg', plain)

    def test_text_written_to_a_started_process_is_a_command_sink(self):
        clause, mapping = domain.render_process_input_sink()
        self.assertIn('["popen", "_popen"]', clause)
        self.assertIn('"w%"', clause)
        self.assertEqual(mapping['role'], 'sink')
        with tempfile.TemporaryDirectory() as directory:
            command = generate([SINK], CALLS, 'CWE-78', Path(directory) / 'c', iot_models=True).read_text()
            self.assertIn('["popen", "_popen"]', command)
            sink = {**SINK, 'function': 'memcpy', 'cwe_ids': ['CWE-122'],
                    'access': {'kind': 'argument', 'index': 2, 'direction': 'input', 'indirection': 0}}
            length = generate([sink], CALLS, 'CWE-122', Path(directory) / 'l', iot_models=True, memory_sinks=True).read_text()
            self.assertNotIn('"_popen"', length)

    def test_byte_order_conversions_propagate_only_when_they_have_no_body(self):
        step = domain.render_byte_order_step()
        for name in ('"ntohl"', '"be16toh"', '"__builtin_bswap32"', '"lwip_ntohs"', '"uip_ntohs"', '"FreeRTOS_ntohs"'):
            self.assertIn(name, step)
        self.assertIn('not conversion.getTarget().hasDefinition()', step)
        self.assertIn('conversion.getArgument(0)', step)


if __name__ == '__main__':
    unittest.main()
