import csv
import json
from pathlib import Path
import sys
import tempfile
import unittest
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'src'))
from iot.context_validator import add_field_declaration_context, verify_database_snapshot


class FieldDeclarationContextTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / 'root'
        self.root.mkdir()
        (self.root / 'main.c').write_text('void f(void) {\n  use(x);\n  use(y);\n  copy(ctx->length);\n}\n')
        (self.root / 'types.h').write_text('struct B {\n  unsigned length;\n};\n')
        (self.root.parent / 'outside.h').write_text('int private_data;\n')
        self.index = self.root / 'fields.csv'
        with self.index.open('w', newline='') as stream:
            writer = csv.writer(stream)
            writer.writerow(['access_file', 'access_line', 'field_name', 'declaration_file', 'declaration_line'])
            writer.writerow(['main.c', 4, 'length', 'types.h', 2])
            writer.writerow(['main.c', 4, 'duplicate', 'types.h', 2])
            writer.writerow(['main.c', 4, 'outside', '../outside.h', 1])
            writer.writerow(['main.c', 30, 'far', 'types.h', 2])
        self.db = self.root / 'db'
        self.db.mkdir()
        with ZipFile(self.db / 'src.zip', 'w') as archive:
            for name in ['main.c', 'types.h']:
                archive.write(self.root / name, (self.root / name).as_posix().lstrip('/'))
        self.entry = {'path': [{'file': 'main.c', 'line': 4}], 'context': [], 'context_error': None}

    def test_nearby_declaration_is_bounded_and_snapshot_checked(self):
        add_field_declaration_context([self.entry], self.root, self.index)
        self.assertEqual(self.entry['field_declaration_summary']['included'], 1)
        self.assertEqual(self.entry['field_declaration_summary']['omitted'], 1)
        self.assertEqual(self.entry['context'][0]['origin'], 'nearby_field_declaration')
        self.assertIn('unsigned length;', json.dumps(self.entry['context']))
        self.assertNotIn('private_data', json.dumps(self.entry['context']))
        verify_database_snapshot([self.entry], self.root, self.db)
        self.assertIsNone(self.entry['context_error'])
        (self.root / 'types.h').write_text('struct B {\n  int changed;\n};\n')
        verify_database_snapshot([self.entry], self.root, self.db)
        # The saved context is bound to the archive; a fresh collection observes changed bytes.
        changed = {'path': [{'file': 'main.c', 'line': 4}], 'context': [], 'context_error': None}
        add_field_declaration_context([changed], self.root, self.index)
        verify_database_snapshot([changed], self.root, self.db)
        self.assertIsNotNone(changed['context_error'])

    def test_invalid_index_schema_is_rejected(self):
        self.index.write_text('not,the,expected,columns\na,b,c,d\n')
        with self.assertRaises(ValueError):
            add_field_declaration_context([self.entry], self.root, self.index)


if __name__ == '__main__':
    unittest.main()
