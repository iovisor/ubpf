import unittest

import testdata


class AssemblerTests(unittest.TestCase):
    def test_jump_to_label(self):
        # A round trip alone would miss a wrong jump target.
        source = "mov %r0, 1\nja done\nmov %r0, 0\ndone:\nmov %r0, 42\nexit\n"
        expected = bytes.fromhex(
            "b7 00 00 00 01 00 00 00 "
            "05 00 01 00 00 00 00 00 "  # ja +1 targets the move, not the final exit
            "b7 00 00 00 00 00 00 00 "
            "b7 00 00 00 2a 00 00 00 "
            "95 00 00 00 00 00 00 00"
        )
        self.assertEqual(testdata.assemble(source), expected)

    def test_inline_label(self):
        with self.assertRaisesRegex(ValueError, "separate lines"):
            testdata.assemble("start: mov %r0, 42\nexit\n")

    def test_datafiles(self):
        """Check uBPF assembly against paired raw bytes and round-trip every asm section."""
        asm_count = paired_count = 0
        for name in testdata.list_files():
            data = testdata.read(name)
            if 'asm' not in data:
                continue
            asm_count += 1
            if 'raw' in data:
                paired_count += 1
            with self.subTest(name=name):
                code = testdata.assemble(data['asm'])
                if 'raw' in data:
                    self.assertEqual(code, testdata.bytecode(data))
                self.assertEqual(testdata.assemble(testdata.disassemble(code)), code)
        self.assertGreater(asm_count, 0, "No assembly fixtures found")
        self.assertGreater(paired_count, 0, "No fixtures with both asm and raw sections found")
