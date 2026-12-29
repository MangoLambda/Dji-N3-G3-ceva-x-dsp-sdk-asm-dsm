# SPDX-License-Identifier: AGPL-3.0-or-later
"""Run from repository root with python -m unittest discover -s tests -p test_packet_layout.py"""
import unittest
from cevax import assemble, encode, decode, EncodeError


class Layout(unittest.TestCase):
    def test_absolute_targets(self):
        for target in (0, 0x7ffffffe, 0x80000000, 0xfffffffe):
            src = "SQ.br{t} 0x%X" % target
            self.assertEqual(decode(encode(src)), (src, 4))
        for target in (1, 0xffffffff, 0x100000000):
            with self.assertRaises(EncodeError):
                encode("SQ.call{t} 0x%X" % target)

    def test_disassembler_spacing(self):
        compact = "VB.vadd16{8op} vi0[0],vi1[0],vi2[0]"
        self.assertEqual(encode(compact), encode(compact.replace(",", " , ")))

    def test_callback(self):
        def packet(text, pc, labels):
            if text == "pair":
                return [0x3ca0, 0x3ca0]
            return encode(text, pc, labels)
        p = assemble("pair\ndone:\nhalt", encoder=packet)
        self.assertEqual(p.labels, {"done": 4})
        self.assertEqual(p.listing[1][0], 4)

    def test_reject_bad_inputs(self):
        for src in ("bad:\nnop\nbad:\nhalt", ".cells -1", ".mem 10000", ".cells", ".cells" + " 0"*9):
            with self.subTest(src=src), self.assertRaises(EncodeError):
                assemble(src)

    def test_unstable_width(self):
        with self.assertRaises(EncodeError):
            assemble("nop", encoder=lambda text, pc, labels: [0x3ca0] * (1 if pc else 2))
