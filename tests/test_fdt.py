import os
import struct
import sys
import time
import tracemalloc
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from edgehash.fdt import model, samples
from edgehash.fdt.errors import FdtError
from edgehash.fdt.model import (DeviceTree, Node, Property, build, parse)
from edgehash.fdt.overlay import apply_overlay, apply_overlay_bytes


def _sample(name: str) -> bytes:
    return samples.build_sample(name)


class ParseTests(unittest.TestCase):
    def test_compliant_base_roundtrips_byte_exact(self):
        blob = _sample("base.dtb")
        dt = parse(blob)
        self.assertEqual(dt.source_size, len(blob))
        self.assertEqual(build(dt), blob)
        self.assertEqual(build(dt, preferred_strings=dt.string_table), blob)
        self.assertEqual(dt.reserve, [(0x80000000, 0x01000000)])
        self.assertEqual(dt.symbols["uart"], "/soc/uart@1000")

    def test_compliant_overlay_parses(self):
        dt = parse(_sample("sensor.dtbo"))
        self.assertEqual(dt.symbols["sensor0"],
                         "/fragment@1/__overlay__/sensor@50")

    def test_named_root_accepted(self):
        root = Node("root", [Property("a", b"\x00")])
        blob = build(DeviceTree(root=root))
        self.assertEqual(parse(blob).root.name, "root")

    def _assert_reject(self, name, code, offset_present=True):
        blob = _sample(name)
        with self.assertRaises(FdtError) as cm:
            parse(blob)
        self.assertEqual(cm.exception.code, code, cm.exception.message)
        if offset_present:
            self.assertIsNotNone(cm.exception.offset, cm.exception.message)
            self.assertGreaterEqual(cm.exception.offset, 0)
        return cm.exception

    def test_bad_magic(self):
        err = self._assert_reject("bad_magic.dtb", "BAD_MAGIC")
        self.assertEqual(err.offset, 0)

    def test_truncated(self):
        self._assert_reject("truncated.dtb", "TRUNCATED")

    def test_declared_total_larger_than_blob(self):
        self._assert_reject("bad_total.dtb", "TRUNCATED")

    def test_unaligned_struct_block(self):
        err = self._assert_reject("unaligned_struct.dtb", "BLOCK_UNALIGNED")
        self.assertEqual(err.offset, 8)

    def test_unaligned_reserve_block(self):
        err = self._assert_reject("bad_rsv_align.dtb", "BLOCK_UNALIGNED")
        self.assertEqual(err.offset, 16)

    def test_overlapping_blocks(self):
        self._assert_reject("overlap.dtb", "BLOCK_OVERLAP")

    def test_bad_token(self):
        self._assert_reject("bad_token.dtb", "BAD_TOKEN")

    def test_unclosed_node(self):
        self._assert_reject("unclosed.dtb", "MISSING_END")

    def test_duplicate_phandle(self):
        err = self._assert_reject("dup_phandle.dtb", "DUPLICATE_PHANDLE")
        self.assertEqual(err.context["phandle"], 1)

    def test_duplicate_property(self):
        err = self._assert_reject("dup_property.dtb", "DUPLICATE_PROPERTY")
        self.assertEqual(err.context["property"], "model")

    def test_unterminated_string(self):
        err = self._assert_reject("unterminated_string.dtb",
                                  "UNTERMINATED_STRING")
        self.assertIsNotNone(err.offset)

    def test_huge_declared_size_is_rejected_without_allocating(self):
        blob = _sample("huge_declared.dtb")
        self.assertLess(len(blob), 64)
        tracemalloc.start()
        started = time.monotonic()
        with self.assertRaises(FdtError) as cm:
            parse(blob)
        elapsed = time.monotonic() - started
        _current, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        self.assertEqual(cm.exception.code, "FDT_TOO_LARGE")
        self.assertLess(elapsed, 0.5)
        self.assertLess(peak, 256 * 1024,
                        "parser must not allocate based on declared size")

    def test_truncated_property_value(self):
        blob = bytearray(_sample("base.dtb"))
        off_struct = struct.unpack_from(">I", blob, 8)[0]
        size_struct = struct.unpack_from(">I", blob, 36)[0]
        # Find the last FDT_PROP and shrink the structure block to cut its
        # value in half; drop the corresponding tail bytes and retarget the
        # string block so only the value truncation is under test.
        last_prop = None
        pos = off_struct
        while pos + 12 <= off_struct + size_struct:
            token = struct.unpack_from(">I", blob, pos)[0]
            if token == model.FDT_PROP:
                last_prop = pos
                length = struct.unpack_from(">I", blob, pos + 4)[0]
                pos += 12 + ((length + 3) & ~3)
            elif token in (model.FDT_BEGIN_NODE,):
                nul = blob.find(b"\x00", pos + 4)
                pos = (nul + 1 + 3) & ~3
            else:
                pos += 4
        self.assertIsNotNone(last_prop)
        cut = last_prop - off_struct + 12 + 2
        blob = blob[:off_struct + cut]
        struct.pack_into(">I", blob, 36, cut)
        struct.pack_into(">I", blob, 4, len(blob))
        with self.assertRaises(FdtError) as cm:
            parse(bytes(blob))
        self.assertIn(cm.exception.code, ("TRUNCATED", "MISSING_END",
                                          "UNTERMINATED_STRING",
                                          "BLOCK_OUT_OF_BOUNDS",
                                          "UNCLOSED_NODE", "BAD_PADDING"))

    def test_unknown_version_rejected(self):
        blob = bytearray(_sample("base.dtb"))
        struct.pack_into(">I", blob, 20, 99)
        with self.assertRaises(FdtError) as cm:
            parse(bytes(blob))
        self.assertEqual(cm.exception.code, "UNSUPPORTED_VERSION")

    def test_phandle_size_rejected(self):
        root = Node("", [Property("phandle", b"\x00\x00\x01")])
        blob = build(DeviceTree(root=root), self_check=False)
        with self.assertRaises(FdtError) as cm:
            parse(blob)
        self.assertEqual(cm.exception.code, "PHANDLE_SIZE")

    def test_symbol_target_missing_rejected(self):
        root = Node("", [], [Node("__symbols__", [
            Property("gone", b"/no/such/node\x00")])])
        blob = build(DeviceTree(root=root), self_check=False)
        with self.assertRaises(FdtError) as cm:
            parse(blob)
        self.assertEqual(cm.exception.code, "SYMBOL_TARGET_MISSING")


class OverlayTests(unittest.TestCase):
    def setUp(self):
        self.base_blob = _sample("base.dtb")
        self.base = parse(self.base_blob)

    def test_merge_core_semantics(self):
        merged, report, blob = apply_overlay_bytes(
            self.base_blob, _sample("sensor.dtbo"))
        dt = parse(blob)
        # Property overwrite + subtree insertion.
        self.assertEqual(dt.root.property_value("model"),
                         b"Edge Board Rev B\x00")
        i2c = dt.root.find("/soc/i2c@2000")
        sensor = i2c.child("sensor@50")
        self.assertIsNotNone(sensor)
        # Phandle relocation: overlay 0x10 -> 0x14 (base max 4).
        self.assertEqual(struct.unpack(">I", sensor.property_value("phandle"))[0],
                         0x14)
        self.assertEqual(
            struct.unpack(">I", sensor.property_value("interrupt-parent"))[0],
            0x14)
        # External reference resolved from the base symbols + phandle.
        self.assertEqual(dt.root.find("/soc/uart@1000").property_value("status"),
                         b"disabled\x00")
        # Nonzero memory reservations merged.
        self.assertIn((0x90000000, 0x00200000), dt.reserve)
        self.assertIn((0x80000000, 0x01000000), dt.reserve)
        # Symbols extended with the merged path.
        self.assertEqual(dt.symbols["sensor0"], "/soc/i2c@2000/sensor@50")
        # Overlay metadata stripped.
        self.assertIsNone(dt.root.child("__fixups__"))
        self.assertIsNone(dt.root.child("__local_fixups__"))
        self.assertIsNone(dt.root.child("__overlay__"))
        for _path, node in dt.root.walk():
            self.assertIsNone(node.child("__overlay__"))
        self.assertEqual(report.fragments_applied, 3)
        self.assertEqual(report.external_fixups_applied, 1)
        self.assertEqual(report.reserve_added, 1)
        self.assertEqual(report.symbols_added, 1)

    def test_merged_result_stacks(self):
        _merged, _report, once = apply_overlay_bytes(
            self.base_blob, _sample("sensor.dtbo"))
        twice, report, blob = apply_overlay_bytes(once, _sample("sensor.dtbo"))
        dt = parse(blob)
        sensor = dt.root.find("/soc/i2c@2000/sensor@50")
        # Second application must not collide with the first phandle.
        self.assertNotEqual(
            struct.unpack(">I", sensor.property_value("phandle"))[0], 0x14)
        self.assertEqual(report.fragments_applied, 3)
        self.assertEqual(dt.root.property_value("model"),
                         b"Edge Board Rev B\x00")

    def test_equal_length_overwrite_does_not_grow_total(self):
        overlay = build(DeviceTree(root=Node("", [], [
            Node("fragment@0", [Property("target-path", b"/\x00")],
                 [Node("__overlay__", [
                     Property("model", b"Edge Board Rev B\x00")])])])))
        _merged, _report, blob = apply_overlay_bytes(self.base_blob, overlay)
        self.assertEqual(len(blob), len(self.base_blob))

    def test_bad_fixup_symbol_rejected_with_reason(self):
        with self.assertRaises(FdtError) as cm:
            apply_overlay_bytes(self.base_blob, _sample("bad_fixup.dtbo"))
        self.assertEqual(cm.exception.code, "FIXUP_SYMBOL_MISSING")
        self.assertIsNotNone(cm.exception.offset)

    def test_phandle_overflow_rejected(self):
        with self.assertRaises(FdtError) as cm:
            apply_overlay_bytes(self.base_blob,
                                _sample("phandle_overflow.dtbo"))
        self.assertEqual(cm.exception.code, "PHANDLE_OVERFLOW")

    def test_missing_target_rejected(self):
        overlay = build(DeviceTree(root=Node("", [], [
            Node("fragment@0", [Property("target", b"ghost\x00")],
                 [Node("__overlay__", [Property("x", b"\x00")])])])))
        with self.assertRaises(FdtError) as cm:
            apply_overlay_bytes(self.base_blob, overlay)
        self.assertIn(cm.exception.code,
                      ("OVERLAY_TARGET_MISSING", "OVERLAY_TARGET_INVALID"))
        self.assertIn("ghost", cm.exception.message +
                      str(cm.exception.context))

    def test_fixup_position_out_of_range_rejected(self):
        overlay = build(DeviceTree(root=Node("", [], [
            Node("fragment@0", [Property("target-path", b"/\x00")],
                 [Node("__overlay__", [Property("x", b"\x00\x00\x00\x01")])]),
            Node("__fixups__", [Property("uart", struct.pack(">I", 0x7FFF))]),
        ])), self_check=False)
        with self.assertRaises(FdtError) as cm:
            apply_overlay(self.base, parse(overlay),
                          limits=model.DEFAULT_LIMITS)
        self.assertIn(cm.exception.code,
                      ("FIXUP_POSITION_OUT_OF_RANGE", "FIXUP_POSITION_INVALID"))

    def test_overlay_metadata_stripped(self):
        merged, _report, _blob = apply_overlay_bytes(
            self.base_blob, _sample("sensor.dtbo"))
        _ = merged
        _m, _r, blob = apply_overlay_bytes(self.base_blob,
                                           _sample("sensor.dtbo"))
        dt = parse(blob)
        leaks = [p for p, n in dt.root.walk()
                 if n.child("__fixups__") or n.child("__local_fixups__")
                 or n.child("__overlay__")]
        self.assertEqual(leaks, [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
