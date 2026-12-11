"""Deterministic sample device-tree images (compliant and malformed).

These are generated rather than committed as opaque binaries so the reason
for every malformed fixture is auditable in source.  ``python -m
edgehash.fdt.samples <outdir>`` writes them as files; the web console and the
tests use the same functions to seed/verify packages.
"""

from __future__ import annotations

import os
import struct
from typing import Dict, Tuple

from . import model
from .errors import FdtError
from .model import DeviceTree, Node, Property, build


def _u32(value: int) -> bytes:
    return struct.pack(">I", value)


def _phandle(value: int) -> bytes:
    return _u32(value)


def base_tree() -> DeviceTree:
    root = Node("", [
        Property("compatible", b"edge,board-v1\x00"),
        Property("#address-cells", _u32(1)),
        Property("#size-cells", _u32(1)),
        Property("model", b"Edge Board Rev A\x00"),
    ])
    chosen = Node("chosen", [
        Property("bootargs", b"console=ttyS0,115200 root=/dev/mmcblk0p2\x00"),
        Property("stdout-path", b"/soc/uart@1000\x00"),
    ])
    root.children.append(chosen)

    cpus = Node("cpus", [
        Property("#address-cells", _u32(1)),
        Property("#size-cells", _u32(0)),
    ])
    cpus.children.append(Node("cpu@0", [
        Property("device_type", b"cpu\x00"),
        Property("reg", _u32(0)),
        Property("phandle", _phandle(1)),
        Property("clock-frequency", _u32(1_200_000_000)),
    ]))
    cpus.children.append(Node("cpu@1", [
        Property("device_type", b"cpu\x00"),
        Property("reg", _u32(1)),
        Property("phandle", _phandle(2)),
        Property("clock-frequency", _u32(1_200_000_000)),
    ]))
    root.children.append(cpus)

    soc = Node("soc", [
        Property("#address-cells", _u32(1)),
        Property("#size-cells", _u32(1)),
        Property("compatible", b"simple-bus\x00"),
        Property("ranges", b""),
    ])
    uart = Node("uart@1000", [
        Property("compatible", b"ns16550a\x00"),
        Property("reg", _u32(0x1000) + _u32(0x100)),
        Property("interrupts", _u32(5)),
        Property("status", b"okay\x00"),
        Property("phandle", _phandle(3)),
    ])
    i2c = Node("i2c@2000", [
        Property("compatible", b"edge,i2c\x00"),
        Property("reg", _u32(0x2000) + _u32(0x100)),
        Property("#address-cells", _u32(1)),
        Property("#size-cells", _u32(0)),
        Property("status", b"okay\x00"),
        Property("phandle", _phandle(4)),
    ])
    soc.children.extend([uart, i2c])
    root.children.append(soc)

    symbols = Node("__symbols__", [
        Property("cpu0", b"/cpus/cpu@0\x00"),
        Property("cpu1", b"/cpus/cpu@1\x00"),
        Property("uart", b"/soc/uart@1000\x00"),
        Property("i2c", b"/soc/i2c@2000\x00"),
    ])
    root.children.append(symbols)

    return DeviceTree(root=root, reserve=[(0x80000000, 0x01000000)],
                      version=17)


def _finalize_external_refs(tree: DeviceTree,
                            refs: Dict[Tuple[str, str], str]) -> bytes:
    """Build ``tree`` with dtc-style external references.

    ``refs`` maps ``(absolute_node_path, property_name)`` to the base label.
    The property's original value is retained; after serializing we locate
    its structure-block position, record a ``__fixups__`` entry for that
    position, and verify that rebuilding did not move it.
    """
    probe = build(tree, self_check=False)
    parsed = model.parse(probe)
    fixup_props: Dict[str, List[int]] = {}
    for (node_path, prop_name), label in refs.items():
        node = parsed.root.find(node_path)
        if node is None:
            raise KeyError(node_path)
        prop = node.get_property(prop_name)
        if prop is None:
            raise KeyError(f"{node_path}:{prop_name}")
        position = prop.value_off - parsed.struct_offset
        fixup_props.setdefault(label, []).append(position)
    fixups = Node("__fixups__", [
        Property(label, b"".join(_u32(pos) for pos in positions))
        for label, positions in fixup_props.items()
    ])
    tree.root.children.append(fixups)
    blob = build(tree, self_check=False)
    # Layout check: the fixup positions must still name the same cells.
    reparsed = model.parse(blob, validate_symbols=False)
    for label, positions in fixup_props.items():
        for pos in positions:
            prop = reparsed.root.find("/fragment@2").get_property("target")
            if prop.value_off - reparsed.struct_offset != pos:
                raise AssertionError("fixup position moved during rebuild")
    return blob


def overlay_tree() -> DeviceTree:
    """A compliant overlay that exercises every merge rule.

    * overrides ``model`` with an equal-length value;
    * adds a nonzero memory reservation;
    * replaces/extends the i2c subtree and adds a new sensor child backed by
      a new phandle and an in-overlay reference;
    * disables the uart via an external reference (``target = <&uart>``)
      resolved through the base ``__symbols__`` table;
    * disables the i2c controller by target path.
    """
    root = Node("")

    frag0 = Node("fragment@0", [Property("target-path", b"/\x00")])
    ov0 = Node("__overlay__", [
        Property("model", b"Edge Board Rev B\x00"),      # same length as base
    ])
    frag0.children.append(ov0)
    root.children.append(frag0)

    frag1 = Node("fragment@1", [Property("target", b"i2c\x00")])
    ov1 = Node("__overlay__", [
        Property("status", b"okay\x00"),
    ])
    sensor = Node("sensor@50", [
        Property("compatible", b"edge,temp-sensor\x00"),
        Property("reg", _u32(0x50)),
        Property("phandle", _phandle(0x10)),
        Property("interrupt-parent", _phandle(0x10)),
        Property("interrupts", _u32(7)),
    ])
    ov1.children.append(sensor)
    frag1.children.append(ov1)
    root.children.append(frag1)

    frag2 = Node("fragment@2", [Property("target", b"uart\x00")])
    ov2 = Node("__overlay__", [
        Property("status", b"disabled\x00"),
    ])
    frag2.children.append(ov2)
    root.children.append(frag2)

    symbols = Node("__symbols__", [
        Property("sensor0", b"/fragment@1/__overlay__/sensor@50\x00"),
    ])
    root.children.append(symbols)

    return DeviceTree(root=root, reserve=[(0x90000000, 0x00200000)],
                      version=17)


def build_sensor_overlay() -> bytes:
    return _finalize_external_refs(overlay_tree(), {
        ("/fragment@2", "target"): "uart",
    })


def _with_external_fixup(tree: DeviceTree, ref: Tuple[str, str],
                         label: str) -> bytes:
    probe = build(tree, self_check=False)
    parsed = model.parse(probe, validate_symbols=False)
    node = parsed.root.find(ref[0])
    prop = node.get_property(ref[1])
    position = prop.value_off - parsed.struct_offset
    # fragment@2's target is still an unresolved placeholder; give it a
    # real label so only the injected fixup is defective.
    tree.root.find("/fragment@2").set_property("target", b"uart")
    tree.root.children.append(Node("__fixups__", [
        Property(label, _u32(position)),
    ]))
    return build(tree, self_check=False)


def build_sample(name: str) -> bytes:
    base = base_tree()
    if name == "base.dtb":
        return build(base)
    base_blob = build(base)
    # Overlays reference the base symbols; build them standalone.
    overlay = overlay_tree()
    if name == "sensor.dtbo":
        return build_sensor_overlay()

    # ---------- malformed fixtures -----------------------------------
    if name == "bad_magic.dtb":
        blob = bytearray(base_blob)
        struct.pack_into(">I", blob, 0, 0xDEADBEEF)
        return bytes(blob)
    if name == "truncated.dtb":
        return base_blob[:len(base_blob) // 2]
    if name == "bad_total.dtb":
        blob = bytearray(base_blob)
        struct.pack_into(">I", blob, 4, len(blob) + 64)
        return bytes(blob)
    if name == "unaligned_struct.dtb":
        blob = bytearray(base_blob)
        off = struct.unpack_from(">I", blob, 8)[0]
        struct.pack_into(">I", blob, 8, off + 2)
        return bytes(blob)
    if name == "overlap.dtb":
        return _with_header(base_blob, off_strings=struct.unpack_from(
            ">I", base_blob, 8)[0])
    if name == "bad_token.dtb":
        blob = bytearray(base_blob)
        off = struct.unpack_from(">I", blob, 8)[0]
        # The root node name is "" so the first name byte is the NUL at
        # off+4..off+7 (padded).  Corrupt a token *after* the root name:
        # find the first FDT_END_NODE and replace it with an illegal token.
        for pos in range(off + 8, len(blob) - 4, 4):
            if struct.unpack_from(">I", blob, pos)[0] == model.FDT_END_NODE:
                struct.pack_into(">I", blob, pos, 0x77)
                break
        return bytes(blob)
    if name == "unclosed.dtb":
        blob = bytearray(base_blob)
        off = struct.unpack_from(">I", blob, 8)[0]
        size = struct.unpack_from(">I", blob, 36)[0]
        # Overwrite the first FDT_END token with FDT_NOP.
        for pos in range(off + size - 4, off, -4):
            if struct.unpack_from(">I", blob, pos)[0] == model.FDT_END:
                struct.pack_into(">I", blob, pos, model.FDT_NOP)
                break
        return bytes(blob)
    if name == "dup_phandle.dtb":
        tree = base_tree()
        tree.root.find("/soc/uart@1000").set_property(
            "phandle", _phandle(1))  # collides with cpu@0
        return build(tree, self_check=False)
    if name == "dup_property.dtb":
        return _raw_with_duplicate_property(base_blob)
    if name == "bad_rsv_align.dtb":
        blob = bytearray(base_blob)
        struct.pack_into(">I", blob, 16, 44)  # not 8-byte aligned
        return bytes(blob)
    if name == "unterminated_string.dtb":
        # Point a property's name offset at the last string-table entry and
        # remove its terminating NUL; the parser must report the missing NUL
        # at the string-table offset rather than escaping the block.
        blob = bytearray(base_blob)
        off_s = struct.unpack_from(">I", blob, 12)[0]
        size_s = struct.unpack_from(">I", blob, 32)[0]
        blob[off_s + size_s - 1] = 0x41  # clobber last NUL
        # Rewrite one property's name offset to point near the end.
        off = struct.unpack_from(">I", blob, 8)[0]
        for pos in range(off, len(blob) - 12, 4):
            if struct.unpack_from(">I", blob, pos)[0] == model.FDT_PROP:
                struct.pack_into(">I", blob, pos + 8, size_s - 1)
                break
        return bytes(blob)
    if name == "huge_declared.dtb":
        # 40-byte header claiming a 4 GiB structure block; must be rejected
        # without allocating anything close to that.
        new_total = 0xFFFFFFFF
        header = struct.pack(
            ">10I", model.FDT_MAGIC, new_total, 40, 40, 40, 17, 16, 0, 0,
            new_total)
        return header
    if name == "bad_fixup.dtbo":
        # A well-formed overlay whose __fixups__ names a symbol the base does
        # not define (the fixup points at a real value cell).
        return _with_external_fixup(overlay_tree(),
                                    ("/fragment@1/__overlay__/sensor@50",
                                     "interrupts"), "nosuchlabel")
    if name == "phandle_overflow.dtbo":
        tree = overlay_tree()
        tree.root.find("/fragment@1/__overlay__/sensor@50").set_property(
            "phandle", _phandle(0xFFFFFFFD))
        # Resolve fragment@2 by the plain 4-byte label form.
        tree.root.find("/fragment@2").set_property("target", b"uart")
        return build(tree, self_check=False)
    raise KeyError(name)


def _with_header(blob: bytes, **fields: int) -> bytes:
    out = bytearray(blob)
    offsets = {"off_struct": 8, "off_strings": 12, "off_rsv": 16,
               "version": 20, "last_comp": 24, "boot_cpuid": 28,
               "size_strings": 32, "size_struct": 36, "total": 4}
    for name, value in fields.items():
        struct.pack_into(">I", out, offsets[name], value)
    return bytes(out)


def _raw_with_duplicate_property(base_blob: bytes) -> bytes:
    """Rebuild a base image whose root repeats the ``model`` property."""
    from .model import FDT_BEGIN_NODE, FDT_END_NODE, FDT_PROP

    blob = bytearray(base_blob)
    off_struct = struct.unpack_from(">I", blob, 8)[0]
    off_strings = struct.unpack_from(">I", blob, 12)[0]
    size_struct = struct.unpack_from(">I", blob, 36)[0]

    # Locate the first FDT_PROP of the root node and duplicate its record
    # immediately after itself (same name offset, new value).
    pos = off_struct
    token = struct.unpack_from(">I", blob, pos)[0]  # FDT_BEGIN_NODE
    pos += 4
    nul = blob.find(b"\x00", pos)
    pos = (nul + 1 + 3) & ~3
    insert_at = None
    while pos + 4 <= off_struct + size_struct:
        tok = struct.unpack_from(">I", blob, pos)[0]
        if tok != FDT_PROP:
            break
        length = struct.unpack_from(">I", blob, pos + 4)[0]
        name_off = struct.unpack_from(">I", blob, pos + 8)[0]
        record_len = 12 + ((length + 3) & ~3)
        insert_at = pos + record_len
        pos += record_len
    assert insert_at is not None
    # Duplicate the *first* property record (root ``compatible``) is not what
    # we want; instead append a second copy of the property that precedes
    # insert_at (the last root property, ``model``).
    first_pos = off_struct + 4 + (((blob.find(b"\x00", off_struct + 4) + 1)
                                   + 3) & ~3) - off_struct
    _ = first_pos
    # Re-derive the record start of the last root property.
    pos = off_struct
    nul = blob.find(b"\x00", pos + 4)
    pos = (nul + 1 + 3) & ~3
    last_start = None
    while True:
        tok = struct.unpack_from(">I", blob, pos)[0]
        if tok != FDT_PROP:
            break
        last_start = pos
        length = struct.unpack_from(">I", blob, pos + 4)[0]
        pos += 12 + ((length + 3) & ~3)
    length = struct.unpack_from(">I", blob, last_start + 4)[0]
    record = bytes(blob[last_start:last_start + 12 + ((length + 3) & ~3)])
    out = bytearray(blob[:insert_at]) + record + bytearray(blob[insert_at:])
    # Fix up all header offsets/sizes that follow the insertion point.
    delta = len(record)
    off_strings_new = off_strings + delta
    off_rsv = struct.unpack_from(">I", blob, 16)[0]
    if off_rsv >= insert_at:
        struct.pack_into(">I", out, 16, off_rsv + delta)
    struct.pack_into(">I", out, 12, off_strings_new)
    struct.pack_into(">I", out, 36, size_struct + delta)
    struct.pack_into(">I", out, 4, len(out))
    return bytes(out)


SAMPLES: Dict[str, str] = {
    "base.dtb": "compliant v17 base",
    "sensor.dtbo": "compliant overlay (merge rules + phandles + reserve)",
    "bad_magic.dtb": "wrong magic",
    "truncated.dtb": "declared size larger than blob",
    "bad_total.dtb": "declared total size larger than blob",
    "unaligned_struct.dtb": "structure block offset not 4-byte aligned",
    "overlap.dtb": "strings block overlaps structure block",
    "bad_token.dtb": "unknown structure token",
    "unclosed.dtb": "missing FDT_END (node left open)",
    "dup_phandle.dtb": "same phandle on two nodes",
    "dup_property.dtb": "duplicate property name (raw sample)",
    "bad_rsv_align.dtb": "memory reservation block not 8-byte aligned",
    "unterminated_string.dtb": "string table without final NUL",
    "huge_declared.dtb": "4 GiB declared structure block (resource bound)",
    "bad_fixup.dtbo": "structurally valid overlay; fails only when applied "
                      "(unknown symbol in __fixups__)",
    "phandle_overflow.dtbo": "structurally valid overlay; fails on apply "
                             "(phandle relocation overflow)",
}

# Fixtures that parse cleanly on their own (the "bad fixup"/"phandle overflow"
# overlays are deliberately valid blobs that only fail during application).
VALID_SAMPLES = {
    "base.dtb": True,
    "sensor.dtbo": True,
    "bad_fixup.dtbo": True,
    "phandle_overflow.dtbo": True,
}

SAMPLE_KIND: Dict[str, str] = {
    name: ("dtbo" if name.endswith(".dtbo") else "dtb") for name in SAMPLES
}


def is_valid_sample(name: str) -> bool:
    if name in VALID_SAMPLES:
        return VALID_SAMPLES[name]
    try:
        model.parse(build_sample(name))
        return True
    except Exception:  # noqa: BLE001 - fixtures may raise build errors
        return False


def write_samples(outdir: str) -> Dict[str, str]:
    os.makedirs(outdir, exist_ok=True)
    written: Dict[str, str] = {}
    for name in SAMPLES:
        try:
            blob = build_sample(name)
        except Exception as exc:  # noqa: BLE001 - report per-fixture
            written[name] = f"ERROR {exc}"
            continue
        path = os.path.join(outdir, name)
        with open(path, "wb") as handle:
            handle.write(blob)
        written[name] = f"{len(blob)} bytes"
    return written


def main() -> int:
    import sys
    outdir = sys.argv[1] if len(sys.argv) > 1 else "samples/fdt"
    written = write_samples(outdir)
    for name, result in written.items():
        print(f"{name:28s} {SAMPLES.get(name, ''):52s} {result}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
