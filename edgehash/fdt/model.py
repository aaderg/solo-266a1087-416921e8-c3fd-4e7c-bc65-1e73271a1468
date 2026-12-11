"""FDT (flattened device tree, magic ``0xd00dfeed``) parser and builder.

The parser is deliberately strict: every structural anomaly is rejected with
a stable reason code and the byte offset that caused it.  It never trusts a
declared size field for allocation: declared sizes are validated against the
actual buffer and against hard limits before any traversal, so a 4-byte blob
claiming a 4 GiB structure block is rejected in constant time and constant
memory.

Serialization produces a canonical v17 DTB.  Property names are taken from a
preferred string table when one is supplied (used by the overlay merger so a
same-length overwrite of an existing property keeps the total image size
identical).
"""

from __future__ import annotations

import copy
import struct
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from .errors import FdtError

FDT_MAGIC = 0xD00DFEED
FDT_BEGIN_NODE = 0x1
FDT_END_NODE = 0x2
FDT_PROP = 0x3
FDT_NOP = 0x4
FDT_END = 0x9

HEADER_SIZE = 40
MAX_FDT_BYTES = 4 * 1024 * 1024
PHANDLE_MAX = 0xFFFFFFFE


@dataclass
class FdtLimits:
    max_total_bytes: int = MAX_FDT_BYTES
    max_nodes: int = 65536
    max_properties: int = 262144
    max_depth: int = 128
    max_strings_bytes: int = 1024 * 1024
    max_name_bytes: int = 1024
    max_value_bytes: int = MAX_FDT_BYTES
    max_reserve_entries: int = 4096

    def as_dict(self) -> Dict[str, int]:
        return {k: getattr(self, k) for k in self.__dataclass_fields__}


DEFAULT_LIMITS = FdtLimits()


@dataclass
class Property:
    name: str
    value: bytes
    # Diagnostics only (offsets in the source blob).
    offset: int = 0
    name_off: int = 0
    value_off: int = 0

    def clone(self) -> "Property":
        return Property(self.name, bytes(self.value), self.offset,
                        self.name_off, self.value_off)


@dataclass
class Node:
    name: str
    properties: List[Property] = field(default_factory=list)
    children: List["Node"] = field(default_factory=list)

    # ------------------------------------------------------------- helpers
    def get_property(self, name: str) -> Optional[Property]:
        for prop in self.properties:
            if prop.name == name:
                return prop
        return None

    def property_value(self, name: str) -> Optional[bytes]:
        prop = self.get_property(name)
        return prop.value if prop is not None else None

    def child(self, name: str) -> Optional["Node"]:
        for node in self.children:
            if node.name == name:
                return node
        return None

    def remove_property(self, name: str) -> bool:
        for index, prop in enumerate(self.properties):
            if prop.name == name:
                del self.properties[index]
                return True
        return False

    def set_property(self, name: str, value: bytes,
                     offset: int = 0) -> Property:
        _validate_property_name(name)
        for prop in self.properties:
            if prop.name == name:
                prop.value = bytes(value)
                return prop
        prop = Property(name, bytes(value), offset)
        self.properties.append(prop)
        return prop

    def add_child(self, name: str) -> "Node":
        _validate_node_name(name)
        existing = self.child(name)
        if existing is not None:
            raise FdtError("DUPLICATE_NODE",
                           f"child node {name!r} already exists")
        node = Node(name)
        self.children.append(node)
        return node

    def clone(self) -> "Node":
        return Node(self.name,
                    [p.clone() for p in self.properties],
                    [c.clone() for c in self.children])

    def walk(self, path: str = "/") -> Iterable[Tuple[str, "Node"]]:
        yield path, self
        for child in self.children:
            child_path = (path.rstrip("/") + "/" + child.name)
            yield from child.walk(child_path)

    def find(self, path: str) -> Optional["Node"]:
        if path in ("", "/"):
            return self
        if not path.startswith("/"):
            return None
        node: Optional[Node] = self
        for part in path.strip("/").split("/"):
            if not part:
                continue
            node = node.child(part) if node is not None else None
            if node is None:
                return None
        return node

    def describe(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "properties": [{"name": p.name, "length": len(p.value)}
                           for p in self.properties],
            "children": [c.describe() for c in self.children],
        }


@dataclass
class DeviceTree:
    root: Node
    boot_cpuid_phys: int = 0
    reserve: List[Tuple[int, int]] = field(default_factory=list)
    string_table: bytes = b""
    version: int = 17
    source_size: int = 0
    symbols: Dict[str, str] = field(default_factory=dict)
    raw: bytes = b""
    # Offset of the structure block inside ``raw``; needed to translate the
    # structure-relative positions used by __fixups__ / __local_fixups__.
    struct_offset: int = 0
    struct_size: int = 0

    # ------------------------------------------------------------- helpers
    def clone(self) -> "DeviceTree":
        return DeviceTree(
            self.root.clone(), self.boot_cpuid_phys, list(self.reserve),
            bytes(self.string_table), self.version, self.source_size,
            dict(self.symbols), bytes(self.raw), self.struct_offset,
            self.struct_size)

    def phandle_map(self) -> Dict[int, Node]:
        return build_phandle_map(self.root)

    def symbols_map(self) -> Dict[str, str]:
        return extract_symbols(self.root)


# ------------------------------------------------------------------ names
_PROPERTY_NAME_CHARS = set(range(0x21, 0x7F))


def _validate_property_name(name: str) -> None:
    if not name:
        raise FdtError("BAD_PROPERTY_NAME", "property name must not be empty")
    for ch in name:
        if ord(ch) not in _PROPERTY_NAME_CHARS:
            raise FdtError(
                "BAD_PROPERTY_NAME",
                f"property name {name!r} contains an unsupported character "
                f"{ch!r}")


def _validate_node_name(name: str) -> None:
    if name == "":
        return  # root / (overlay) unit-name-free node
    if "/" in name:
        raise FdtError("BAD_NODE_NAME",
                       f"node name {name!r} must not contain '/'")
    if any(ord(ch) < 0x21 or ord(ch) > 0x7E for ch in name):
        raise FdtError("BAD_NODE_NAME",
                       f"node name {name!r} contains a non-printable byte")


def kind_of(package_id: str) -> Optional[str]:
    lowered = package_id.lower()
    if lowered.endswith(".dtb"):
        return "dtb"
    if lowered.endswith(".dtbo"):
        return "dtbo"
    return None


# ------------------------------------------------------------- inspection
def build_phandle_map(root: Node) -> Dict[int, Node]:
    """Map every phandle value to its defining node, rejecting duplicates."""
    mapping: Dict[int, Node] = {}
    for path, node in root.walk():
        values = []
        for prop_name in ("phandle", "linux,phandle"):
            prop = node.get_property(prop_name)
            if prop is None:
                continue
            if len(prop.value) != 4:
                raise FdtError(
                    "PHANDLE_SIZE",
                    f"{path}/{prop_name} must be exactly 4 bytes",
                    prop.offset or None,
                    {"path": f"{path}/{prop_name}",
                     "declared": len(prop.value)})
            value = struct.unpack(">I", prop.value)[0]
            if value in (0, 0xFFFFFFFF):
                raise FdtError(
                    "PHANDLE_INVALID",
                    f"{path}/{prop_name} has illegal phandle value {value:#x}",
                    prop.offset or None,
                    {"path": f"{path}/{prop_name}", "phandle": value})
            values.append(value)
        if len(set(values)) > 1:
            raise FdtError(
                "PHANDLE_CONFLICT",
                f"{path} has different phandle and linux,phandle values",
                node.get_property("phandle").offset or None, {"path": path})
        for value in values:
            other = mapping.get(value)
            if other is not None and other is not node:
                raise FdtError(
                    "DUPLICATE_PHANDLE",
                    f"phandle {value:#x} is defined by more than one node",
                    node.get_property("phandle").offset or None,
                    {"phandle": value, "first_path": _path_of(root, other),
                     "second_path": path})
            mapping[value] = node
    return mapping


def _path_of(root: Node, target: Node) -> str:
    for path, node in root.walk():
        if node is target:
            return path
    return "?"


def extract_symbols(root: Node) -> Dict[str, str]:
    symbols_node = root.child("__symbols__")
    out: Dict[str, str] = {}
    if symbols_node is None:
        return out
    for prop in symbols_node.properties:
        raw = prop.value
        if raw.endswith(b"\x00"):
            raw = raw[:-1]
        try:
            path = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise FdtError("SYMBOL_BAD_PATH",
                           f"symbol {prop.name!r} is not valid UTF-8",
                           prop.offset or None, {"symbol": prop.name}) from exc
        if not path.startswith("/"):
            raise FdtError("SYMBOL_BAD_PATH",
                           f"symbol {prop.name!r} path {path!r} is not absolute",
                           prop.offset or None,
                           {"symbol": prop.name, "path": path})
        if root.find(path) is None:
            raise FdtError(
                "SYMBOL_TARGET_MISSING",
                f"symbol {prop.name!r} points at missing node {path!r}",
                prop.offset or None, {"symbol": prop.name, "path": path})
        out[prop.name] = path
    return out


def decode_value(value: bytes) -> Dict[str, Any]:
    """Best-effort human-readable rendering for the console."""
    if len(value) == 0:
        return {"display": ""}
    if len(value) == 4:
        number = struct.unpack(">I", value)[0]
        return {"display": f"<{number:#x}>", "u32": number}
    if len(value) % 4 == 0 and len(value) <= 64:
        cells = struct.unpack(">" + "I" * (len(value) // 4), value)
        return {"display": "<" + " ".join(f"{c:#x}" for c in cells) + ">",
                "cells": list(cells)}
    if value.endswith(b"\x00") and all(
            0x20 <= byte < 0x7F for byte in value[:-1]):
        return {"display": value[:-1].decode("ascii")}
    return {"display": value.hex()}


def summary(dt: DeviceTree) -> Dict[str, Any]:
    node_count = 0
    property_count = 0
    max_depth = 0

    def walk(node: Node, depth: int) -> None:
        nonlocal node_count, property_count, max_depth
        node_count += 1
        property_count += len(node.properties)
        max_depth = max(max_depth, depth)
        for child in node.children:
            walk(child, depth + 1)

    walk(dt.root, 0)
    return {
        "node_count": node_count,
        "property_count": property_count,
        "max_depth": max_depth,
        "symbol_count": len(dt.symbols),
        "symbols": dict(dt.symbols),
        "reserve": [[int(a), int(s)] for a, s in dt.reserve],
        "boot_cpuid_phys": dt.boot_cpuid_phys,
        "version": dt.version,
        "string_table_bytes": len(dt.string_table),
        "source_size": dt.source_size,
    }


def tree_view(dt: DeviceTree, max_value: int = 256) -> Dict[str, Any]:
    def build(node: Node) -> Dict[str, Any]:
        props = []
        for prop in node.properties:
            shown = prop.value[:max_value]
            item: Dict[str, Any] = {
                "name": prop.name,
                "length": len(prop.value),
                "value_hex": shown.hex(),
                "truncated": len(prop.value) > max_value,
            }
            if not item["truncated"]:
                item.update(decode_value(prop.value))
            props.append(item)
        return {"name": node.name or "/", "properties": props,
                "children": [build(c) for c in node.children]}
    return {
        "tree": build(dt.root),
        "symbols": dict(dt.symbols),
        "reserve": [{"address": int(a), "size": int(s)} for a, s in dt.reserve],
        "boot_cpuid_phys": dt.boot_cpuid_phys,
    }


# ------------------------------------------------------------------ parse
def _u32(blob: bytes, offset: int) -> int:
    return struct.unpack_from(">I", blob, offset)[0]


def parse(blob: bytes, *, limits: Optional[FdtLimits] = None,
          validate_symbols: bool = True) -> DeviceTree:
    limits = limits or DEFAULT_LIMITS
    size = len(blob)
    if size > limits.max_total_bytes:
        raise FdtError("FDT_TOO_LARGE",
                       f"device tree is {size} bytes; limit is "
                       f"{limits.max_total_bytes}",
                       0, {"size": size, "limit": limits.max_total_bytes})
    if size < HEADER_SIZE:
        raise FdtError("TRUNCATED",
                       f"device tree header needs {HEADER_SIZE} bytes, got "
                       f"{size}", size, {"actual": size})
    magic = _u32(blob, 0)
    if magic != FDT_MAGIC:
        raise FdtError("BAD_MAGIC",
                       f"expected FDT magic {FDT_MAGIC:#010x}, got {magic:#010x}",
                       0, {"magic": magic})
    declared = _u32(blob, 4)
    if declared < HEADER_SIZE:
        raise FdtError("BAD_TOTAL_SIZE",
                       f"declared total size {declared} is smaller than the "
                       f"header ({HEADER_SIZE})", 4, {"declared": declared})
    if declared > limits.max_total_bytes:
        raise FdtError("FDT_TOO_LARGE",
                       f"declared total size {declared} exceeds limit "
                       f"{limits.max_total_bytes}", 4,
                       {"declared": declared, "limit": limits.max_total_bytes})
    if declared > size:
        raise FdtError("TRUNCATED",
                       f"declared total size {declared} but only {size} bytes "
                       f"are present", size, {"declared": declared,
                                              "actual": size})
    if declared < size:
        raise FdtError("TRAILING_BYTES",
                       f"{size - declared} byte(s) follow the declared total "
                       f"size {declared}", declared,
                       {"declared": declared, "actual": size})

    off_struct = _u32(blob, 8)
    off_strings = _u32(blob, 12)
    off_rsv = _u32(blob, 16)
    version = _u32(blob, 20)
    last_comp = _u32(blob, 24)
    boot_cpuid = _u32(blob, 28)
    size_strings = _u32(blob, 32)
    size_struct = _u32(blob, 36)

    if version not in (16, 17):
        raise FdtError("UNSUPPORTED_VERSION",
                       f"unsupported device tree version {version}",
                       20, {"version": version})
    if last_comp != 16:
        raise FdtError("UNSUPPORTED_VERSION",
                       f"last_comp_version must be 16, got {last_comp}", 24,
                       {"last_comp_version": last_comp})

    _check_region(blob, "struct", off_struct, size_struct, 4, limits)
    _check_region(blob, "strings", off_strings, size_strings, 4, limits)
    if size_strings > limits.max_strings_bytes:
        raise FdtError("STRINGS_TOO_LARGE",
                       f"string table is {size_strings} bytes; limit is "
                       f"{limits.max_strings_bytes}", 32,
                       {"size": size_strings})
    if size_struct < 4:
        raise FdtError("BAD_STRUCT_SIZE",
                       "structure block must at least contain the FDT_END "
                       "token", 36, {"size_dt_struct": size_struct})
    if size_struct % 4 != 0:
        raise FdtError("BLOCK_UNALIGNED",
                       f"structure block size {size_struct} is not a multiple "
                       f"of 4", 36, {"block": "struct", "size": size_struct})

    # ---- memory reservation block ------------------------------------
    if off_rsv % 8 != 0:
        raise FdtError("BLOCK_UNALIGNED",
                       f"memory reservation block offset {off_rsv} is not "
                       f"8-byte aligned", 16,
                       {"block": "mem_rsvmap", "offset": off_rsv})
    if off_rsv < HEADER_SIZE or off_rsv >= declared:
        raise FdtError("BLOCK_OUT_OF_BOUNDS",
                       f"memory reservation block offset {off_rsv} is outside "
                       f"the image", 16, {"block": "mem_rsvmap",
                                          "offset": off_rsv})
    reserve: List[Tuple[int, int]] = []
    pos = off_rsv
    while True:
        if pos + 16 > declared:
            raise FdtError("UNTERMINATED_RESERVE",
                           "memory reservation block has no (0, 0) terminator",
                           pos, {"offset": pos})
        addr = struct.unpack_from(">Q", blob, pos)[0]
        length = struct.unpack_from(">Q", blob, pos + 8)[0]
        pos += 16
        if addr == 0 and length == 0:
            break
        reserve.append((addr, length))
        if len(reserve) > limits.max_reserve_entries:
            raise FdtError("RESERVE_TOO_LARGE",
                           f"more than {limits.max_reserve_entries} memory "
                           f"reservation entries", pos,
                           {"limit": limits.max_reserve_entries})
    rsv_end = pos

    _check_overlap("struct", off_struct, off_struct + size_struct,
                   "strings", off_strings, off_strings + size_strings)
    _check_overlap("mem_rsvmap", off_rsv, rsv_end,
                   "struct", off_struct, off_struct + size_struct)
    _check_overlap("mem_rsvmap", off_rsv, rsv_end,
                   "strings", off_strings, off_strings + size_strings)

    # ---- string table -------------------------------------------------
    strings = blob[off_strings:off_strings + size_strings]

    # ---- structure block ---------------------------------------------
    root = Node("")
    stack: List[Node] = []
    current = root
    node_count = 1
    property_count = 0
    pos = off_struct
    struct_end = off_struct + size_struct
    saw_end = False
    root_seen = False

    while pos + 4 <= struct_end:
        token_offset = pos
        token = _u32(blob, pos)
        pos += 4
        if token == FDT_BEGIN_NODE:
            name_start = pos
            nul = blob.find(b"\x00", name_start, struct_end)
            if nul < 0:
                raise FdtError("UNTERMINATED_STRING",
                               "node name is not NUL-terminated inside the "
                               "structure block", name_start,
                               {"limit": struct_end})
            raw_name = blob[name_start:nul]
            if len(raw_name) > limits.max_name_bytes:
                raise FdtError("NAME_TOO_LONG",
                               f"node name is {len(raw_name)} bytes; limit is "
                               f"{limits.max_name_bytes}", name_start,
                               {"limit": limits.max_name_bytes})
            try:
                name = raw_name.decode("ascii")
            except UnicodeDecodeError as exc:
                raise FdtError("BAD_NODE_NAME",
                               "node name is not ASCII", name_start) from exc
            if not stack:
                if root_seen:
                    raise FdtError("BAD_STRUCTURE",
                                   "second root node in structure block",
                                   token_offset)
                root_seen = True
                if name != "":
                    # Accept a named root (some toolchains emit one).
                    root.name = name
                stack.append(current)
            else:
                if name == "":
                    raise FdtError("BAD_NODE_NAME",
                                   "non-root node has an empty name",
                                   name_start)
                if current.child(name) is not None:
                    raise FdtError(
                        "DUPLICATE_NODE",
                        f"duplicate child node {name!r}",
                        token_offset,
                        {"node": name})
                node = Node(name)
                current.children.append(node)
                stack.append(current)
                current = node
            node_count += 1
            if node_count > limits.max_nodes:
                raise FdtError("TOO_MANY_NODES",
                               f"more than {limits.max_nodes} nodes",
                               token_offset, {"limit": limits.max_nodes})
            if len(stack) - 1 > limits.max_depth:
                raise FdtError("TOO_DEEP",
                               f"tree depth exceeds {limits.max_depth}",
                               token_offset, {"limit": limits.max_depth})
            pos = (nul + 1 + 3) & ~3
            if pos > struct_end:
                raise FdtError("TRUNCATED",
                               "node name padding runs past the structure "
                               "block", token_offset)
        elif token == FDT_END_NODE:
            if not stack:
                raise FdtError("BAD_STRUCTURE",
                               "FDT_END_NODE without matching FDT_BEGIN_NODE",
                               token_offset)
            current = stack.pop()
        elif token == FDT_PROP:
            if not stack:
                raise FdtError("BAD_STRUCTURE",
                               "FDT_PROP outside any node", token_offset)
            if pos + 8 > struct_end:
                raise FdtError("TRUNCATED",
                               "property header runs past the structure block",
                               token_offset)
            length = _u32(blob, pos)
            name_off = _u32(blob, pos + 4)
            pos += 8
            if length > limits.max_value_bytes:
                raise FdtError("PROPERTY_TOO_LARGE",
                               f"property value is {length} bytes; limit is "
                               f"{limits.max_value_bytes}", token_offset,
                               {"length": length})
            value_end = pos + length
            if value_end > struct_end:
                raise FdtError("TRUNCATED",
                               f"property value ({length} bytes) runs past "
                               f"the structure block", token_offset,
                               {"length": length})
            if name_off >= size_strings:
                raise FdtError("BAD_STRING_OFFSET",
                               f"property name offset {name_off} is outside "
                               f"the string table ({size_strings} bytes)",
                               token_offset, {"name_off": name_off,
                                              "strings_size": size_strings})
            nul = strings.find(b"\x00", name_off)
            if nul < 0:
                raise FdtError("UNTERMINATED_STRING",
                               "property name is not NUL-terminated in the "
                               "string table", off_strings + name_off)
            raw = strings[name_off:nul]
            if len(raw) > limits.max_name_bytes:
                raise FdtError("NAME_TOO_LONG",
                               f"property name is {len(raw)} bytes; limit is "
                               f"{limits.max_name_bytes}", token_offset)
            try:
                prop_name = raw.decode("ascii")
            except UnicodeDecodeError as exc:
                raise FdtError("BAD_PROPERTY_NAME",
                               "property name is not ASCII",
                               token_offset) from exc
            if not prop_name:
                raise FdtError("BAD_PROPERTY_NAME",
                               "property name must not be empty", token_offset)
            if current.get_property(prop_name) is not None:
                raise FdtError(
                    "DUPLICATE_PROPERTY",
                    f"duplicate property {prop_name!r}",
                    token_offset,
                    {"node": current.name or "/", "property": prop_name})
            prop = Property(prop_name, bytes(blob[pos:value_end]),
                            token_offset, name_off, pos)
            current.properties.append(prop)
            property_count += 1
            if property_count > limits.max_properties:
                raise FdtError("TOO_MANY_PROPERTIES",
                               f"more than {limits.max_properties} properties",
                               token_offset, {"limit": limits.max_properties})
            pos = (value_end + 3) & ~3
            if pos > struct_end:
                raise FdtError("TRUNCATED",
                               "property value padding runs past the "
                               "structure block", token_offset)
        elif token == FDT_NOP:
            continue
        elif token == FDT_END:
            if stack:
                raise FdtError(
                    "UNCLOSED_NODE",
                    f"FDT_END reached with {len(stack)} unclosed node(s)",
                    token_offset, {"open_nodes": len(stack)})
            saw_end = True
            break
        else:
            raise FdtError("BAD_TOKEN",
                           f"unknown structure token {token:#x}",
                           token_offset, {"token": token})

    if not saw_end:
        raise FdtError("MISSING_END",
                       "structure block ended without FDT_END token",
                       struct_end - min(4, size_struct))
    # Anything after FDT_END must be NOP or zero padding.
    while pos + 4 <= struct_end:
        token = _u32(blob, pos)
        if token not in (FDT_NOP, 0):
            raise FdtError("BAD_PADDING",
                           f"unexpected token {token:#x} after FDT_END",
                           pos, {"token": token})
        pos += 4
    if pos != struct_end:
        raise FdtError("BAD_PADDING",
                       "trailing bytes after FDT_END are not 4-byte aligned",
                       pos)

    # ---- semantic checks ---------------------------------------------
    build_phandle_map(root)  # duplicate / illegal phandles
    dt = DeviceTree(root=root, boot_cpuid_phys=boot_cpuid,
                    reserve=reserve, string_table=bytes(strings),
                    version=version, source_size=size, raw=bytes(blob),
                    struct_offset=off_struct, struct_size=size_struct)
    if validate_symbols:
        dt.symbols = extract_symbols(root)
    return dt


def _check_region(blob: bytes, name: str, offset: int, length: int,
                  alignment: int, limits: FdtLimits) -> None:
    if offset % alignment != 0:
        raise FdtError("BLOCK_UNALIGNED",
                       f"{name} block offset {offset} is not "
                       f"{alignment}-byte aligned",
                       _field_offset(name), {"block": name, "offset": offset})
    if offset < HEADER_SIZE:
        raise FdtError("BLOCK_OUT_OF_BOUNDS",
                       f"{name} block offset {offset} overlaps the header",
                       _field_offset(name), {"block": name, "offset": offset})
    if length > limits.max_total_bytes:
        raise FdtError("FDT_TOO_LARGE",
                       f"{name} block size {length} exceeds limit "
                       f"{limits.max_total_bytes}", _field_offset(name),
                       {"block": name, "size": length})
    if offset + length > len(blob):
        raise FdtError("BLOCK_OUT_OF_BOUNDS",
                       f"{name} block [{offset}, {offset + length}) runs past "
                       f"the image ({len(blob)} bytes)", _field_offset(name),
                       {"block": name, "offset": offset, "size": length})


def _field_offset(name: str) -> int:
    return {"struct": 8, "strings": 12, "mem_rsvmap": 16}.get(name, 0)


def _check_overlap(name_a: str, a_start: int, a_end: int,
                   name_b: str, b_start: int, b_end: int) -> None:
    if a_start < b_end and b_start < a_end:
        later = max(a_start, b_start)
        raise FdtError("BLOCK_OVERLAP",
                       f"{name_a} block overlaps the {name_b} block",
                       later, {"blocks": [name_a, name_b],
                               "ranges": [[a_start, a_end], [b_start, b_end]]})


# ------------------------------------------------------------------ build
def _encode_blocks(dt: DeviceTree, preferred_strings: Optional[bytes],
                   limits: FdtLimits
                   ) -> Tuple[List[Tuple[int, int]], bytes, bytes]:
    """Encode reserve map, structure block and string table blocks.

    Property names already present in ``preferred_strings`` reuse their
    original offsets; new names are appended.  The returned structures are
    exactly what goes onto the wire (already padded).
    """
    string_blob = bytearray(preferred_strings or b"")
    name_offsets: Dict[str, int] = {}
    if string_blob:
        # Index existing entries so they are reused.
        pos = 0
        while pos < len(string_blob):
            nul = string_blob.find(0, pos)
            if nul < 0:
                break
            chunk = bytes(string_blob[pos:nul])
            try:
                decoded = chunk.decode("ascii")
            except UnicodeDecodeError:
                decoded = ""
            if decoded and decoded not in name_offsets:
                name_offsets[decoded] = pos
            pos = nul + 1
        if string_blob and string_blob[-1] != 0:
            string_blob.append(0)

    def name_offset(name: str) -> int:
        existing = name_offsets.get(name)
        if existing is not None:
            return existing
        _validate_property_name(name)
        encoded = name.encode("ascii")
        offset = len(string_blob)
        name_offsets[name] = offset
        string_blob.extend(encoded)
        string_blob.append(0)
        if len(string_blob) > limits.max_strings_bytes:
            raise FdtError("STRINGS_TOO_LARGE",
                           f"string table exceeds {limits.max_strings_bytes} "
                           f"bytes", None, {"limit": limits.max_strings_bytes})
        return offset

    struct_blob = bytearray()
    node_count = 0
    property_count = 0
    max_depth = [0]

    def append_u32(value: int) -> None:
        struct_blob.extend(struct.pack(">I", value & 0xFFFFFFFF))

    def pad4() -> None:
        while len(struct_blob) % 4:
            struct_blob.append(0)

    def emit_node(node: Node, depth: int, is_root: bool) -> None:
        nonlocal node_count, property_count
        node_count += 1
        max_depth[0] = max(max_depth[0], depth)
        if node_count > limits.max_nodes:
            raise FdtError("TOO_MANY_NODES",
                           f"more than {limits.max_nodes} nodes", None)
        if depth > limits.max_depth:
            raise FdtError("TOO_DEEP",
                           f"tree depth exceeds {limits.max_depth}", None)
        name = node.name or ""
        if not is_root and name == "":
            raise FdtError("BAD_NODE_NAME", "non-root node has an empty name")
        if "/" in name:
            raise FdtError("BAD_NODE_NAME",
                           f"node name {name!r} must not contain '/'")
        append_u32(FDT_BEGIN_NODE)
        struct_blob.extend(name.encode("ascii"))
        struct_blob.append(0)
        pad4()
        seen = set()
        for prop in node.properties:
            if prop.name in seen:
                raise FdtError("DUPLICATE_PROPERTY",
                               f"duplicate property {prop.name!r} on node "
                               f"{name or '/'}")
            seen.add(prop.name)
            if len(prop.value) > limits.max_value_bytes:
                raise FdtError("PROPERTY_TOO_LARGE",
                               f"property {prop.name!r} value is "
                               f"{len(prop.value)} bytes", None)
            property_count += 1
            if property_count > limits.max_properties:
                raise FdtError("TOO_MANY_PROPERTIES",
                               f"more than {limits.max_properties} properties",
                               None)
            append_u32(FDT_PROP)
            append_u32(len(prop.value))
            append_u32(name_offset(prop.name))
            struct_blob.extend(prop.value)
            pad4()
        for child in node.children:
            emit_node(child, depth + 1, False)
        append_u32(FDT_END_NODE)

    emit_node(dt.root, 0, True)
    append_u32(FDT_END)
    pad4()

    reserve = [(int(a), int(s)) for a, s in dt.reserve if not (a == 0 and s == 0)]
    if len(reserve) > limits.max_reserve_entries:
        raise FdtError("RESERVE_TOO_LARGE",
                       f"more than {limits.max_reserve_entries} memory "
                       f"reservation entries", None)
    return reserve, bytes(struct_blob), bytes(string_blob)


def _assemble(reserve: Sequence[Tuple[int, int]], struct_blob: bytes,
              string_blob: bytes, boot_cpuid_phys: int, version: int,
              limits: FdtLimits) -> bytes:
    # Layout per the flattened device tree specification:
    #   header | memory reservation block | structure block | strings block
    # The memory reservation block is 8-byte aligned (it starts at 40, so it
    # is padded to 8 bytes here), the structure block is 4-byte aligned.
    rsv = bytearray()
    for addr, length in reserve:
        rsv.extend(struct.pack(">QQ", addr & 0xFFFFFFFFFFFFFFFF,
                               length & 0xFFFFFFFFFFFFFFFF))
    rsv.extend(struct.pack(">QQ", 0, 0))

    off_rsv = HEADER_SIZE
    while (off_rsv + len(rsv)) % 8:
        rsv.append(0)
    off_struct = off_rsv + len(rsv)

    string_blob = bytes(string_blob)
    struct_blob = bytes(struct_blob)
    off_strings = off_struct + len(struct_blob)
    if off_strings % 4:
        struct_blob = struct_blob + b"\x00" * (4 - off_strings % 4)
        off_strings = off_struct + len(struct_blob)
    total = off_strings + len(string_blob)
    if total > limits.max_total_bytes:
        raise FdtError("FDT_TOO_LARGE",
                       f"serialized device tree is {total} bytes; limit is "
                       f"{limits.max_total_bytes}", None,
                       {"size": total, "limit": limits.max_total_bytes})

    header = struct.pack(
        ">10I", FDT_MAGIC, total, off_struct, off_strings, off_rsv,
        max(16, min(17, version or 17)), 16,
        boot_cpuid_phys & 0xFFFFFFFF, len(string_blob), len(struct_blob))
    out = header + bytes(rsv) + struct_blob + string_blob
    if len(out) != total:  # pragma: no cover - internal invariant
        raise FdtError("INTERNAL_LAYOUT",
                       f"layout mismatch: computed {total}, wrote {len(out)}")
    return out


def build(dt: DeviceTree, *, preferred_strings: Optional[bytes] = None,
          limits: Optional[FdtLimits] = None, self_check: bool = True) -> bytes:
    """Serialize ``dt`` to a canonical v17 DTB.

    ``preferred_strings`` may be the string table of the base image; names
    already present keep their original offsets, so replacing a property with
    an equal-length value does not change the total size.  ``self_check``
    runs the strict parser over the output; sample generators disable it to
    craft deliberately malformed fixtures.
    """
    limits = limits or DEFAULT_LIMITS
    reserve, struct_blob, string_blob = _encode_blocks(
        dt, preferred_strings, limits)
    out = _assemble(reserve, struct_blob, string_blob, dt.boot_cpuid_phys,
                    dt.version, limits)
    if self_check:
        parse(out, limits=limits)
    return out



def value_as_u32(prop: Property) -> int:
    if len(prop.value) != 4:
        raise FdtError("FIXUP_PROPERTY_TYPE",
                       f"property {prop.name!r} must be a single 32-bit cell",
                       prop.offset or None,
                       {"property": prop.name, "length": len(prop.value)})
    return struct.unpack(">I", prop.value)[0]


def lookup_path(dt: DeviceTree, path: str) -> Optional[Node]:
    return dt.root.find(path)


def path_join(base: str, child: str) -> str:
    if base in ("", "/"):
        return "/" + child
    return base.rstrip("/") + "/" + child


def reserve_nonzero(entries: Sequence[Tuple[int, int]]) -> List[Tuple[int, int]]:
    return [(a, s) for a, s in entries if not (a == 0 and s == 0)]


def deep_clone(tree: DeviceTree) -> DeviceTree:
    return copy.deepcopy(tree)
