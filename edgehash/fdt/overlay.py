"""Device-tree overlay application (``.dtbo`` -> ``.dtb``).

Semantics implemented here follow the flattened device-tree overlay
convention used by U-Boot/Linux:

* ``/fragment@N`` nodes carry ``target = <&label>`` (or ``target-path``) and
  an ``__overlay__`` subtree;
* a fragment's ``__overlay__`` properties overwrite same-named properties of
  the target node and its children are merged recursively (new children are
  inserted, existing same-named children are merged again);
* phandles defined by the overlay are shifted above every base phandle and
  every in-overlay reference is relocated with them; positions listed in
  ``__local_fixups__`` are relocated as well;
* ``0xffffffff`` marker cells are resolved through ``__fixups__``: positions
  are relative to the overlay's structure block, the label is resolved via
  the base ``__symbols__`` table, and the cell receives the target node's
  phandle;
* nonzero memory reservations of the overlay are added to the result;
* the overlay's ``__symbols__`` labels are added, pointing at each label's
  merged absolute path;
* overlay bookkeeping (``__fixups__``, ``__local_fixups__``, ``__overlay__``)
  is stripped so the result can be used as a base for another overlay.

Absent symbols/targets, out-of-range fixup positions and phandle overflow are
rejected with a reason and an offset.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

from .errors import FdtError
from .model import (DeviceTree, FdtLimits, Node, Property, build, kind_of,
                    parse, path_join)

PHANDLE_PLACEHOLDER = 0xFFFFFFFF
PHANDLE_MAX = 0xFFFFFFFE
METADATA_NAMES = ("__symbols__", "__fixups__", "__local_fixups__",
                  "__overlay__")
TOP_METADATA = ("__symbols__", "__fixups__", "__local_fixups__",
                "__overlay__")


@dataclass
class MergeReport:
    fragments_applied: int = 0
    nodes_created: int = 0
    nodes_updated: int = 0
    properties_set: int = 0
    properties_overwritten: int = 0
    phandle_shift: int = 0
    local_fixups_applied: int = 0
    external_fixups_applied: int = 0
    reserve_added: int = 0
    symbols_added: int = 0
    metadata_stripped: int = 0
    details: List[Dict[str, object]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, object]:
        return {
            "fragments_applied": self.fragments_applied,
            "nodes_created": self.nodes_created,
            "nodes_updated": self.nodes_updated,
            "properties_set": self.properties_set,
            "properties_overwritten": self.properties_overwritten,
            "phandle_shift": self.phandle_shift,
            "local_fixups_applied": self.local_fixups_applied,
            "external_fixups_applied": self.external_fixups_applied,
            "reserve_added": self.reserve_added,
            "symbols_added": self.symbols_added,
            "metadata_stripped": self.metadata_stripped,
            "details": self.details[:200],
        }


# ----------------------------------------------------------------- helpers
def _u32_cells(value: bytes, prop: Property, what: str) -> List[int]:
    if len(value) % 4 != 0:
        raise FdtError("FIXUP_PROPERTY_TYPE",
                       f"{what} is not a whole number of 32-bit cells",
                       prop.offset or None,
                       {"property": prop.name, "length": len(value)})
    count = len(value) // 4
    return list(struct.unpack(">" + "I" * count, value)) if count else []


def _cstring(raw: bytes, *, label: str = "string value") -> str:
    if raw.endswith(b"\x00"):
        raw = raw[:-1]
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        if label == "string value":
            raise FdtError("BAD_STRING",
                           "string value is not valid UTF-8")
        raise FdtError("OVERLAY_TARGET_INVALID",
                       f"fragment target is not a plain label string "
                       f"({raw[:16].hex()})", None,
                       {"label_bytes": raw[:32].hex()})


def _label(raw: bytes, what: str = "label") -> str:
    if raw.endswith(b"\x00"):
        raw = raw[:-1]
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise FdtError("OVERLAY_TARGET_INVALID",
                       f"{what} is not a valid UTF-8 label")
    if not text:
        raise FdtError("OVERLAY_TARGET_INVALID", f"{what} is empty")
    return text


def _position_to_node(overlay: DeviceTree, pos: int) -> Optional[Node]:
    """Node owning the property value that covers structure position ``pos``."""
    for _path, node in overlay.root.walk():
        for prop in node.properties:
            start = prop.value_off
            if start and start <= pos < start + len(prop.value):
                return node
    return None


def _path_in(overlay: DeviceTree, node: Node) -> Optional[str]:
    for path, candidate in overlay.root.walk():
        if candidate is node:
            return path
    return None


def _find_by_phandle(root: Node, phandle: int) -> Optional[Node]:
    for _path, node in root.walk():
        for name in ("phandle", "linux,phandle"):
            prop = node.get_property(name)
            if prop is not None and len(prop.value) == 4 and \
                    struct.unpack(">I", prop.value)[0] == phandle:
                return node
    return None


def _path_of(root: Node, target: Node) -> str:
    for path, node in root.walk():
        if node is target:
            return path
    return "/"


def _path_map(overlay: DeviceTree) -> Dict[str, str]:
    """Map each overlay absolute path to the path used in the merge result.

    The overlay's own root maps to the base root; every fragment's
    ``__overlay__`` maps to its target path; everything below it maps
    relative to that target.  Metadata blocks map to nothing.
    """
    mapping: Dict[str, str] = {"/": "/"}

    def assign(node: Node, overlay_path: str, base_path: str) -> None:
        mapping[overlay_path] = base_path
        for child in node.children:
            if child.name in TOP_METADATA and base_path == "/" and node is overlay.root:
                continue
            assign(child, path_join(overlay_path, child.name),
                   path_join(base_path, child.name))

    for child in overlay.root.children:
        if child.name in TOP_METADATA:
            continue
        overlay_sub = child.child("__overlay__")
        if overlay_sub is None:
            continue
        target = _fragment_target(overlay, child, {})
        if target is None:
            continue
        _target_path, target_base_path = target[0], target[1]
        assign(overlay_sub, "/" + child.name + "/__overlay__", target_base_path)
        # The fragment node itself and the __overlay__ wrapper both resolve to
        # the target path; labels may point at either.
        mapping["/" + child.name] = target_base_path
    return mapping


def _fixup_label_for_cell(overlay: DeviceTree, prop: Property) -> Optional[str]:
    """Find the ``__fixups__`` label that targets the cell at ``prop``."""
    fixups_node = overlay.root.child("__fixups__")
    if fixups_node is None:
        return None
    cell = prop.value_off - overlay.struct_offset
    for fix in fixups_node.properties:
        value = fix.value
        for index in range(0, len(value) - 3, 4):
            if struct.unpack_from(">I", value, index)[0] == cell:
                return fix.name
    return None


def _looks_like_label(raw: bytes) -> bool:
    if not raw:
        return False
    if raw.endswith(b"\x00"):
        raw = raw[:-1]
    return bool(raw) and all(chr(b).isalnum() or b in b"_-," for b in raw)


def _fragment_target(overlay: DeviceTree, fragment: Node,
                     base_symbols: Dict[str, str]
                     ) -> Optional[Tuple[str, str]]:
    """Return (declared_target_description, base_path) for a fragment."""
    path_prop = fragment.get_property("target-path")
    if path_prop is not None:
        target_path = _cstring(path_prop.value)
        return (target_path, target_path)
    target_prop = fragment.get_property("target")
    if target_prop is None:
        return None
    fixup_label = _fixup_label_for_cell(overlay, target_prop)
    if fixup_label is not None:
        base_path = base_symbols.get(fixup_label)
        if base_path is None:
            raise _target_missing(fragment, target_prop, fixup_label)
        return (f"&{fixup_label}", base_path)
    if len(target_prop.value) == 4:
        word = struct.unpack_from(">I", target_prop.value, 0)[0]
        if word == PHANDLE_PLACEHOLDER:
            raise FdtError(
                "OVERLAY_TARGET_INVALID",
                f"fragment {fragment.name!r} target is an unresolved "
                f"reference with no __fixups__ entry",
                target_prop.offset or None, {"fragment": fragment.name})
        if _looks_like_label(target_prop.value):
            label = _label(target_prop.value)
            base_path = base_symbols.get(label)
            if base_path is None:
                raise _target_missing(fragment, target_prop, label)
            return (label, base_path)
        # A numeric phandle: it may reference a node created by an earlier
        # fragment of the same overlay.
        overlay_node = _overlay_phandle_nodes(overlay).get(word)
        if overlay_node is not None:
            overlay_path = _path_in(overlay, overlay_node)
            resolved = _resolve_overlay_path(overlay, overlay_path,
                                             base_symbols)
            if resolved is not None:
                return (f"<{word:#x}>", resolved)
        raise FdtError(
            "OVERLAY_TARGET_INVALID",
            f"fragment {fragment.name!r} target phandle {word:#x} does not "
            f"resolve to any node in the overlay or base",
            target_prop.offset or None,
            {"fragment": fragment.name, "phandle": word})
    # dtc's in-source `<&label>` form: 0xffffffff + "label\0" bytes.
    if len(target_prop.value) >= 8 and \
            fixup_label is None and \
            struct.unpack_from(">I", target_prop.value, 0)[0] == \
            PHANDLE_PLACEHOLDER:
        label = _label(target_prop.value[4:])
        base_path = base_symbols.get(label)
        if base_path is None:
            raise _target_missing(fragment, target_prop, label)
        return (f"&{label}", base_path)
    if len(target_prop.value) > 4 and _looks_like_label(target_prop.value):
        # Plain ``target = "label"`` string form.
        label = _label(target_prop.value)
        base_path = base_symbols.get(label)
        if base_path is None:
            raise _target_missing(fragment, target_prop, label)
        return (label, base_path)
    raise FdtError("OVERLAY_TARGET_INVALID",
                   f"fragment {fragment.name!r} has an unrecognised target "
                   f"encoding", target_prop.offset or None,
                   {"fragment": fragment.name,
                    "length": len(target_prop.value)})


def _overlay_phandle_nodes(overlay: DeviceTree) -> Dict[int, Node]:
    mapping: Dict[int, Node] = {}
    for _path, node in overlay.root.walk():
        for name in ("phandle", "linux,phandle"):
            prop = node.get_property(name)
            if prop is not None and len(prop.value) == 4:
                mapping[struct.unpack(">I", prop.value)[0]] = node
    return mapping


def _resolve_overlay_path(overlay: DeviceTree, overlay_path: Optional[str],
                          base_symbols: Dict[str, str]) -> Optional[str]:
    """Resolve an overlay absolute path to a base path when possible."""
    if overlay_path is None:
        return None
    parts = overlay_path.strip("/").split("/")
    # /fragment@N/__overlay__/...
    if len(parts) >= 2 and parts[1] == "__overlay__":
        fragment = overlay.root.child(parts[0])
        if fragment is None:
            return None
        try:
            info = _fragment_target(overlay, fragment, base_symbols)
        except FdtError:
            return None
        if info is None:
            return None
        base_path = info[1]
        rest = parts[2:]
        return path_join(base_path, "/".join(rest)) if rest else base_path
    return None


def _target_missing(fragment: Node, prop: Property, label: str) -> FdtError:
    return FdtError(
        "OVERLAY_TARGET_MISSING",
        f"fragment {fragment.name!r} targets label {label!r}, which is not "
        f"defined by the base __symbols__ table", prop.offset or None,
        {"fragment": fragment.name, "label": label})


# --------------------------------------------------------------- validation
def _validate_fixup_list(node: Node, path: str) -> None:
    for prop in node.properties:
        if len(prop.value) % 4 != 0:
            raise FdtError(
                "FIXUP_PROPERTY_TYPE",
                f"{path}:{prop.name} must be a list of 32-bit positions",
                prop.offset or None,
                {"path": path, "property": prop.name})
        for index in range(0, len(prop.value), 4):
            struct.unpack_from(">I", prop.value, index)
    for child in node.children:
        _validate_fixup_list(child, path_join(path, child.name))


def validate_overlay(overlay: DeviceTree) -> Dict[str, int]:
    root = overlay.root
    fragments = 0
    for child in root.children:
        if child.name in TOP_METADATA:
            continue
        if child.get_property("target") is None and \
                child.get_property("target-path") is None:
            raise FdtError(
                "OVERLAY_ENTRY_INVALID",
                f"top-level node {child.name!r} is neither a fragment "
                f"(target/target-path) nor overlay metadata",
                None, {"node": child.name})
        overlay_sub = child.child("__overlay__")
        if overlay_sub is None:
            raise FdtError(
                "OVERLAY_TARGET_EMPTY",
                f"fragment {child.name!r} has no __overlay__ subtree", None,
                {"fragment": child.name})
        fragments += 1
    fixups = root.child("__fixups__")
    if fixups is not None:
        _validate_fixup_list(fixups, "/__fixups__")
    local = root.child("__local_fixups__")
    if local is not None:
        _validate_fixup_list(local, "/__local_fixups__")
    return {"fragments": fragments}


# ------------------------------------------------------------------- merge
def apply_overlay(base: DeviceTree, overlay: DeviceTree,
                  *, limits: Optional[FdtLimits] = None,
                  keep_metadata: bool = False
                  ) -> Tuple[DeviceTree, MergeReport]:
    limits = limits or FdtLimits()
    validate_overlay(overlay)
    report = MergeReport()

    base_symbols = dict(base.symbols) if base.symbols else base.symbols_map()
    if base_symbols:
        # Base symbol paths must actually exist.
        for label, path in base_symbols.items():
            if base.root.find(path) is None:
                raise FdtError(
                    "SYMBOL_TARGET_MISSING",
                    f"base symbol {label!r} points at missing node {path!r}",
                    None, {"symbol": label, "path": path})

    result = base.clone()

    # ---- relocate overlay phandles above the base range --------------
    overlay_phandles: List[Tuple[Node, int]] = []
    for _path, node in overlay.root.walk():
        for name in ("phandle", "linux,phandle"):
            prop = node.get_property(name)
            if prop is None:
                continue
            if len(prop.value) != 4:
                raise FdtError(
                    "PHANDLE_SIZE",
                    f"overlay phandle on {node.name or '/'} must be 4 bytes",
                    prop.offset or None)
            overlay_phandles.append((node, struct.unpack(">I",
                                                          prop.value)[0]))
    shift = 0
    if overlay_phandles:
        highest_base = max(base.phandle_map().keys(), default=0)
        max_overlay = max(value for _node, value in overlay_phandles)
        shift = highest_base
        if max_overlay + shift > PHANDLE_MAX:
            raise FdtError(
                "PHANDLE_OVERFLOW",
                f"relocating overlay phandles by {shift} would exceed "
                f"{PHANDLE_MAX:#x}", None,
                {"shift": shift, "max_overlay_phandle": max_overlay})
    mapping = {value: value + shift for _node, value in overlay_phandles}
    report.phandle_shift = shift

    # ---- parse local fixup positions (relative to struct block) ------
    local_positions: Set[int] = set()
    local_node = overlay.root.child("__local_fixups__")
    if local_node is not None:
        for _path, node in local_node.walk():
            for prop in node.properties:
                for raw in _u32_cells(prop.value, prop,
                                      "local fixup position list"):
                    local_positions.add(overlay.struct_offset + raw)

    # ---- external fixups ---------------------------------------------
    external: List[Tuple[str, int, Property]] = []
    fixups_node = overlay.root.child("__fixups__")
    if fixups_node is not None:
        for prop in fixups_node.properties:
            for raw in _u32_cells(prop.value, prop,
                                  "external fixup position list"):
                external.append((prop.name, overlay.struct_offset + raw, prop))

    def check_position(pos: int, what: str, prop: Property) -> None:
        if (pos - overlay.struct_offset) % 4 != 0:
            raise FdtError("FIXUP_POSITION_INVALID",
                           f"{what} position {pos - overlay.struct_offset} is "
                           f"not 4-byte aligned", overlay.struct_offset,
                           {"position": pos - overlay.struct_offset})
        if pos + 4 > overlay.struct_offset + overlay.struct_size:
            raise FdtError(
                "FIXUP_POSITION_OUT_OF_RANGE",
                f"{what} position {pos - overlay.struct_offset} is outside "
                f"the overlay structure block ({overlay.struct_size} bytes)",
                overlay.struct_offset,
                {"position": pos - overlay.struct_offset,
                 "struct_size": overlay.struct_size})
        owner = _position_to_node(overlay, pos)
        if owner is None:
            raise FdtError(
                "FIXUP_POSITION_INVALID",
                f"{what} position {pos - overlay.struct_offset} does not fall "
                f"inside a property value", overlay.struct_offset,
                {"position": pos - overlay.struct_offset})

    for _label, pos, prop in external:
        check_position(pos, "external fixup", prop)
    for pos in local_positions:
        if pos + 4 > overlay.struct_offset + overlay.struct_size:
            raise FdtError(
                "FIXUP_POSITION_OUT_OF_RANGE",
                f"local fixup position {pos - overlay.struct_offset} is "
                f"outside the overlay structure block ({overlay.struct_size} "
                f"bytes)", pos,
                {"position": pos - overlay.struct_offset,
                 "struct_size": overlay.struct_size})

    # ---- rewrite phandle references inside the overlay ---------------
    def rewrite_value(node: Node, prop_name: str, value: bytes,
                      value_off: int) -> bytes:
        out = bytearray(value)
        if len(out) % 4:
            return value
        for index in range(0, len(out), 4):
            word = struct.unpack_from(">I", out, index)[0]
            absolute = value_off + index
            if absolute in local_positions:
                if word not in mapping:
                    raise FdtError(
                        "LOCAL_FIXUP_UNRESOLVED",
                        f"local fixup at {absolute} references phandle "
                        f"{word:#x} that the overlay does not define",
                        absolute, {"phandle": word})
                struct.pack_into(">I", out, index, mapping[word])
                report.local_fixups_applied += 1
            elif word in mapping:
                struct.pack_into(">I", out, index, mapping[word])
        return bytes(out)

    def rewrite_subtree(node: Node) -> Node:
        copy = Node(node.name)
        for prop in node.properties:
            value = prop.value
            value_off = prop.value_off
            if prop.name not in ("phandle", "linux,phandle") and \
                    node.name not in ("__fixups__", "__local_fixups__",
                                      "__symbols__"):
                value = rewrite_value(node, prop.name, value, value_off)
            elif prop.name in ("phandle", "linux,phandle") and \
                    len(value) == 4:
                word = struct.unpack(">I", value)[0]
                if word in mapping:
                    value = struct.pack(">I", mapping[word])
            copy.properties.append(Property(prop.name, bytes(value),
                                            prop.offset, prop.name_off,
                                            value_off))
        for child in node.children:
            copy.children.append(rewrite_subtree(child))
        return copy

    # ---- merge fragments ---------------------------------------------
    path_map: Dict[str, str] = {"/": "/"}

    def merge_into(src: Node, dst: Node, src_path: str, dst_path: str) -> None:
        path_map[src_path] = dst_path
        for prop in src.properties:
            if prop.name in METADATA_NAMES:
                continue
            existing = dst.get_property(prop.name)
            if existing is not None:
                existing.value = bytes(prop.value)
                report.properties_overwritten += 1
            else:
                dst.set_property(prop.name, prop.value, prop.offset)
                report.properties_set += 1
                _count_new_node(dst)
        for child in src.children:
            if child.name in METADATA_NAMES:
                continue
            src_child_path = path_join(src_path, child.name)
            dst_child_path = path_join(dst_path, child.name)
            existing = dst.child(child.name)
            if existing is not None:
                report.nodes_updated += 1
                merge_into(child, existing, src_child_path, dst_child_path)
            else:
                created = Node(child.name)
                dst.children.append(created)
                report.nodes_created += 1
                merge_into(child, created, src_child_path, dst_child_path)

    def _count_new_node(_dst: Node) -> None:
        return

    # Resolve each fragment's target once, in order.  A fragment may target a
    # node created by an earlier fragment, so resolution happens while
    # merging rather than up-front against the untouched base.
    seen_targets: Dict[str, Node] = {}
    fragment_targets: List[Tuple[Node, str, str]] = []
    for child in overlay.root.children:
        if child.name in TOP_METADATA:
            continue
        info = _fragment_target(overlay, child, base_symbols)
        if info is None:  # pragma: no cover - validated earlier
            continue
        target_desc, target_base_path = info
        # Numeric phandle targets that reference an overlay-created node need
        # the already-merged result; resolve those again against it.
        if target_desc.startswith("<"):
            word = int(target_desc[1:-1], 16)
            mapping_word = mapping.get(word, word)
            node = _find_by_phandle(result.root, mapping_word)
            if node is None:
                raise FdtError(
                    "OVERLAY_TARGET_MISSING",
                    f"fragment {child.name!r} target phandle {word:#x} does "
                    f"not exist in the merged tree",
                    (child.get_property("target").offset
                     if child.get_property("target") else None),
                    {"fragment": child.name, "phandle": word})
            target_path = _path_of(result.root, node)
            fragment_targets.append((child, target_desc, target_path))
        else:
            fragment_targets.append((child, target_desc, target_base_path))

    for child, target_desc, target_base_path in fragment_targets:
        target_node = result.root.find(target_base_path)
        if target_node is None:
            prop = child.get_property("target-path") or \
                child.get_property("target")
            raise FdtError(
                "OVERLAY_TARGET_MISSING",
                f"fragment {child.name!r} target {target_desc!r} does not "
                f"exist in the base tree", prop.offset if prop else None,
                {"fragment": child.name, "target": target_desc})
        overlay_sub = child.child("__overlay__")
        if overlay_sub is None:  # pragma: no cover - validated earlier
            continue
        rewritten = rewrite_subtree(overlay_sub)
        merge_into(rewritten, target_node,
                   "/" + child.name + "/__overlay__", target_base_path)
        path_map["/" + child.name] = target_base_path
        seen_targets[child.name] = target_node
        report.fragments_applied += 1

    # ---- apply external fixups ---------------------------------------
    for label, pos, _prop in external:
        owner = _position_to_node(overlay, pos)
        if owner is None:  # pragma: no cover - checked above
            continue
        owner_path = _path_in(overlay, owner)
        # Positions may name a fragment's target cell, not a merged subtree.
        owner_prop = None
        for prop in owner.properties:
            if prop.value_off <= pos < prop.value_off + len(prop.value):
                owner_prop = prop
                break
        if owner_prop is None:  # pragma: no cover
            raise FdtError("FIXUP_POSITION_INVALID",
                           f"fixup position {pos} not inside a property", pos)
        if owner_path == "/" + (owner_path or "").strip("/") and False:
            pass
        target_base_path = base_symbols.get(label)
        if target_base_path is None:
            raise FdtError(
                "FIXUP_SYMBOL_MISSING",
                f"external fixup references label {label!r}, which is not "
                f"defined by the base __symbols__ table", pos,
                {"label": label, "position": pos})
        target_node = result.root.find(target_base_path)
        if target_node is None:
            raise FdtError(
                "FIXUP_TARGET_MISSING",
                f"external fixup label {label!r} resolves to missing base "
                f"path {target_base_path!r}", pos,
                {"label": label, "target_path": target_base_path})
        phandle_prop = target_node.get_property("phandle") or \
            target_node.get_property("linux,phandle")
        if phandle_prop is None or len(phandle_prop.value) != 4:
            raise FdtError(
                "FIXUP_TARGET_NO_PHANDLE",
                f"external fixup label {label!r} target {target_base_path!r} "
                f"has no phandle", pos,
                {"label": label, "target_path": target_base_path})
        phandle_value = struct.unpack(">I", phandle_prop.value)[0]

        # A fixup pointing at a fragment's own ``target`` cell is pure
        # overlay bookkeeping: the fragment node is not part of the result,
        # so validating that the symbol and its target exist is sufficient.
        if owner_path in {"/" + frag.name for frag in overlay.root.children}:
            report.external_fixups_applied += 1
            continue

        # Otherwise locate the host node of the merged cell.
        merged_path = path_map.get(owner_path) if owner_path else None
        if merged_path is None:
            raise FdtError(
                "FIXUP_POSITION_INVALID",
                f"external fixup for {label!r} at position {pos} points at "
                f"a node that is not merged into the result", pos,
                {"label": label, "position": pos})
        host_node = result.root.find(merged_path)
        if host_node is None:  # pragma: no cover
            raise FdtError("FIXUP_TARGET_MISSING",
                           f"merged node {merged_path!r} not found", pos)
        merged_prop = host_node.get_property(owner_prop.name)
        if merged_prop is None or len(merged_prop.value) != \
                len(owner_prop.value):
            raise FdtError(
                "FIXUP_TARGET_MISSING",
                f"merged property {owner_prop.name!r} for fixup {label!r} "
                f"not found at {merged_path!r}", pos, {"label": label})
        value = bytearray(merged_prop.value)
        struct.pack_into(">I", value, pos - owner_prop.value_off, phandle_value)
        merged_prop.value = bytes(value)
        report.external_fixups_applied += 1

    # ---- memory reservations -----------------------------------------
    existing = {(a, s) for a, s in result.reserve}
    for addr, length in overlay.reserve:
        if addr == 0 and length == 0:
            continue
        if (addr, length) not in existing:
            result.reserve.append((addr, length))
            existing.add((addr, length))
            report.reserve_added += 1

    # ---- symbols ------------------------------------------------------
    overlay_symbols = overlay.symbols if overlay.symbols else \
        overlay.symbols_map()
    if overlay_symbols:
        symbols_node = result.root.child("__symbols__")
        if symbols_node is None:
            symbols_node = Node("__symbols__")
            result.root.children.append(symbols_node)
        for label, overlay_path in overlay_symbols.items():
            merged = path_map.get(overlay_path)
            if merged is None:
                raise FdtError(
                    "SYMBOL_TARGET_MISSING",
                    f"overlay symbol {label!r} points at {overlay_path!r}, "
                    f"which is not merged into the result", None,
                    {"symbol": label, "path": overlay_path})
            symbols_node.set_property(label,
                                      merged.encode("utf-8") + b"\x00")
            report.symbols_added += 1

    # ---- strip overlay metadata --------------------------------------
    if not keep_metadata:
        count = _strip_metadata(result.root)
        # The overlay root itself is not part of the result; if a fragment
        # targeted the root, its __overlay__ node was already merged above.
        remote = _remote_overlay_meta(result.root)
        if remote:
            raise FdtError("OVERLAY_METADATA_LEAK",
                           "merged result still contains overlay metadata: "
                           + ", ".join(remote[:5]), None,
                           {"nodes": remote[:20]})
        report.metadata_stripped = count

    result.symbols = result.symbols_map()
    blob = build(result, preferred_strings=result.string_table, limits=limits)
    result.raw = blob
    result.source_size = len(blob)
    return result, report


def _strip_metadata(root: Node) -> int:
    removed = 0
    for _path, node in root.walk():
        keep = []
        for child in node.children:
            if child.name in ("__fixups__", "__local_fixups__",
                              "__overlay__"):
                removed += 1
                continue
            keep.append(child)
        node.children = keep
    return removed


def _remote_overlay_meta(root: Node) -> List[str]:
    found = []
    for path, node in root.walk():
        for name in ("__fixups__", "__local_fixups__", "__overlay__"):
            if node.child(name) is not None:
                found.append(path_join(path, name))
    return found


# ------------------------------------------------------------ convenience
def require_dtb_base(package_id: str) -> None:
    kind = kind_of(package_id)
    if kind != "dtb":
        raise FdtError(
            "BASE_NOT_DTB",
            f"base {package_id!r} is not a .dtb image"
            + (f" (got {kind})" if kind else ""),
            None, {"package_id": package_id, "kind": kind or "unknown"})


def apply_overlay_bytes(base_blob: bytes, overlay_blob: bytes,
                        *, limits: Optional[FdtLimits] = None
                        ) -> Tuple[DeviceTree, MergeReport, bytes]:
    limits = limits or FdtLimits()
    base = parse(base_blob, limits=limits)
    overlay = parse(overlay_blob, limits=limits)
    merged, report = apply_overlay(base, overlay, limits=limits)
    return merged, report, merged.raw
