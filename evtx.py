"""evtx.py - read Windows event log files (.evtx) with the standard library only.

The format, from the outside in:

    file header   4096 bytes, starts with "ElfFile\\0", holds the chunk count
    chunk        64 KiB, starts with "ElfChnk\\0", holds a string table, a
                  template table and a run of records
    record        "**\\0\\0", size, record number, FILETIME, then binary XML
    binary XML    a token stream; templates are defined once per chunk and
                  re-used by later records with a substitution array

Everything here is read-only: the file is opened "rb" and never written.
"""

import struct
from datetime import datetime, timedelta

MAGIC_FILE = b"ElfFile\x00"
MAGIC_CHUNK = b"ElfChnk\x00"
MAGIC_RECORD = b"\x2a\x2a\x00\x00"

HEADER_SIZE = 4096
CHUNK_SIZE = 65536

# binxml tokens
T_EOF = 0x00
T_OPEN_START = 0x01
T_CLOSE_START = 0x02
T_CLOSE_EMPTY = 0x03
T_END = 0x04
T_VALUE = 0x05
T_ATTRIBUTE = 0x06
T_CDATA = 0x07
T_CHARREF = 0x08
T_ENTITYREF = 0x09
T_PI = 0x0A
T_PI_TARGET = 0x0A
T_PI_DATA = 0x0B
T_TEMPLATE_INSTANCE = 0x0C
T_NORMAL_SUB = 0x0D
T_OPTIONAL_SUB = 0x0E
T_FRAGMENT_HEADER = 0x0F

# value types
V_NULL = 0x00
V_STRING = 0x01
V_ANSI = 0x02
V_INT8 = 0x03
V_UINT8 = 0x04
V_INT16 = 0x05
V_UINT16 = 0x06
V_INT32 = 0x07
V_UINT32 = 0x08
V_INT64 = 0x09
V_UINT64 = 0x0A
V_REAL32 = 0x0B
V_REAL64 = 0x0C
V_BOOL = 0x0D
V_BINARY = 0x0E
V_GUID = 0x0F
V_SIZET = 0x10
V_FILETIME = 0x11
V_SYSTIME = 0x12
V_SID = 0x13
V_HEX32 = 0x14
V_HEX64 = 0x15
V_BINXML = 0x21
V_EVTXML = 0x23
ARRAY_FLAG = 0x80


def filetime_to_dt(value):
    """Windows FILETIME (100 ns ticks since 1601) to a UTC datetime."""
    if not value:
        return None
    try:
        return datetime(1601, 1, 1) + timedelta(microseconds=value // 10)
    except OverflowError:
        return None


class Element:
    __slots__ = ("name", "attrs", "children", "text")

    def __init__(self, name):
        self.name = name
        self.attrs = {}
        self.children = []
        self.text = None

    def child(self, name):
        for c in self.children:
            if c.name == name:
                return c
        return None

    def find(self, path):
        """Find a descendant by a 'a/b/c' path, ignoring namespaces."""
        node = self
        for part in path.split("/"):
            part = part.split(":")[-1]
            nxt = None
            for c in node.children:
                if c.name.split(":")[-1] == part:
                    nxt = c
                    break
            if nxt is None:
                return None
            node = nxt
        return node

    def value(self, path):
        node = self.find(path)
        if node is None:
            return None
        if node.text is not None:
            return node.text
        return node.attrs.get("Value")


class Chunk:
    def __init__(self, data, offset):
        self.data = data
        self.offset = offset
        self.strings = []
        self.string_map = {}
        self.templates = {}
        self.records = []
        self._parse_header()

    def _parse_header(self):
        d = self.data
        if d[0:8] != MAGIC_CHUNK:
            raise ValueError("bad chunk magic at %#x" % self.offset)
        (self.first_record_number, self.last_record_number,
         self.first_record_id, self.last_record_id) = struct.unpack_from("<QQQQ", d, 8)
        self.header_size, self.last_record_offset, self.free_space_offset = struct.unpack_from("<III", d, 40)
        self.event_records_checksum, self.strings_checksum, self.templates_checksum = struct.unpack_from("<III", d, 52)
        # 64 string offsets, then 32 template offsets
        self.string_offsets = struct.unpack_from("<64I", d, 64)
        self.template_offsets = struct.unpack_from("<32I", d, 384)
        base = 512
        for off in self.string_offsets:
            if off == 0:
                continue
            text = self._read_string(off)
            self.strings.append(text)
            self.string_map[off] = text
        self.template_table = [base + off for off in self.template_offsets if off]

    def _read_string(self, pos):
        """A name is a NameStringNode: next offset (u32), hash (u16),
        character count (u16), then that many UTF-16 characters."""
        if pos + 8 > len(self.data):
            return ""
        count = struct.unpack_from("<H", self.data, pos + 6)[0]
        raw = self.data[pos + 8:pos + 8 + 2 * count]
        return raw.decode("utf-16-le", "replace")

    def string_node_length(self, pos):
        count = struct.unpack_from("<H", self.data, pos + 6)[0]
        return 8 + 2 * count

    def string_at(self, offset):
        if offset in self.string_map:
            return self.string_map[offset]
        text = self._read_string(offset)
        self.string_map[offset] = text
        return text

    def set_string(self, offset, text):
        self.string_map[offset] = text

    def parse(self):
        # records start after the 512-byte chunk header (string and template
        # tables live in it); free_space_offset is where the record run ends
        pos = 512
        limit = 512 + self.free_space_offset
        while pos + 24 <= min(len(self.data), limit):
            if self.data[pos:pos + 4] != MAGIC_RECORD:
                break
            size = struct.unpack_from("<I", self.data, pos + 4)[0]
            if size < 24 or pos + size > len(self.data):
                break
            rec = Record(self.data[pos:pos + size], self, pos)
            self.records.append(rec)
            pos += size
        return self.records

    def _last_record_size(self):
        if self.last_record_offset == 0:
            return 0
        return struct.unpack_from("<I", self.data, 512 + self.last_record_offset + 4)[0]


class Record:
    __slots__ = ("number", "record_id", "timestamp", "xml", "raw_size", "chunk")

    def __init__(self, data, chunk, chunk_offset=0):
        self.chunk = chunk
        self.raw_size = len(data)
        self.number, self.record_id, ftime = struct.unpack_from("<IQQ", data, 4)
        self.timestamp = filetime_to_dt(ftime)
        parser = BinXml(data, 24, chunk, chunk_offset)
        try:
            self.xml = parser.parse()
        except Exception:
            self.xml = None

    # ---- fields people actually ask for -------------------------------------
    @property
    def system(self):
        if not self.xml:
            return None
        return self.xml.find("System")

    def get(self, path, default=None):
        if not self.xml:
            return default
        value = self.xml.value(path)
        return default if value is None else value

    @property
    def event_id(self):
        return self.get("System/EventID")

    @property
    def channel(self):
        return self.get("System/Channel")

    @property
    def provider(self):
        node = self.xml.find("System/Provider") if self.xml else None
        return node.attrs.get("Name") if node else None

    @property
    def level(self):
        return self.get("System/Level")

    @property
    def computer(self):
        return self.get("System/Computer")


class BinXml:
    """Reads the binary XML of one record, including its templates.

    A record's binary XML is: a template instance (which either defines the
    template inline or points back to one already defined in the chunk), then
    a run of substitution values, then nothing. The template body is walked as
    a token stream; each substitution token names an index into the value run.

    Value run layout (this is the part that is easy to get wrong):
        dword   count
        count * { word size, byte type, byte pad }
        values, each `size` bytes, in the order of the descriptors
    """

    def __init__(self, data, start, chunk, chunk_offset=0):
        self.data = data
        self.pos = start
        self.chunk = chunk
        self.chunk_offset = chunk_offset     # where this buffer starts in the chunk
        self.values = []                     # substitution values, by index

    # ---- primitives ---------------------------------------------------------
    def byte(self):
        v = self.data[self.pos]; self.pos += 1; return v

    def u16(self):
        v = struct.unpack_from("<H", self.data, self.pos)[0]; self.pos += 2; return v

    def u32(self):
        v = struct.unpack_from("<I", self.data, self.pos)[0]; self.pos += 4; return v

    def u64(self):
        v = struct.unpack_from("<Q", self.data, self.pos)[0]; self.pos += 8; return v

    def pos_in_chunk(self):
        return self.chunk_offset + self.pos

    # ---- values -------------------------------------------------------------
    def decode(self, vtype, raw, chunk_off=None):
        """Turn the bytes of one value into a Python value.

        chunk_off is where these bytes sit in the chunk; a nested binary XML
        value needs it, because its names and its template offsets are
        chunk-relative even though the bytes come from a value run.
        """
        base = vtype & 0x7F
        if base == V_NULL:
            return None
        if vtype & ARRAY_FLAG:
            return self.decode_array(base, raw)
        if base == V_STRING:
            return raw.decode("utf-16-le", "replace").rstrip("\x00")
        if base == V_ANSI:
            return raw.decode("utf-8", "replace").rstrip("\x00")
        if base == V_BINARY:
            return raw
        if base == V_UINT8:
            return raw[0] if raw else None
        if base == V_INT8:
            return struct.unpack("<b", raw[:1])[0] if raw else None
        if base == V_UINT16:
            return struct.unpack("<H", raw[:2])[0]
        if base == V_INT16:
            return struct.unpack("<h", raw[:2])[0]
        if base in (V_UINT32, V_HEX32):
            return struct.unpack("<I", raw[:4])[0]
        if base == V_INT32:
            return struct.unpack("<i", raw[:4])[0]
        if base in (V_UINT64, V_HEX64):
            return struct.unpack("<Q", raw[:8])[0]
        if base == V_INT64:
            return struct.unpack("<q", raw[:8])[0]
        if base == V_BOOL:
            return bool(struct.unpack("<I", raw[:4])[0]) if len(raw) >= 4 else None
        if base == V_REAL32:
            return struct.unpack("<f", raw[:4])[0]
        if base == V_REAL64:
            return struct.unpack("<d", raw[:8])[0]
        if base == V_FILETIME:
            return filetime_to_dt(struct.unpack("<Q", raw[:8])[0])
        if base == V_SYSTIME:
            y, mo, _dow, d, h, mi, s, ms = struct.unpack("<8H", raw[:16])
            try:
                return datetime(y, mo, d, h, mi, s, ms * 1000)
            except ValueError:
                return None
        if base == V_SIZET:
            return struct.unpack("<Q", raw[:8])[0] if len(raw) >= 8 else struct.unpack("<I", raw[:4])[0]
        if base == V_GUID:
            return guid_text(raw)
        if base == V_SID:
            return sid_text(raw)
        if base == V_BINXML:
            sub = BinXml(raw, 0, self.chunk, chunk_off or 0)
            try:
                return sub.parse()
            except Exception:
                return None
        return raw

    def decode_array(self, base, raw):
        """An array value: strings split on NUL, everything else is fixed width."""
        if base in (V_STRING, V_ANSI):
            enc = "utf-16-le" if base == V_STRING else "utf-8"
            text = raw.decode(enc, "replace")
            return [x for x in text.split("\x00") if x]
        width = TYPE_WIDTH.get(base)
        if not width:
            return [raw]
        return [self.decode(base, raw[i:i + width]) for i in range(0, len(raw) - width + 1, width)]

    # ---- names --------------------------------------------------------------
    def name_at(self, offset):
        """Element names are in the chunk string table, or inline at first use."""
        idx = offset - self.chunk_offset
        if 0 <= idx < len(self.data) - 8 and offset >= self.pos_in_chunk():
            # first use: the name node sits ahead in this buffer
            count = struct.unpack_from("<H", self.data, idx + 6)[0]
            raw = self.data[idx + 8:idx + 8 + 2 * count]
            text = raw.decode("utf-16-le", "replace")
            end = idx + 8 + 2 * count
            if self.data[end:end + 2] == b"\x00\x00":
                end += 2                 # inline names carry a null terminator
            self.pos = max(self.pos, end)
            self.chunk.set_string(offset, text)
            return text
        return self.chunk.string_at(offset)

    # ---- structure ----------------------------------------------------------
    def parse(self):
        root = None
        while self.pos < len(self.data):
            token = self.byte()
            op = token & 0x0F
            if op == T_EOF:
                break
            if op == T_FRAGMENT_HEADER:
                self.byte(); self.byte(); self.byte()
                continue
            if op == T_TEMPLATE_INSTANCE:
                node = self.template_instance()
                if root is None:
                    root = node
                continue
            if op == T_OPEN_START:
                node = self.open_element(token >> 4)
                if root is None:
                    root = node
                continue
            break
        return root

    def open_element(self, flags=0):
        self.u16()                      # dependency id
        self.u32()                      # data size
        name = self.name_at(self.u32())
        if flags & 0x04:
            self.pos += 4               # extra size field on big elements
        el = Element(name)
        while True:
            if self.pos >= len(self.data):
                return el
            token = self.byte()
            op = token & 0x0F
            if op == T_ATTRIBUTE:
                aname = self.name_at(self.u32())
                vtoken = self.byte()
                vop = vtoken & 0x0F
                if vop == T_VALUE:
                    el.attrs[aname] = self.read_value_token()
                elif vop in (T_NORMAL_SUB, T_OPTIONAL_SUB):
                    el.attrs[aname] = self.take_substitution(vop)
                else:
                    el.attrs[aname] = None
            elif op == T_CLOSE_START:
                self.content(el)
                return el
            elif op == T_CLOSE_EMPTY:
                return el
            else:
                self.pos -= 1
                return el

    def content(self, parent):
        while True:
            if self.pos >= len(self.data):
                return
            token = self.byte()
            op = token & 0x0F
            if op in (T_END, T_EOF):
                return
            if op == T_OPEN_START:
                parent.children.append(self.open_element(token >> 4))
            elif op == T_VALUE:
                text = self.read_value_token()
                if text is not None:
                    parent.text = text if parent.text is None else parent.text
            elif op in (T_NORMAL_SUB, T_OPTIONAL_SUB):
                value = self.take_substitution(op)
                if isinstance(value, Element):
                    parent.children.append(value)
                elif value is not None:
                    parent.text = value
            elif op == T_CDATA:
                n = self.u16()
                text = self.data[self.pos:self.pos + 2 * n].decode("utf-16-le", "replace")
                self.pos += 2 * n
                if parent.text is None:
                    parent.text = text
            elif op == T_PI:
                n = self.u16()
                self.pos += 2 * n
            else:
                return

    def read_value_token(self):
        """A literal value token: type(byte) then the value in its own framing.

        The token carries no size field of its own: a string is word-prefixed by
        its character count, a binary blob by its byte count, and the fixed-size
        types carry no prefix at all.
        """
        vtype = self.byte()
        base = vtype & 0x7F
        if base in (V_STRING, V_ANSI):
            n = self.u16()
            width = 2 if base == V_STRING else 1
            raw = self.data[self.pos:self.pos + width * n]
            self.pos += width * n
        elif base == V_BINARY:
            n = self.u16()
            raw = self.data[self.pos:self.pos + n]
            self.pos += n
        elif vtype & ARRAY_FLAG and base in (V_STRING, V_ANSI):
            n = self.u16()
            width = 2 if base == V_STRING else 1
            raw = self.data[self.pos:self.pos + width * n]
            self.pos += width * n
        else:
            n = TYPE_WIDTH.get(base, 0)
            raw = self.data[self.pos:self.pos + n]
            self.pos += n
        return self.decode(vtype, raw)

    def take_substitution(self, op):
        index = self.u16()
        self.byte()                     # declared type, kept in the descriptor table
        if 0 <= index < len(self.values):
            return self.values[index]
        return None

    # ---- the template instance and its value run ----------------------------
    def template_instance(self):
        node_start = self.pos
        self.byte()                     # unknown
        self.u32()                      # template id (first dword of the guid)
        template_offset = self.u32()
        node_in_chunk = self.chunk_offset + node_start

        if template_offset > node_in_chunk:
            # defined here, first use: template node follows the instance header
            tidx = template_offset - self.chunk_offset
            data_length = struct.unpack_from("<I", self.data, tidx + 20)[0]
            body_start = tidx + 24
            body = BinXml(self.data, body_start, self.chunk, self.chunk_offset)
            values_pos = body_start + data_length
        else:
            # defined earlier in this chunk: body lives in the chunk buffer
            data_length = struct.unpack_from("<I", self.chunk.data, template_offset + 20)[0]
            body = BinXml(self.chunk.data, template_offset + 24, self.chunk, 0)
            values_pos = self.pos

        self.values = self.read_value_run(values_pos)
        body.values = self.values
        root = body.parse()
        return root

    def read_value_run(self, pos):
        """count, then count descriptors (size, type, pad), then the values."""
        if pos + 4 > len(self.data):
            return []
        count = struct.unpack_from("<I", self.data, pos)[0]
        if count > 0x1000:
            return []
        desc = pos + 4
        data_pos = desc + 4 * count
        values = []
        for i in range(count):
            size = struct.unpack_from("<H", self.data, desc + 4 * i)[0]
            vtype = self.data[desc + 4 * i + 2]
            raw = self.data[data_pos:data_pos + size]
            values.append(self.decode(vtype, raw, self.chunk_offset + data_pos))
            data_pos += size
        return values


def guid_text(raw):
    if len(raw) < 16:
        return raw.hex()
    a, b, c = struct.unpack_from("<IHH", raw, 0)
    return "{%08x-%04x-%04x-%s-%s}" % (a, b, c, raw[8:10].hex(), raw[10:16].hex())


def sid_text(raw):
    if len(raw) < 8:
        return raw.hex()
    revision = raw[0]
    count = raw[1]
    authority = int.from_bytes(raw[2:8], "big")
    subs = [struct.unpack_from("<I", raw, 8 + 4 * i)[0] for i in range(count)
            if 8 + 4 * i + 4 <= len(raw)]
    return "S-%d-%d%s" % (revision, authority, "".join("-%d" % s for s in subs))


class EvtxFile:
    def __init__(self, path):
        self.path = path
        with open(path, "rb") as fh:
            self.data = fh.read()
        if self.data[:8] != MAGIC_FILE:
            raise ValueError("not an .evtx file: %s" % path)
        (self.first_chunk, self.last_chunk, self.next_record_id) = struct.unpack_from("<QQQ", self.data, 8)
        self.header_size, self.minor, self.major = struct.unpack_from("<HHH", self.data, 32)
        self.chunk_count = struct.unpack_from("<H", self.data, 42)[0]
        self.chunks = []

    def records(self):
        pos = HEADER_SIZE
        while pos + CHUNK_SIZE <= len(self.data):
            block = self.data[pos:pos + CHUNK_SIZE]
            if block[:8] != MAGIC_CHUNK:
                break
            chunk = Chunk(block, pos)
            self.chunks.append(chunk)
            for rec in chunk.parse():
                yield rec
            pos += CHUNK_SIZE
