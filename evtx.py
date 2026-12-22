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

    A record is a run of values (size, type, data) followed by one template
    instance. The template body lives in the chunk; when it reaches a
    substitution token it takes the next value from the record's value run.
    """

    def __init__(self, data, start, chunk, chunk_offset=0):
        self.data = data
        self.pos = start
        self.chunk = chunk
        self.chunk_offset = chunk_offset     # where this buffer starts in the chunk
        self.value_stream = None             # where substitution values come from
        self.values = []                     # the record's substitution values, in order
        self.limit = None                    # don't read values past the record end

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
    def decode(self, vtype, raw):
        """Turn the bytes of one value into a Python value."""
        if vtype == V_NULL:
            return None
        if vtype == V_STRING:
            return raw.decode("utf-16-le", "replace").rstrip("\x00")
        if vtype == V_ANSI:
            return raw.decode("utf-8", "replace").rstrip("\x00")
        if vtype == V_BINARY:
            return raw
        if vtype == V_UINT8:
            return raw[0] if raw else None
        if vtype == V_INT8:
            return struct.unpack("<b", raw[:1])[0] if raw else None
        if vtype == V_UINT16:
            return struct.unpack("<H", raw[:2])[0]
        if vtype == V_INT16:
            return struct.unpack("<h", raw[:2])[0]
        if vtype in (V_UINT32, V_HEX32):
            return struct.unpack("<I", raw[:4])[0]
        if vtype == V_INT32:
            return struct.unpack("<i", raw[:4])[0]
        if vtype in (V_UINT64, V_HEX64):
            return struct.unpack("<Q", raw[:8])[0]
        if vtype == V_INT64:
            return struct.unpack("<q", raw[:8])[0]
        if vtype == V_BOOL:
            return bool(struct.unpack("<I", raw[:4])[0]) if len(raw) >= 4 else None
        if vtype == V_REAL32:
            return struct.unpack("<f", raw[:4])[0]
        if vtype == V_REAL64:
            return struct.unpack("<d", raw[:8])[0]
        if vtype == V_FILETIME:
            return filetime_to_dt(struct.unpack("<Q", raw[:8])[0])
        if vtype in (V_SIZET,):
            return struct.unpack("<Q", raw[:8])[0] if len(raw) >= 8 else struct.unpack("<I", raw[:4])[0]
        if vtype == V_GUID:
            return "%s-%s-%s-%s-%s" % (raw[0:4].hex(), raw[4:6].hex(), raw[6:8].hex(),
                                       raw[8:10].hex(), raw[10:16].hex())
        return raw

    def read_value(self, vtype, size):
        """Read one value whose byte length follows from its type and size field."""
        if vtype == V_STRING:
            nbytes = 2 * size          # a string's size is a character count
        else:
            nbytes = size
        raw = self.data[self.pos:self.pos + nbytes]
        self.pos += nbytes
        return self.decode(vtype, raw)

    def read_stream_value(self):
        """One value from the record's value run: size(u16), type(u8), data."""
        size = self.u16()
        vtype = self.byte()
        if vtype & ARRAY_FLAG:
            base = vtype & ~ARRAY_FLAG
            if base == V_STRING:
                raw = self.data[self.pos:self.pos + 2 * size]; self.pos += 2 * size
                return [x for x in raw.decode("utf-16-le", "replace").split("\x00") if x]
            return self.read_value(base, size)
        return self.read_value(vtype, size)

    def read_typed_value(self):
        vtype = self.byte()
        if vtype & ARRAY_FLAG:
            count = self.u16()
            items = []
            for _ in range(count):
                size = self.u16()
                t = self.byte()
                items.append(self.read_value(t & ~ARRAY_FLAG, size))
            return items
        size = self.u16()
        return self.read_value(vtype, size)

    def value_at(self, index):
        """The record keeps its substitution values in one ordered run."""
        while len(self.values) <= index:
            if self.limit is not None and self.pos >= self.limit:
                return None
            self.values.append(self.read_stream_value())
        return self.values[index]

    def read_typed_value(self):
        vtype = self.byte()
        if vtype & ARRAY_FLAG:
            count = self.u16()
            items = []
            for _ in range(count):
                size = self.u16()
                t = self.byte()
                items.append(self.read_value(t & ~ARRAY_FLAG, size))
            return items
        size = self.u16()
        return self.read_value(vtype, size)

    # ---- names --------------------------------------------------------------
    def name_at(self, offset):
        """Element names are in the chunk string table, or inline at first use."""
        idx = offset - self.chunk_offset
        if 0 <= idx < len(self.data) - 8 and offset >= self.pos_in_chunk():
            # first use: the name node sits ahead in this buffer (maybe padded)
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
            elif op == T_OPEN_START:
                node = self.open_element(token >> 4)
                if root is None:
                    root = node
            else:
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
            token = self.byte()
            op = token & 0x0F
            if op == T_ATTRIBUTE:
                aname = self.name_at(self.u32())
                vtoken = self.byte()
                vop = vtoken & 0x0F
                if vop == T_VALUE:
                    el.attrs[aname] = self.read_typed_value()
                elif vop in (T_NORMAL_SUB, T_OPTIONAL_SUB):
                    el.attrs[aname] = self.take_substitution()
                else:
                    el.attrs[aname] = None
            elif op == T_CLOSE_START:
                self.content(el)
                break
            elif op == T_CLOSE_EMPTY:
                break
            else:
                self.pos -= 1
                break
        return el

    def content(self, parent):
        while True:
            token = self.byte()
            op = token & 0x0F
            if op in (T_END, T_EOF):
                return
            if op == T_OPEN_START:
                parent.children.append(self.open_element(token >> 4))
            elif op == T_VALUE:
                parent.text = self.read_typed_value()
            elif op in (T_NORMAL_SUB, T_OPTIONAL_SUB):
                parent.text = self.take_substitution()
            else:
                return

    def take_substitution(self):
        """Substitution token: index(u16), type(u8). The value itself sits in the
        record's value run, which follows the template instance."""
        index = self.u16()
        self.byte()                     # declared type
        if self.value_stream is not None:
            return self.value_stream.value_at(index)
        return None

    def template_instance(self):
        self.byte()                     # unknown
        template_id = self.u32()
        template_offset = self.u32()
        idx = template_offset - self.chunk_offset
        resident = (0 <= idx < len(self.data) - 24 and template_offset >= self.pos_in_chunk())
        if resident:
            # the template is defined here for the first time
            self.pos = idx
            self.u32()                  # next template offset
            self.u32()                  # template id again
            self.pos += 12              # rest of the guid
            data_length = self.u32()    # at node + 20
            body_start = idx + 24
            self.pos = body_start + data_length + 4   # value count, then the values
            body = BinXml(self.data, body_start, self.chunk, self.chunk_offset)
            body.value_stream = self
            self.limit = len(self.data) - 4
            return body.parse()
        # a template defined earlier in the chunk: its values follow this header
        self.pos += 4                             # value count, then the values
        body = BinXml(self.chunk.data, template_offset, self.chunk, 0)
        body.value_stream = self
        self.limit = len(self.data) - 4
        return body.parse()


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
