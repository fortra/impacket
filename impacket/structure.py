# Impacket - Collection of Python classes for working with network protocols.
#
# Copyright Fortra, LLC and its affiliated companies 
#
# All rights reserved.
#
# This software is provided under a slightly modified version
# of the Apache Software License. See the accompanying LICENSE file
# for more information.
#

import ast
import re
from struct import Struct, pack, unpack, calcsize

import six
from six import b
from binascii import hexlify

_six_b = b


# Bounded module-level caches for parsed format specifiers, precompiled
# struct.Struct objects, compiled expressions, and per-class field lookup maps.
_MAX_CACHE_SIZE = 4096
_STRUCT_CACHE = {}
_PACK_FMT_CACHE = {}
_UNPACK_FMT_CACHE = {}
_EXPR_CACHE = {}
_META_CACHE = {}

_W_LEN_STRUCT = Struct('<L')
_IMMUTABLE_TYPES = (int, float, bytes, str, bool, type(None))
# Base format kinds for which pack(base, None) unconditionally raises.
_NONE_REJECTING_KINDS = frozenset(('struct', 's', ':', 'z', 'u', 'w'))


def _is_immutable(val):
    """Return True if val is recursively immutable and safe to share."""
    if type(val) in _IMMUTABLE_TYPES:
        return True
    if type(val) is tuple:
        return all(_is_immutable(item) for item in val)
    return False


def _get_struct(fmt):
    """Return a cached struct.Struct instance for fmt."""
    s = _STRUCT_CACHE.get(fmt)
    if s is None:
        s = Struct(fmt)
        if len(_STRUCT_CACHE) < _MAX_CACHE_SIZE:
            _STRUCT_CACHE[fmt] = s
    return s


def _compile_expr(expr):
    """Return a cached compiled code object for an eval expression string."""
    code = _EXPR_CACHE.get(expr)
    if code is None:
        try:
            code = compile(expr, '<structure>', 'eval')
        except Exception:
            return expr
        if len(_EXPR_CACHE) < _MAX_CACHE_SIZE:
            _EXPR_CACHE[expr] = code
    return code


def _get_structure_meta(commonHdr, structure):
    """Return cached (all_fields, addr_map, len_map, fmt_map) for hashable tuple
    definitions, or None to fall back to linear scan for mutable/unhashable ones.
    """
    if type(commonHdr) is not tuple or type(structure) is not tuple:
        return None
    key = (commonHdr, structure)
    try:
        meta = _META_CACHE.get(key)
    except TypeError:
        return None
    if meta is not None:
        return meta

    all_fields = commonHdr + structure
    addr_map = {}
    len_map = {}
    fmt_map = {}
    for field in all_fields:
        fname = field[0]
        fmt = field[1]
        if fname not in fmt_map:
            fmt_map[fname] = fmt
        if '&' in fmt:
            addr_map.setdefault(fmt.rsplit('&', 1)[1], fname)
        if '-' in fmt:
            len_map.setdefault(fmt.rsplit('-', 1)[1], fname)

    meta = (all_fields, addr_map, len_map, fmt_map)
    if len(_META_CACHE) < _MAX_CACHE_SIZE:
        _META_CACHE[key] = meta
    return meta


def _parse_fmt_pack(fmt):
    """Parse and cache a Structure format string for pack()."""
    parsed = _PACK_FMT_CACHE.get(fmt)
    if parsed is not None:
        return parsed

    c0 = fmt[:1]
    if c0 == '_':
        res = ('_',)
    elif c0 == "'" or c0 == '"':
        res = ('quote', fmt[1:])
    elif '=' in fmt:
        two = fmt.split('=')
        base, expr = two[0], two[1]
        base_rejects_none = _parse_fmt_pack(base)[0] in _NONE_REJECTING_KINDS
        try:
            val = ast.literal_eval(expr)
            if _is_immutable(val):
                res = ('=', base, True, val, base_rejects_none)
            else:
                res = ('=', base, False, _compile_expr(expr), base_rejects_none)
        except Exception:
            res = ('=', base, False, _compile_expr(expr), base_rejects_none)
    elif '&' in fmt and fmt.count('&') == 1:
        base, target = fmt.split('&')
        base_rejects_none = _parse_fmt_pack(base)[0] in _NONE_REJECTING_KINDS
        res = ('&', base, target, base_rejects_none)
    elif '-' in fmt and fmt.count('-') == 1:
        base, target = fmt.split('-')
        base_rejects_none = _parse_fmt_pack(base)[0] in _NONE_REJECTING_KINDS
        res = ('-', base, target, base_rejects_none)
    elif '*' in fmt and fmt.count('*') == 1:
        c_fmt, e_fmt = fmt.split('*')
        if c_fmt.isdigit():
            res = ('*', c_fmt, e_fmt, True, int(c_fmt))
        else:
            res = ('*', c_fmt, e_fmt, False, 0)
    elif c0 == '%':
        res = ('%',)
    elif c0 == 'z':
        res = ('z',)
    elif c0 == 'u':
        res = ('u',)
    elif c0 == 'w':
        res = ('w',)
    elif c0 == ':':
        res = (':',)
    elif fmt[-1:] == 's':
        res = ('s', _get_struct(fmt))
    else:
        res = ('struct', _get_struct(fmt))

    if len(_PACK_FMT_CACHE) < _MAX_CACHE_SIZE:
        _PACK_FMT_CACHE[fmt] = res
    return res


def _parse_fmt_unpack(fmt):
    """Parse and cache a Structure format string for unpack/calcPackSize/calcUnpackSize.

    Note: unlike pack(), unpack and size helpers evaluate '&' before '='.
    """
    parsed = _UNPACK_FMT_CACHE.get(fmt)
    if parsed is not None:
        return parsed

    c0 = fmt[:1]
    if c0 == '_':
        res = ('_',)
    elif c0 == "'" or c0 == '"':
        res = ('quote', fmt[1:])
    elif '&' in fmt and fmt.count('&') == 1:
        base, target = fmt.split('&')
        res = ('&', base, target)
    elif '=' in fmt:
        two = fmt.split('=')
        res = ('=', two[0])
    elif '-' in fmt and fmt.count('-') == 1:
        base, target = fmt.split('-')
        res = ('-', base, target)
    elif '*' in fmt and fmt.count('*') == 1:
        c_fmt, e_fmt = fmt.split('*')
        if c_fmt.isdigit():
            res = ('*', c_fmt, e_fmt, True, int(c_fmt))
        else:
            res = ('*', c_fmt, e_fmt, False, 0)
    elif c0 == '%':
        res = ('%',)
    elif fmt == 'z':
        res = ('z',)
    elif fmt == 'u':
        res = ('u',)
    elif fmt == 'w':
        res = ('w',)
    elif fmt == ':':
        res = (':',)
    elif c0 == 'z':
        res = ('prefix_z',)
    elif c0 == 'u':
        res = ('prefix_u',)
    elif c0 == 'w':
        res = ('prefix_w',)
    elif c0 == ':':
        res = ('prefix_:',)
    else:
        res = ('struct', _get_struct(fmt))

    if len(_UNPACK_FMT_CACHE) < _MAX_CACHE_SIZE:
        _UNPACK_FMT_CACHE[fmt] = res
    return res


class Structure:
    """ sublcasses can define commonHdr and/or structure.
        each of them is an tuple of either two: (fieldName, format) or three: (fieldName, ':', class) fields.
        [it can't be a dictionary, because order is important]
        
        where format specifies how the data in the field will be converted to/from bytes (string)
        class is the class to use when unpacking ':' fields.

        each field can only contain one value (or an array of values for *)
           i.e. struct.pack('Hl',1,2) is valid, but format specifier 'Hl' is not (you must use 2 dfferent fields)

        format specifiers:
          specifiers from module pack can be used with the same format 
          see struct.__doc__ (pack/unpack is finally called)
            x       [padding byte]
            c       [character]
            b       [signed byte]
            B       [unsigned byte]
            h       [signed short]
            H       [unsigned short]
            l       [signed long]
            L       [unsigned long]
            i       [signed integer]
            I       [unsigned integer]
            q       [signed long long (quad)]
            Q       [unsigned long long (quad)]
            s       [string (array of chars), must be preceded with length in format specifier, padded with zeros]
            p       [pascal string (includes byte count), must be preceded with length in format specifier, padded with zeros]
            f       [float]
            d       [double]
            =       [native byte ordering, size and alignment]
            @       [native byte ordering, standard size and alignment]
            !       [network byte ordering]
            <       [little endian]
            >       [big endian]

          usual printf like specifiers can be used (if started with %) 
          [not recommended, there is no way to unpack this]

            %08x    will output an 8 bytes hex
            %s      will output a string
            %s\x00  will output a NUL terminated string
            %d%d    will output 2 decimal digits (against the very same specification of Structure)
            ...

          some additional format specifiers:
            :       just copy the bytes from the field into the output string (input may be string, other structure, or anything responding to __str__()) (for unpacking, all what's left is returned)
            z       same as :, but adds a NUL byte at the end (asciiz) (for unpacking the first NUL byte is used as terminator)  [asciiz string]
            u       same as z, but adds two NUL bytes at the end (after padding to an even size with NULs). (same for unpacking) [UTF16-le encoded bytes]
            w       DCE-RPC/NDR string (it's a macro for [  '<L=(len(field)+1)/2','"\x00\x00\x00\x00','<L=(len(field)+1)/2',':' ]
            ?-field length of field named 'field', formatted as specified with ? ('?' may be '!H' for example). The input value overrides the real length
            ?1*?2   array of elements. Each formatted as '?2', the number of elements in the array is stored as specified by '?1' (?1 is optional, or can also be a constant (number), for unpacking)
            'xxxx   literal xxxx (field's value doesn't change the output. quotes must not be closed or escaped)
            "xxxx   literal xxxx (field's value doesn't change the output. quotes must not be closed or escaped)
            _       will not pack the field. Accepts a third argument, which is an unpack code. See _Test_UnpackCode for an example
            ?=packcode  will evaluate packcode in the context of the structure, and pack the result as specified by ?. Unpacking is made plain
            ?&fieldname "Address of field fieldname".
                        For packing it will simply pack the id() of fieldname. Or use 0 if fieldname doesn't exists.
                        For unpacking, it's used to know weather fieldname has to be unpacked or not, i.e. by adding a & field you turn another field (fieldname) in an optional field.
            
    """
    # REGEX: Positive lookahead to find overlapping NUL-NUL terminators (something like \x00\x00\x00 has 1 overlap)
    NULL_NULL_TERMINATOR_REGEX = re.compile(b'(?=(\x00\x00))')

    commonHdr = ()
    structure = ()
    debug = 0
    # Encoding defaults to latin-1 which already was the de facto encoding for structures and works for most use cases.
    # Now it can be configured to another encoding if needed.
    ENCODING = 'latin-1'   # https://github.com/fortra/impacket/pull/1958

    def __init__(self, data = None, alignment = 0):
        if not hasattr(self, 'alignment'):
            self.alignment = alignment

        self.fields    = {}
        self.rawData   = data

        if data is not None:
            self.fromString(data)
        else:
            self.data = None

    def b(self, x):
        return six.ensure_binary(x, encoding=self.ENCODING)

    @classmethod
    def fromFile(self, file):
        answer = self()
        answer.fromString(file.read(len(answer)))
        return answer

    def setAlignment(self, alignment):
        self.alignment = alignment

    def setData(self, data):
        self.data = data

    def packField(self, fieldName, format = None):
        if self.debug:
            print("packField( %s | %s )" % (fieldName, format))

        if format is None:
            format = self.formatForField(fieldName)

        if fieldName in self.fields:
            ans = self.pack(format, self.fields[fieldName], field = fieldName)
        else:
            ans = self.pack(format, None, field = fieldName)

        if self.debug:
            print("\tanswer %r" % ans)

        return ans

    def getData(self):
        if self.data is not None:
            return self.data
        meta = _get_structure_meta(self.commonHdr, self.structure)
        all_fields = meta[0] if meta is not None else (self.commonHdr + self.structure)
        chunks = []
        alignment = self.alignment
        total_len = 0
        for field in all_fields:
            try:
                chunk = self.packField(field[0], field[1])
            except Exception as e:
                if field[0] in self.fields:
                    e.args += ("When packing field '%s | %s | %r' in %s" % (field[0], field[1], self[field[0]], self.__class__),)
                else:
                    e.args += ("When packing field '%s | %s' in %s" % (field[0], field[1], self.__class__),)
                raise
            chunks.append(chunk)
            if alignment:
                total_len += len(chunk)
                rem = total_len % alignment
                if rem:
                    pad = alignment - rem
                    chunks.append(b'\x00' * pad)
                    total_len += pad

        #if len(data) % self.alignment: data += ('\x00'*self.alignment)[:-(len(data) % self.alignment)]
        return b''.join(chunks)

    def fromString(self, data):
        self.rawData = data
        meta = _get_structure_meta(self.commonHdr, self.structure)
        all_fields = meta[0] if meta is not None else (self.commonHdr + self.structure)
        for field in all_fields:
            if self.debug:
                print("fromString( %s | %s | %r )" % (field[0], field[1], data))
            size = self.calcUnpackSize(field[1], data, field[0])
            if self.debug:
                print("  size = %d" % size)
            dataClassOrCode = b
            if len(field) > 2:
                dataClassOrCode = field[2]
            try:
                self[field[0]] = self.unpack(field[1], data[:size], dataClassOrCode = dataClassOrCode, field = field[0])
            except Exception as e:
                e.args += ("When unpacking field '%s | %s | %r[:%d]'" % (field[0], field[1], data, size),)
                raise

            size = self.calcPackSize(field[1], self[field[0]], field[0])
            if self.alignment and size % self.alignment:
                size += self.alignment - (size % self.alignment)
            data = data[size:]

        return self

    def __setitem__(self, key, value):
        self.fields[key] = value
        self.data = None        # force recompute

    def __getitem__(self, key):
        return self.fields[key]

    def __delitem__(self, key):
        del self.fields[key]

    def __str__(self):
        return str(hexlify(self.getData()).decode("ascii"))

    def __len__(self):
        # XXX: improve
        return len(self.getData())

    def pack(self, format, data, field = None):
        if self.debug:
            print("  pack( %s | %r | %s)" %  (format, data, field))

        if field:
            addressField = self.findAddressFieldFor(field)
            if (addressField is not None) and (data is None):
                return b''

        parsed = _parse_fmt_pack(format)
        kind = parsed[0]

        # struct like specifier (most frequent)
        if kind == 'struct':
            if data is None:
                raise Exception("Trying to pack None")
            return parsed[1].pack(data)

        # code specifier
        if kind == '=':
            base, is_const, val_or_code, base_rejects_none = parsed[1], parsed[2], parsed[3], parsed[4]
            if data is not None or not base_rejects_none or self.debug:
                try:
                    return self.pack(base, data)
                except Exception:
                    pass
            if is_const:
                return self.pack(base, val_or_code)
            fields = {'self': self}
            fields.update(self.fields)
            return self.pack(base, eval(val_or_code, {}, fields))

        # literal specifier
        if kind == ':':
            if data is None:
                raise Exception("Trying to pack None")
            if isinstance(data, Structure):
                return data.getData()
            # If we have an object that can serialize itself, go ahead
            elif hasattr(data, "getData"):
                return data.getData()
            elif isinstance(data, int):
                return bytes(data)
            elif isinstance(data, bytes) is not True:
                return bytes(self.b(data))
            else:
                return data

        # length specifier
        if kind == '-':
            base, target, base_rejects_none = parsed[1], parsed[2], parsed[3]
            if data is not None or not base_rejects_none or self.debug:
                try:
                    return self.pack(base, data)
                except Exception:
                    pass
            return self.pack(base, self.calcPackFieldSize(target))

        # string struct specifier ('...s')
        if kind == 's':
            if data is None:
                raise Exception("Trying to pack None")
            # Let's be sure we send the right type
            if isinstance(data, bytes) or isinstance(data, bytearray):
                return parsed[1].pack(data)
            else:
                return parsed[1].pack(self.b(data))

        # void specifier
        if kind == '_':
            return b''

        # quote specifier
        if kind == 'quote':
            return self.b(parsed[1])

        # address specifier
        if kind == '&':
            base, target, base_rejects_none = parsed[1], parsed[2], parsed[3]
            if data is not None or not base_rejects_none or self.debug:
                try:
                    return self.pack(base, data)
                except Exception:
                    pass
            if (target in self.fields) and (self[target] is not None):
                return self.pack(base, id(self[target]) & ((1 << (calcsize(base) * 8)) - 1))
            else:
                return self.pack(base, 0)

        # array specifier
        if kind == '*':
            c_fmt, e_fmt, is_digit, digit_val = parsed[1], parsed[2], parsed[3], parsed[4]
            answer = b''.join(self.pack(e_fmt, each) for each in data)
            if c_fmt:
                if is_digit:
                    if digit_val != len(data):
                        raise Exception("Array field has a constant size, and it doesn't match the actual value")
                else:
                    return self.pack(c_fmt, len(data)) + answer
            return answer

        # "printf" string specifier
        if kind == '%':
            # format string like specifier
            return self.b(format % data)

        # asciiz specifier
        if kind == 'z':
            if isinstance(data, bytes):
                return data + self.b('\0')
            return bytes(self.b(data) + self.b('\0'))

        # unicode specifier
        if kind == 'u':
            return bytes(data + self.b('\0\0') + (len(data) & 1 and self.b('\0') or b''))

        # DCE-RPC/NDR string specifier
        if kind == 'w':
            if len(data) == 0:
                data = self.b('\0\0')
            elif len(data) % 2:
                data = self.b(data) + self.b('\0')
            length = _W_LEN_STRUCT.pack(len(data) // 2)
            return b''.join([length, length, self.b('\0\0\0\0'), data])

        if data is None:
            raise Exception("Trying to pack None")

        return pack(format, data)

    def unpack(self, format, data, dataClassOrCode = _six_b, field = None):
        if self.debug:
            print("  unpack( %s | %r )" %  (format, data))

        if field:
            addressField = self.findAddressFieldFor(field)
            if addressField is not None:
                if not self[addressField]:
                    return

        parsed = _parse_fmt_unpack(format)
        kind = parsed[0]

        # struct like specifier (most frequent)
        if kind == 'struct':
            return parsed[1].unpack(data)[0]

        # code specifier
        if kind == '=':
            return self.unpack(parsed[1], data)

        # literal specifier
        if kind == ':':
            if isinstance(data, bytes) and dataClassOrCode is _six_b:
                return data
            return dataClassOrCode(data)

        # length specifier
        if kind == '-':
            return self.unpack(parsed[1], data)

        # void specifier
        if kind == '_':
            if dataClassOrCode != _six_b:
                fields = {'self': self, 'inputDataLeft': data}
                fields.update(self.fields)
                code = _compile_expr(dataClassOrCode) if isinstance(dataClassOrCode, str) else dataClassOrCode
                return eval(code, {}, fields)
            else:
                return None

        # quote specifier
        if kind == 'quote':
            answer = parsed[1]
            if self.b(answer) != data:
                raise Exception("Unpacked data doesn't match constant value '%r' should be '%r'" % (data, answer))
            return answer

        # address specifier
        if kind == '&':
            return self.unpack(parsed[1], data)

        # array specifier
        if kind == '*':
            c_fmt, e_fmt, is_digit, digit_val = parsed[1], parsed[2], parsed[3], parsed[4]
            answer = []
            sofar = 0
            if is_digit:
                number = digit_val
            elif c_fmt:
                sofar += self.calcUnpackSize(c_fmt, data)
                number = self.unpack(c_fmt, data[:sofar])
            else:
                number = -1

            while number and sofar < len(data):
                nsofar = sofar + self.calcUnpackSize(e_fmt, data[sofar:])
                answer.append(self.unpack(e_fmt, data[sofar:nsofar], dataClassOrCode))
                number -= 1
                sofar = nsofar
            return answer

        # "printf" string specifier
        if kind == '%':
            # format string like specifier
            return format % data

        # asciiz specifier
        if kind == 'z':
            if data[-1:] != self.b('\x00'):
                raise Exception("%s 'z' field is not NUL terminated: %r" % (field, data))
            return data[:-1].decode('latin-1')

        # unicode specifier
        if kind == 'u':
            if data[-2:] != self.b('\x00\x00'):
                raise Exception("%s 'u' field is not NUL-NUL terminated: %r" % (field, data))
            return data[:-2]  # remove trailing NUL

        # DCE-RPC/NDR string specifier
        if kind == 'w':
            length = _W_LEN_STRUCT.unpack(data[:4])[0]
            return data[12:12 + length * 2]

        # struct like specifier fallback (e.g. prefix_z/u/w/:)
        return unpack(format, data)[0]

    def calcPackSize(self, format, data, field = None):
        if field:
            addressField = self.findAddressFieldFor(field)
            if addressField is not None:
                if not self[addressField]:
                    return 0

        parsed = _parse_fmt_unpack(format)
        kind = parsed[0]

        # struct like specifier (most frequent)
        if kind == 'struct':
            return parsed[1].size

        # code specifier
        if kind == '=':
            return self.calcPackSize(parsed[1], data)

        # literal specifier
        if kind == ':' or kind == 'prefix_:':
            return len(data)

        # length specifier
        if kind == '-':
            return self.calcPackSize(parsed[1], data)

        # void specifier
        if kind == '_':
            return 0

        # quote specifier
        if kind == 'quote':
            return len(parsed[1])

        # address specifier
        if kind == '&':
            return self.calcPackSize(parsed[1], data)

        # array specifier
        if kind == '*':
            c_fmt, e_fmt, is_digit, digit_val = parsed[1], parsed[2], parsed[3], parsed[4]
            answer = 0
            if is_digit:
                if digit_val != len(data):
                    raise Exception("Array field has a constant size, and it doesn't match the actual value")
            elif c_fmt:
                answer += self.calcPackSize(c_fmt, len(data))

            for each in data:
                answer += self.calcPackSize(e_fmt, each)
            return answer

        # "printf" string specifier
        if kind == '%':
            # format string like specifier
            return len(format % data)

        # asciiz specifier
        if kind == 'z' or kind == 'prefix_z':
            return len(data) + 1

        # unicode specifier
        if kind == 'u' or kind == 'prefix_u':
            length = len(data)
            return length + (3 if (length & 1) else 2)

        # DCE-RPC/NDR string specifier
        if kind == 'w' or kind == 'prefix_w':
            length = len(data)
            return 12 + length + length % 2

        # struct like specifier
        return calcsize(format)

    def calcUnpackSize(self, format, data, field = None):
        if self.debug:
            print("  calcUnpackSize( %s | %s | %r)" %  (field, format, data))

        # void specifier
        if format[:1] == '_':
            return 0

        addressField = self.findAddressFieldFor(field)
        if addressField is not None:
            if not self[addressField]:
                return 0

        lengthField = self.findLengthFieldFor(field)
        if lengthField is not None:
            try:
                return int(self[lengthField])
            except Exception:
                pass

        # XXX: Try to match to actual values, raise if no match

        parsed = _parse_fmt_unpack(format)
        kind = parsed[0]

        # struct like specifier (most frequent)
        if kind == 'struct':
            return parsed[1].size

        # code specifier
        if kind == '=':
            return self.calcUnpackSize(parsed[1], data, field)

        # literal specifier
        if kind == ':' or kind == 'prefix_:':
            return len(data)

        # length specifier
        if kind == '-':
            return self.calcUnpackSize(parsed[1], data)

        # quote specifier
        if kind == 'quote':
            return len(parsed[1])

        # address specifier
        if kind == '&':
            return self.calcUnpackSize(parsed[1], data)

        # array specifier
        if kind == '*':
            c_fmt, e_fmt, is_digit, digit_val = parsed[1], parsed[2], parsed[3], parsed[4]
            answer = 0
            if c_fmt:
                if is_digit:
                    number = digit_val
                else:
                    answer += self.calcUnpackSize(c_fmt, data)
                    number = self.unpack(c_fmt, data[:answer])

                while number:
                    number -= 1
                    answer += self.calcUnpackSize(e_fmt, data[answer:])
            else:
                while answer < len(data):
                    answer += self.calcUnpackSize(e_fmt, data[answer:])
            return answer

        # "printf" string specifier
        if kind == '%':
            raise Exception("Can't guess the size of a printf like specifier for unpacking")

        # asciiz specifier
        if kind == 'z' or kind == 'prefix_z':
            try:
                return data.index(self.b('\x00')) + 1
            except ValueError:
                raise ValueError("Can't find NUL terminator in field '%s'" % (field or 'unknown'))

        # unicode specifier
        if kind == 'u' or kind == 'prefix_u':
            # Positive lookahead to find overlapping NUL-NUL terminators (something like \x00\x00\x00 has 1 overlap)
            matches = self.NULL_NULL_TERMINATOR_REGEX.finditer(data)
            for a_match in matches:
                if a_match.start() % 2 == 0:    # \x00\x00 at an even index
                    return a_match.start() + 2

            # NUL-NUL terminator not found
            hex_data = str(hexlify(data).decode('ascii'))
            utf16_chunks = [hex_data[i:i + 4] for i in range(0, len(hex_data), 4)]
            raise ValueError("Can't find NUL-NUL terminator in UTF-16le string '%s'" % ' '.join(utf16_chunks))

        # DCE-RPC/NDR string specifier
        if kind == 'w' or kind == 'prefix_w':
            length = _W_LEN_STRUCT.unpack(data[:4])[0]
            return 12 + length * 2

        # struct like specifier
        return calcsize(format)

    def calcPackFieldSize(self, fieldName, format = None):
        if format is None:
            format = self.formatForField(fieldName)

        return self.calcPackSize(format, self[fieldName])

    def formatForField(self, fieldName):
        meta = _get_structure_meta(self.commonHdr, self.structure)
        if meta is not None:
            fmt = meta[3].get(fieldName)
            if fmt is not None:
                return fmt
            raise Exception("Field %s not found" % fieldName)
        for field in self.commonHdr + self.structure:
            if field[0] == fieldName:
                return field[1]
        raise Exception("Field %s not found" % fieldName)

    def findAddressFieldFor(self, fieldName):
        meta = _get_structure_meta(self.commonHdr, self.structure)
        if meta is not None:
            return meta[1].get('None' if fieldName is None else fieldName)
        descriptor = '&%s' % fieldName
        length = len(descriptor)
        for field in self.commonHdr + self.structure:
            if field[1][-length:] == descriptor:
                return field[0]
        return None
        
    def findLengthFieldFor(self, fieldName):
        meta = _get_structure_meta(self.commonHdr, self.structure)
        if meta is not None:
            return meta[2].get('None' if fieldName is None else fieldName)
        descriptor = '-%s' % fieldName
        length = len(descriptor)
        for field in self.commonHdr + self.structure:
            if field[1][-length:] == descriptor:
                return field[0]
        return None
        
    def zeroValue(self, format):
        two = format.split('*')
        if len(two) == 2:
            if two[0].isdigit():
                return (self.zeroValue(two[1]),)*int(two[0])
                        
        if not format.find('*') == -1:
            return ()
        if 's' in format:
            return b''
        if format in ['z',':','u']:
            return b''
        if format == 'w':
            return self.b('\x00\x00')

        return 0

    def clear(self):
        for field in self.commonHdr + self.structure:
            self[field[0]] = self.zeroValue(field[1])

    def dump(self, msg = None, indent = 0):
        if msg is None:
            msg = self.__class__.__name__
        ind = ' '*indent
        print("\n%s" % msg)
        fixedFields = []
        for field in self.commonHdr+self.structure:
            i = field[0] 
            if i in self.fields:
                fixedFields.append(i)
                if isinstance(self[i], Structure):
                    self[i].dump('%s%s:{' % (ind,i), indent = indent + 4)
                    print("%s}" % ind)
                else:
                    print("%s%s: {%r}" % (ind,i,self[i]))
        # Do we have remaining fields not defined in the structures? let's 
        # print them
        remainingFields = list(set(self.fields) - set(fixedFields))
        for i in remainingFields:
            if isinstance(self[i], Structure):
                self[i].dump('%s%s:{' % (ind,i), indent = indent + 4)
                print("%s}" % ind)
            else:
                print("%s%s: {%r}" % (ind,i,self[i]))

def pretty_print(x):
    if chr(x) in '0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ!"#$%&\'()*+,-./:;<=>?@[\\]^_`{|}~ ':
       return chr(x)
    else:
       return u'.'

def hexdump(data, indent = ''):
    if data is None:
        return
    if isinstance(data, int):
        data = str(data).encode('utf-8')
    x=bytearray(data)
    strLen = len(x)
    i = 0
    while i < strLen:
        line = " %s%04x   " % (indent, i)
        for j in range(16):
            if i+j < strLen:
                line += "%02X " % x[i+j]
            else:
                line += u"   "
            if j%16 == 7:
                line += " "
        line += "  "
        line += ''.join(pretty_print(x) for x in x[i:i+16] )
        print (line)
        i += 16

def parse_bitmask(dict, value):
    ret = ''
    
    for i in range(0, 31):
        flag = 1 << i

        if value & flag == 0:
            continue

        if flag in dict:
            ret += '%s | ' % dict[flag]
        else:
            ret += "0x%.8X | " % flag

    if len(ret) == 0:
        return '0'
    else:
        return ret[:-3]
