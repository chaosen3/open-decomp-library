"""Pure-Python decoder for the names Microsoft's C++ compiler gives symbols (stdlib only).

`decode("?Update@Actor@game@@QEAAXM@Z")` returns a `Decoded` whose `name` is `game::Actor::Update`, written the
way Microsoft's undname prints it when asked for the name only: no return type and no parameters, template
arguments included without their `class` / `struct` / `union` words (undname keeps `enum`, and so does this).

A qualified name cannot be cut out of a mangled one by looking for `@@`: template arguments, local scopes and
nested symbols all contain it. So this is a recursive-descent parser of the whole symbol, type included. It must
consume every character; anything it does not know makes `decode` return `None`, never a guess.

What a plain C name (no leading `?`) stands for is not recorded in the name, so its kind is `other`.

Valid forms that are not supported, and so give `None`:
- a member pointer used as a template argument when its class has virtual bases (`$G`, `$I`, `$J`);
- the `__swiftcall` calling conventions;
- C++/CLI handles, tracking references and arrays;
- a scope that names an interface (`?I`, `?Q`);
- a name the compiler replaced by its hash because it was too long (`??@...@`);
- a name longer than `_MAX_INPUT`, or one whose text would pass `_MAX_TEXT` or cost more than `_MAX_WORK`.
"""
from __future__ import annotations

import dataclasses
import re

__all__ = ["Decoded", "decode"]


@dataclasses.dataclass(frozen=True)
class Decoded:
    name: str           # fully qualified, undname "name only" style
    scope: str          # enclosing qualified name, '' for a global
    leaf: str           # the last component
    kind: str           # function | data | vftable | vbtable | rtti | string | thunk | guard | other
    special: str = ""   # constructor, destructor, operator, scalar deleting destructor, dynamic initializer, ...


class _Fail(Exception):
    """The symbol holds something this decoder does not know."""


# Back-references can multiply text, so a short symbol can ask for a very long one. All three limits refuse the symbol.
# The longest name seen in a real program has 4,005 characters and decodes to 4,539.
_MAX_INPUT = 16384      # characters of the symbol
_MAX_TEXT = 16384       # characters of any one piece of decoded text
_MAX_WORK = 1 << 20     # characters written in total, counting pieces that are thrown away again

_OPERATORS = {
    "2": "operator new", "3": "operator delete", "4": "operator=", "5": "operator>>", "6": "operator<<",
    "7": "operator!", "8": "operator==", "9": "operator!=", "A": "operator[]", "C": "operator->",
    "D": "operator*", "E": "operator++", "F": "operator--", "G": "operator-", "H": "operator+",
    "I": "operator&", "J": "operator->*", "K": "operator/", "L": "operator%", "M": "operator<",
    "N": "operator<=", "O": "operator>", "P": "operator>=", "Q": "operator,", "R": "operator()",
    "S": "operator~", "T": "operator^", "U": "operator|", "V": "operator&&", "W": "operator||",
    "X": "operator*=", "Y": "operator+=", "Z": "operator-=",
    "_0": "operator/=", "_1": "operator%=", "_2": "operator>>=", "_3": "operator<<=", "_4": "operator&=",
    "_5": "operator|=", "_6": "operator^=", "_U": "operator new[]", "_V": "operator delete[]",
    "__L": "operator co_await", "__M": "operator<=>",
}
# Compiler-made functions and tables: printed between a backquote and a quote.
_SPECIALS = {
    "_7": "vftable", "_8": "vbtable", "_9": "vcall", "_B": "local static guard", "_D": "vbase destructor",
    "_E": "vector deleting destructor", "_F": "default constructor closure", "_G": "scalar deleting destructor",
    "_H": "vector constructor iterator", "_I": "vector destructor iterator",
    "_J": "vector vbase constructor iterator", "_K": "virtual displacement map",
    "_L": "eh vector constructor iterator", "_M": "eh vector destructor iterator",
    "_N": "eh vector vbase constructor iterator", "_O": "copy constructor closure", "_S": "local vftable",
    "_T": "local vftable constructor closure", "_X": "placement delete closure",
    "_Y": "placement delete[] closure", "__A": "managed vector constructor iterator",
    "__B": "managed vector destructor iterator", "__C": "eh vector copy constructor iterator",
    "__D": "eh vector vbase copy constructor iterator", "__G": "vector copy constructor iterator",
    "__H": "vector vbase copy constructor iterator", "__I": "managed vector copy constructor iterator",
    "__J": "local static thread guard",
}
_RTTI = {
    "2": "RTTI Base Class Array", "3": "RTTI Class Hierarchy Descriptor", "4": "RTTI Complete Object Locator",
}
_BASIC = {
    "C": "signed char", "D": "char", "E": "unsigned char", "F": "short", "G": "unsigned short", "H": "int",
    "I": "unsigned int", "J": "long", "K": "unsigned long", "M": "float", "N": "double", "O": "long double",
    "X": "void",
}
_BASIC_EXT = {
    "D": "__int8", "E": "unsigned __int8", "F": "__int16", "G": "unsigned __int16", "H": "__int32",
    "I": "unsigned __int32", "J": "__int64", "K": "unsigned __int64", "L": "__int128", "M": "unsigned __int128",
    "N": "bool", "P": "auto", "Q": "char8_t", "S": "char16_t", "T": "decltype(auto)", "U": "char32_t",
    "W": "wchar_t",
}
_CALL_CONV = {
    "A": "__cdecl", "B": "__cdecl", "C": "__pascal", "D": "__pascal", "E": "__thiscall", "F": "__thiscall",
    "G": "__stdcall", "H": "__stdcall", "I": "__fastcall", "J": "__fastcall", "M": "__clrcall",
    "N": "__clrcall", "O": "__eabi", "P": "__eabi", "Q": "__vectorcall",
}
_CV = {"A": "", "B": "const", "C": "volatile", "D": "const volatile"}
_HOLE = "\1"             # stands for a declarator that is filled in later
_FUNCLETS = ("dtor$", "catch$", "filt$", "fin$")
_CONSTANTS = ("__real@", "__xmm@", "__ymm@", "__zmm@", "_2il0floatpacket$")
_PLAIN_FUNCLET = re.compile(r"\$(?:fin|filt|catch|dtor)\$\d+$")
# `?$S1@`, `?$TSS0@` are the compiler's own variables `$S1`, `$TSS0`; any other `?$` after ??__E starts a template.
_VARIABLE_TEMPLATE = re.compile(r"\?\$(?!S\d+@|TSS\d+@)")
# Character width, length, checksum, then the start of the text.
_STRING = re.compile(r"_C@_\d(?:\d|[A-P]+@)[A-P]{1,8}@[^@]*@")
_DIGITS = "0123456789"
_HEX = "ABCDEFGHIJKLMNOP"


class _Parser:
    __slots__ = ("s", "i", "names", "args", "work")

    def __init__(self, s: str) -> None:
        self.s = s + "\0"      # the sentinel lets every rule read one character without a length check
        self.i = 0
        self.names: list[str] = []
        self.args: list[str] = []
        self.work = 0

    # ------------------------------------------------------------------ small pieces
    def _grown(self, text: str) -> str:
        """Every piece of text put together from others passes through here, which is what bounds the work."""
        self.work += len(text)
        if len(text) > _MAX_TEXT or self.work > _MAX_WORK:
            raise _Fail
        return text

    def _take(self, text: str) -> bool:
        if self.s.startswith(text, self.i):
            self.i += len(text)
            return True
        return False

    def _expect(self, text: str) -> None:
        if not self._take(text):
            raise _Fail

    def _next(self) -> str:
        ch = self.s[self.i]
        if ch == "\0":
            raise _Fail
        self.i += 1
        return ch

    def _until_at(self) -> str:
        j = self.s.find("@", self.i)
        if j <= self.i:
            raise _Fail
        text = self.s[self.i:j]
        self.i = j + 1
        return text

    def _remember(self, name: str) -> str:
        if len(self.names) < 10:
            self.names.append(name)
        return name

    def _fragment(self) -> str:
        text = self._until_at()
        if "?" in text or text[0] in _DIGITS:
            raise _Fail
        return self._remember(text)

    def _name_ref(self) -> str:
        k = ord(self._next()) - 48
        if not 0 <= k < len(self.names):
            raise _Fail
        return self.names[k]

    def _number(self) -> int:
        neg = self._take("?")
        ch = self._next()
        if ch in _DIGITS:
            val = ord(ch) - 47
        else:
            val = 0
            while ch != "@":
                k = _HEX.find(ch)
                if k < 0:
                    raise _Fail
                val = val * 16 + k
                if val >= 1 << 64:
                    raise _Fail
                ch = self._next()
        return -val if neg else val

    # ------------------------------------------------------------------ names
    def _template(self) -> str:
        """After `?$`: the template's name and arguments, which have back-reference tables of their own."""
        outer = self.names, self.args
        self.names, self.args = [], []
        if self.s[self.i] == "?":
            self.i += 1
            head, _special = self._operator()
            if head in ("", "~", "operator"):
                raise _Fail             # a template constructor or conversion: named by its class or type
        else:
            head = self._fragment()
        args = self._template_args()
        text = self._grown(head + "<" + args + (" >" if args.endswith(">") else ">"))
        self.names, self.args = outer
        return text

    def _template_args(self) -> str:
        out: list[str] = []
        size = 0
        while not self._take("@"):
            arg = self._template_arg()
            if arg is not None:
                out.append(arg)
                size += len(arg)
                if size > _MAX_TEXT:
                    raise _Fail
        return self._grown(",".join(out))

    def _template_arg(self) -> str | None:
        s, i = self.s, self.i
        if s[i] != "$":
            if s[i] in _DIGITS or s[i] in "?@":
                raise _Fail
            return self._type("")
        two = s[i + 1]
        if two == "$":
            if self._take("$$V") or self._take("$$Z") or self._take("$$$V"):
                return None             # an empty pack, or the mark between two packs
            if self._take("$$B"):
                return self._type("")
            if self._take("$$C"):
                return self._qualified_type("")
            if self._take("$$Y"):
                return self._qualified()
            return self._type("")
        self.i += 2
        if two == "M":                          # `template<auto V>`: the type of V, then V
            self._type("")
            two = self._next()
        if two == "S":
            return None
        if two == "0":
            return ("-" if s.startswith("?A@", self.i) else "") + str(self._number())
        if two == "1":
            if self._take("@"):
                return "NULL"
            return "&" + self._nested_symbol()
        if two == "E":
            return self._nested_symbol()
        if two == "H":
            return "{" + self._nested_symbol() + "," + str(self._number()) + "}"
        if two == "F":
            return "{" + str(self._number()) + "," + str(self._number()) + "}"
        raise _Fail

    def _scope_piece(self) -> str:
        s, i = self.s, self.i
        ch = s[i]
        if ch in _DIGITS:
            return self._name_ref()
        if ch != "?":
            return self._fragment()
        two = s[i + 1]
        if two == "$":
            self.i += 2
            return self._remember(self._template())
        if two == "A":
            self.i += 2
            j = s.find("@", self.i)
            if j < 0:
                raise _Fail
            self.i = j + 1
            return self._remember("`anonymous namespace'")
        if two == "?":
            self.i += 1
            return "`" + self._nested_symbol() + "'"
        self.i += 1
        num = self._number()
        return "`" + str(num) + "'"

    def _scope(self) -> list[str]:
        """The enclosing names, innermost first, up to the closing `@`."""
        out: list[str] = []
        size = 0
        while not self._take("@"):
            piece = self._scope_piece()
            out.append(piece)
            size += len(piece)
            if size > _MAX_TEXT:
                raise _Fail
        return out

    def _qualified(self) -> str:
        parts = self._scope()
        if not parts:
            raise _Fail
        parts.reverse()
        return self._grown("::".join(parts))

    def _operator(self) -> tuple[str, str]:
        """After the `?` of a special name. Returns (text, special): '' / '~' / 'operator' need the scope or type."""
        ch = self._next()
        if ch == "0":
            return "", "constructor"
        if ch == "1":
            return "~", "destructor"
        if ch == "B":
            return "operator", "conversion operator"
        if ch == "_":
            ch += self._next()
            if ch == "__":
                ch += self._next()
        if ch == "__K":
            return 'operator "" ' + self._fragment(), "operator"
        if ch in _OPERATORS:
            return _OPERATORS[ch], "operator"
        if ch in _SPECIALS:
            return "`" + _SPECIALS[ch] + "'", _SPECIALS[ch]
        raise _Fail

    def _nested_symbol(self) -> str:
        self._expect("?")
        return self._symbol().name

    def _type_descriptor(self) -> Decoded:
        text = self._type("")
        self._expect("@8")
        leaf = "`RTTI Type Descriptor'"
        return Decoded(text + " " + leaf, text, leaf, "rtti", "RTTI Type Descriptor")

    def _symbol(self) -> Decoded:
        """After the leading `?`: one whole symbol, type included."""
        s = self.s
        conversion = False
        special = ""
        kind = ""
        self_named = ""
        if self._take("?"):
            i = self.i
            if s[i] == "$":
                self.i += 1
                if s[self.i] == "?" and s[self.i + 1] in "01B":
                    # template constructor / destructor / conversion: the arguments follow the special name
                    self.i += 1
                    text, special = self._operator()
                    outer = self.names, self.args
                    self.names, self.args = [], []
                    targs = "<" + self._template_args_closed() + ">"
                    self.names, self.args = outer
                    if text == "operator":
                        conversion, leaf = True, "operator" + targs
                    else:
                        self_named, leaf = text or "=", targs
                else:
                    if s[self.i] == "?":
                        special = "operator"
                    leaf = self._template()
            elif s.startswith("_R", i):
                self.i += 2
                which = self._next()
                if which == "0":
                    return self._type_descriptor()
                if which == "1":
                    nums = [str(self._number()) for _ in range(4)]
                    leaf = "`RTTI Base Class Descriptor at (" + ",".join(nums) + ")'"
                    special = "RTTI Base Class Descriptor"
                elif which in _RTTI:
                    special = _RTTI[which]
                    leaf = "`" + special + "'"
                else:
                    raise _Fail
                kind = "rtti"
            elif s.startswith("_C@_", i):
                m = _STRING.match(s, i)
                if m is None:
                    raise _Fail
                self.i = m.end()
                return Decoded("`string'", "", "`string'", "string", "string literal")
            elif s.startswith(("__E", "__F"), i):
                special = "dynamic initializer" if s[i + 2] == "E" else "dynamic atexit destructor"
                self.i += 3
                if s[self.i] == "?" and not _VARIABLE_TEMPLATE.match(s, self.i):
                    text = self._nested_symbol()
                    self._expect("@")
                else:
                    text = self._scope_piece()
                leaf = "`" + special + " for '" + text + "''"
            elif self._initializer_pointer_ahead():
                inner = self._symbol()
                self._expect("@@")
                if self._encoding()[0] != "data":
                    raise _Fail
                return inner
            else:
                leaf, special = self._operator()
                if leaf in ("", "~"):
                    self_named, leaf = leaf or "=", ""
                elif leaf == "operator":
                    conversion = True
        else:
            leaf = self._name_ref() if s[self.i] in _DIGITS else self._fragment()
        parts = self._scope()
        if self_named:
            if not parts:
                raise _Fail
            leaf = ("~" if self_named == "~" else "") + parts[0] + leaf
        parts.reverse()
        scope = self._grown("::".join(parts))

        if special == "vcall":
            self._expect("$B")
            leaf = "`vcall'{" + str(self._number()) + "}'"
            self._expect("A")
            if self._next() not in _CALL_CONV:
                raise _Fail
            return Decoded(scope + "::" + leaf if scope else leaf, scope, leaf, "thunk", special)
        found, returned = self._encoding()
        if conversion:
            if not returned:
                raise _Fail
            leaf += " " + returned
        if kind == "rtti":
            if found != ("table" if special == _RTTI["4"] else "rtti"):
                raise _Fail
        elif special == "virtual displacement map":
            kind = "other"
        elif special in ("vftable", "local vftable"):
            kind = "vftable"
            if found != "table":
                raise _Fail
        elif special == "vbtable":
            kind = "vbtable"
            if found != "table":
                raise _Fail
        elif special in ("local static guard", "local static thread guard"):
            kind = "guard"
        elif found in ("table", "rtti", "guard"):
            raise _Fail
        else:
            kind = found
            if kind == "untyped":               # a C function, or a static inside one: only the second is certain
                kind = "data" if scope.endswith("'") else "other"
            if kind == "data" and not special:
                if leaf.startswith("$TSS") or (
                        leaf.startswith("$S") and leaf[2:].isdigit() and scope.endswith("'")):
                    kind = "guard"
                    special = "local static thread guard" if leaf.startswith("$T") else "local static guard"
                elif leaf.startswith(_FUNCLETS):
                    kind, special = "other", "exception funclet"
                elif leaf.endswith("$initializer$"):
                    special = "initializer pointer"
        name = self._grown(scope + "::" + leaf if scope else leaf)
        return Decoded(name, scope, leaf, kind, special)

    def _initializer_pointer_ahead(self) -> bool:
        """`??x$initializer$@C@@2P6AXXZEA@@3P6AXXZEA`: the pointer that runs the initializer of member `C::x`. Its name
        is a whole symbol. undname reads the first letter of `x` as an operator code and prints nonsense."""
        j = self.s.find("@", self.i)
        return j > 0 and self.s.endswith("$initializer$", self.i, j)

    def _template_args_closed(self) -> str:
        text = self._template_args()
        return text + " " if text.endswith(">") else text

    # ------------------------------------------------------------------ what follows the name
    def _encoding(self) -> tuple[str, str]:
        """The symbol's type. Returns (kind, return type of a function)."""
        if self._take("$$F") or self._take("$$h"):      # C++/CLI marks
            pass
        elif self._take("$$J"):
            self._number()
        ch = self._next()
        if ch in "01234":
            self._type("")
            self._pointer_marks()
            self._storage_class()
            return "data", ""
        if ch == "5":
            self._number()
            return "guard", ""
        if ch in "67":
            self._pointer_marks()
            self._cv()
            while not self._take("@"):
                self._qualified()
            return "table", ""
        if ch == "8":
            return "rtti", ""
        if ch == "9":
            return "untyped", ""
        if ch == "$":
            ch = self._next()
            extended = ch == "R"
            if extended:
                ch = self._next()
            if ch not in "012345":
                raise _Fail
            for _ in range(4 if extended else 2):
                self._number()
            self._this_marks()
            return "thunk", self._function("")[1]
        k = ord(ch) - 65
        if not 0 <= k < 26:
            raise _Fail
        if k >= 24:                             # Y, Z: not a member
            return "function", self._function("")[1]
        role = (k & 7) >> 1                     # member, static member, virtual, thunk that adjusts `this`
        if role == 3:
            self._number()
        if role != 1:
            self._this_marks()
        return ("thunk" if role == 3 else "function"), self._function("")[1]

    def _pointer_marks(self) -> str:
        out = ""
        while self.s[self.i] in "EFI":
            out += {"E": " __ptr64", "F": " __unaligned", "I": " __restrict"}[self.s[self.i]]
            self.i += 1
        return out

    def _this_marks(self) -> str:
        """Qualifiers of a member function: printed after its parameter list."""
        marks = ""
        ref = ""
        while self.s[self.i] in "EFGHI":
            ch = self.s[self.i]
            self.i += 1
            if ch == "G":
                ref = " &"
            elif ch == "H":
                ref = " &&"
            else:
                marks += {"E": " __ptr64", "F": " __unaligned", "I": " __restrict"}[ch]
        return self._cv() + marks + ref

    def _cv(self) -> str:
        ch = self._next()
        if ch not in _CV:
            raise _Fail
        return _CV[ch]

    def _storage_class(self) -> None:
        ch = self._next()
        if ch in _CV:
            return
        if ch in "QRST":                        # a pointer to a data member names its class again
            self._qualified()
            return
        raise _Fail

    # ------------------------------------------------------------------ types
    def _function(self, decl: str, after: str = "") -> tuple[str, str]:
        """A function type around the declarator `decl`. Returns (text, return type)."""
        conv = _CALL_CONV.get(self._next())
        if conv is None:
            raise _Fail
        if self._take("@"):
            returned = ""
        else:
            # a returned function pointer or array wraps the whole declarator, which is not read yet
            returned = self._pointee(_HOLE)
        params = self._params()
        if self._take("_E"):
            after += " noexcept"
        else:
            self._expect("Z")
        head = "(" + conv + decl + ")" if decl else conv
        text = self._grown(head + "(" + params + ")" + after)
        if returned:
            text = self._grown(returned.replace(_HOLE, text))
            returned = returned.replace(" " + _HOLE, "").replace(_HOLE, "")
        return text, returned

    def _params(self) -> str:
        s = self.s
        if self._take("X"):
            return "void"
        out: list[str] = []
        size = 0
        while True:
            ch = s[self.i]
            if ch == "@":
                self.i += 1
                break
            if ch == "Z":
                self.i += 1
                out.append("...")
                break
            if ch in _DIGITS:
                self.i += 1
                k = ord(ch) - 48
                if k >= len(self.args):
                    raise _Fail
                text = self.args[k]
            else:
                start = self.i
                text = self._type("")
                if self.i - start > 1 and len(self.args) < 10:
                    self.args.append(text)
            out.append(text)
            size += len(text)
            if size > _MAX_TEXT:
                raise _Fail
        if not out:
            raise _Fail
        return self._grown(",".join(out))

    def _type(self, decl: str) -> str:
        """One type written around the declarator `decl` (the encoding goes from the outside in)."""
        ch = self._next()
        text = _BASIC.get(ch)
        if text is None:
            if ch in "TUV":
                text = self._qualified()
            elif ch == "W":
                if self._next() not in "01234567":
                    raise _Fail
                text = "enum " + self._qualified()      # undname drops `class` and `struct` here, not `enum`
            elif ch == "_":
                text = _BASIC_EXT.get(self._next())
                if text is None:
                    raise _Fail
            elif ch in "PQRS":
                return self._pointer("*", ("", "const", "volatile", "const volatile")["PQRS".index(ch)], decl)
            elif ch in "AB":
                return self._pointer("&", "" if ch == "A" else "volatile", decl)
            elif ch == "?":
                if self.s[self.i] == "<":               # `?<auto>@@`, a deduced return type
                    text = self._qualified()
                else:
                    cv = self._cv()
                    return self._type((cv + " " + decl) if cv else decl)
            elif ch == "Y":
                return self._array(decl)
            elif ch == "$":
                self._expect("$")
                two = self._next()
                if two in "QR":
                    return self._pointer("&&", "" if two == "Q" else "volatile", decl)
                if two == "T":
                    text = "std::nullptr_t"
                elif two == "C":
                    return self._qualified_type(decl)
                elif two == "A":
                    return self._bare_function(decl)
                else:
                    raise _Fail
            else:
                raise _Fail
        return self._grown(text + " " + decl) if decl else text

    def _qualified_type(self, decl: str) -> str:
        cv = self._cv()
        return self._pointee((cv + " " + decl) if cv else decl)

    def _pointee(self, decl: str) -> str:
        """A type whose qualifiers were already read: `QEAH` inside another type repeats a const given there."""
        if self.s[self.i] in "QRS":
            self.i += 1
            return self._pointer("*", "", decl)
        return self._type(decl)

    def _bare_function(self, decl: str) -> str:
        if self._take("6"):
            return self._function(decl)[0]
        if self._take("8@@"):
            return self._function(decl, self._this_marks())[0]
        raise _Fail

    def _pointer(self, mark: str, cv: str, decl: str) -> str:
        ch = self.s[self.i]
        if ch == "6":
            self.i += 1
            return self._function(_join(mark + cv, decl))[0]
        if ch == "8":
            self.i += 1
            owner = self._qualified()
            own = self._grown(_join(" " + owner + "::" + mark + cv, decl))
            return self._function(own, self._this_marks())[0]
        marks = self._pointer_marks()
        if " __unaligned" in marks:
            marks = marks.replace(" __unaligned", "")
            mark = "__unaligned " + mark
        own = mark + marks + (" " + cv if cv else "") + (" " + decl if decl else "")
        ch = self._next()
        if ch in _CV:
            pointee = _CV[ch]
        elif ch in "QRST":
            pointee = _CV["ABCD"["QRST".index(ch)]]
            own = self._qualified() + "::" + own
        else:
            raise _Fail
        return self._pointee(self._grown(pointee + " " + own if pointee else own))

    def _array(self, decl: str) -> str:
        rank = self._number()
        if not 0 < rank <= 32:
            raise _Fail
        dims = "".join("[" + str(self._number()) + "]" for _ in range(rank))
        return self._type(self._grown(("(" + decl + ")" if decl else "") + dims))


def _join(own: str, decl: str) -> str:
    """Inside a function pointer's parentheses undname puts no space after the pointer mark."""
    return own + decl if not decl or own[-1] in "*&" else own + " " + decl


def _plain_special(name: str) -> str:
    """What a name without the leading `?` says about itself; '' for an ordinary C name."""
    if name.startswith(_CONSTANTS):
        return "constant"
    if name.startswith(("__catch$", "__unwindfunclet$", "__ehhandler$")) or _PLAIN_FUNCLET.search(name):
        return "exception funclet"
    if name[0] == "$":
        return "label"
    if name.startswith(("_CT??_R", "_CTA", "_TI")) and "?A" in name:
        return "throw information"
    return ""


def decode(mangled: str) -> Decoded | None:
    """Decode one symbol name, or return None when any part of it is beyond this decoder."""
    if not mangled or len(mangled) > _MAX_INPUT or "\0" in mangled or _HOLE in mangled:
        return None
    if mangled[0] != "?":
        return Decoded(mangled, "", mangled, "other", _plain_special(mangled))
    if mangled.startswith("??@"):
        return None                     # the compiler replaced an over-long name by a hash of it
    parser = _Parser(mangled)
    parser.i = 1
    try:
        found = parser._symbol()
    except (_Fail, RecursionError):
        return None
    return found if parser.i == len(mangled) else None
