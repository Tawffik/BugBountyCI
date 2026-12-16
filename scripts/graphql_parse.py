"""A GraphQL document parser, used to decide what is a document and what is prose.

Written 2026-12-16 after two corpora disagreed about a blacklist. The extractor first rejected
prose by looking for punctuation that documents do not contain; that accepted sentences
("query as string first using ...") and rejected real queries (a fragment spread `...X` read as a
property access, a variable default `= 10` read as code). Then loosening it readmitted the
sentences. A blacklist cannot separate two corpora, so this is a grammar instead: a candidate is a
document only if it tokenizes into GraphQL tokens and parses as one or more definitions. Prose
fails on its first full stop, semicolon or backtick, and it fails for a reason, not by exception.

The grammar covers what a served document can carry: operations with variable definitions, default
values and directives; fragments; aliases; arguments; inline fragments; lists and objects; block
strings; comments. It is deliberately lenient about schema-definition files (.graphql sources often
carry type definitions beside operations) and strict about everything else.

    >>> parse_document("query Q($id: ID! = 1) { paste(id: $id) { ...F } } fragment F on Paste { id }")
    [Def(kind='query', name='Q'), Def(kind='fragment', name='F')]
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import List, Optional, Tuple


class GraphQLSyntaxError(ValueError):
    pass


@dataclass
class Def:
    kind: str                  # query | mutation | subscription | fragment | schema-definition
    name: Optional[str]
    start: int                 # offset of the definition in the source text
    end: int                   # offset just past it

    def __repr__(self) -> str:  # keeps test failures readable
        return "Def(kind=%r, name=%r)" % (self.kind, self.name)


PUNCT = set("!$&():=@[]{|}")
NAME_START = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_")
NAME_REST = NAME_START | set("0123456789")
DIGITS = set("0123456789")
OPERATIONS = ("query", "mutation", "subscription")
SCHEMA_KEYWORDS = ("schema", "type", "interface", "enum", "input", "scalar", "union",
                   "directive", "extend")


def tokenize(text: str) -> List[Tuple[str, str, int]]:
    """(kind, value, offset) tokens. Raises GraphQLSyntaxError on anything not GraphQL."""
    out: List[Tuple[str, str, int]] = []
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c in " \t\r\n,\ufeff":
            i += 1
            continue
        if c == "#":                                   # comment to end of line
            while i < n and text[i] not in "\r\n":
                i += 1
            continue
        if text.startswith('"""', i):                  # block string
            end = text.find('"""', i + 3)
            if end == -1:
                raise GraphQLSyntaxError("unterminated block string at %d" % i)
            out.append(("string", text[i:end + 3], i))
            i = end + 3
            continue
        if c == '"':                                   # string with escapes
            j = i + 1
            while j < n:
                if text[j] == "\\":
                    j += 2
                    continue
                if text[j] == '"':
                    break
                if text[j] in "\r\n":
                    raise GraphQLSyntaxError("newline in string at %d" % i)
                j += 1
            if j >= n:
                raise GraphQLSyntaxError("unterminated string at %d" % i)
            out.append(("string", text[i:j + 1], i))
            i = j + 1
            continue
        if text.startswith("...", i):
            out.append(("punct", "...", i))
            i += 3
            continue
        if c in PUNCT:
            out.append(("punct", c, i))
            i += 1
            continue
        if c in NAME_START:
            j = i + 1
            while j < n and text[j] in NAME_REST:
                j += 1
            out.append(("name", text[i:j], i))
            i = j
            continue
        if c in DIGITS or (c == "-" and i + 1 < n and text[i + 1] in DIGITS):
            j = i + 1
            while j < n and (text[j] in DIGITS or text[j] in ".eE+-"):
                if text[j] in "+-" and text[j - 1] not in "eE":
                    break
                j += 1
            out.append(("number", text[i:j], i))
            i = j
            continue
        raise GraphQLSyntaxError("unexpected character %r at %d" % (c, i))
    return out


class Parser:
    def __init__(self, tokens: List[Tuple[str, str, int]], length: int) -> None:
        self.t = tokens
        self.i = 0
        self.length = length

    def peek(self, k: int = 0) -> Optional[Tuple[str, str, int]]:
        j = self.i + k
        return self.t[j] if j < len(self.t) else None

    def value_is(self, v: str, k: int = 0) -> bool:
        tok = self.peek(k)
        return tok is not None and tok[1] == v

    def take(self, v: Optional[str] = None) -> Tuple[str, str, int]:
        tok = self.peek()
        if tok is None:
            raise GraphQLSyntaxError("unexpected end of document")
        if v is not None and tok[1] != v:
            raise GraphQLSyntaxError("expected %r, found %r at %d" % (v, tok[1], tok[2]))
        self.i += 1
        return tok

    def take_name(self) -> str:
        tok = self.take()
        if tok[0] != "name":
            raise GraphQLSyntaxError("expected a name, found %r at %d" % (tok[1], tok[2]))
        return tok[1]

    # --- document -----------------------------------------------------------
    def document(self) -> List[Def]:
        defs: List[Def] = []
        while self.peek() is not None:
            defs.append(self.definition())
        if not defs:
            raise GraphQLSyntaxError("empty document")
        return defs

    def definition(self) -> Def:
        tok = self.peek()
        if tok is None:
            raise GraphQLSyntaxError("unexpected end of document")
        start = tok[2]
        if tok[1] == "{":                              # anonymous query
            self.selection_set()
            return Def("query", None, start, self.end_of_last())
        if tok[0] == "name" and tok[1] in OPERATIONS:
            kind = self.take().value if False else tok[1]
            self.i += 1
            name = None
            nxt = self.peek()
            if nxt is not None and nxt[0] == "name":
                name = self.take_name()
            if self.value_is("("):
                self.variable_definitions()
            self.directives()
            self.selection_set()
            return Def(kind, name, start, self.end_of_last())
        if tok[0] == "name" and tok[1] == "fragment":
            self.i += 1
            name = self.take_name()
            if not self.value_is("on"):
                raise GraphQLSyntaxError("fragment %s has no type condition" % name)
            self.i += 1
            self.take_name()
            self.directives()
            self.selection_set()
            return Def("fragment", name, start, self.end_of_last())
        if tok[0] == "name" and tok[1] in SCHEMA_KEYWORDS:
            self.schema_definition()
            return Def("schema-definition", None, start, self.end_of_last())
        raise GraphQLSyntaxError("not a definition: %r at %d" % (tok[1], tok[2]))

    def end_of_last(self) -> int:
        return self.t[self.i - 1][2] + len(self.t[self.i - 1][1]) if self.i else self.length

    # --- pieces -------------------------------------------------------------
    def variable_definitions(self) -> None:
        self.take("(")
        while not self.value_is(")"):
            self.take("$")
            self.take_name()
            self.take(":")
            self.type_ref()
            if self.value_is("="):
                self.i += 1
                self.value()
            self.directives()
        self.take(")")

    def type_ref(self) -> None:
        if self.value_is("["):
            self.i += 1
            self.type_ref()
            self.take("]")
        else:
            self.take_name()
        if self.value_is("!"):
            self.i += 1

    def directives(self) -> None:
        while self.value_is("@"):
            self.i += 1
            self.take_name()
            if self.value_is("("):
                self.arguments()

    def arguments(self) -> None:
        self.take("(")
        while not self.value_is(")"):
            self.take_name()
            self.take(":")
            self.value()
        self.take(")")

    def value(self) -> None:
        tok = self.peek()
        if tok is None:
            raise GraphQLSyntaxError("expected a value")
        if tok[1] == "$":
            self.i += 1
            self.take_name()
            return
        if tok[1] == "[":
            self.i += 1
            while not self.value_is("]"):
                self.value()
            self.take("]")
            return
        if tok[1] == "{":
            self.i += 1
            while not self.value_is("}"):
                self.take_name()
                self.take(":")
                self.value()
            self.take("}")
            return
        if tok[0] in ("string", "number"):
            self.i += 1
            return
        if tok[0] == "name":                            # enum, true, false, null
            self.i += 1
            return
        raise GraphQLSyntaxError("not a value: %r at %d" % (tok[1], tok[2]))

    def selection_set(self) -> None:
        self.take("{")
        if self.value_is("}"):
            raise GraphQLSyntaxError("empty selection set")
        while not self.value_is("}"):
            self.selection()
        self.take("}")

    def selection(self) -> None:
        if self.value_is("..."):
            self.i += 1
            if self.value_is("on") or self.value_is("{"):
                if self.value_is("on"):
                    self.i += 1
                    self.take_name()
                self.directives()
                self.selection_set()
                return
            self.take_name()                            # fragment spread
            self.directives()
            return
        first = self.take_name()
        if self.value_is(":"):                          # alias
            self.i += 1
            self.take_name()
        if self.value_is("("):
            self.arguments()
        self.directives()
        if self.value_is("{"):
            self.selection_set()

    def schema_definition(self) -> None:
        """A type-definition file. Balanced braces and valid tokens are enough for these."""
        while self.peek() is not None and not self.value_is("{"):
            tok = self.peek()
            if tok[0] == "punct" and tok[1] not in "@=!|&$[]:":
                break
            self.i += 1
        if self.value_is("{"):
            depth = 0
            while self.peek() is not None:
                tok = self.take()
                if tok[1] == "{":
                    depth += 1
                elif tok[1] == "}":
                    depth -= 1
                    if depth == 0:
                        return


def parse_document(text: str) -> List[Def]:
    """Every definition in `text`, or GraphQLSyntaxError if it is not a document."""
    tokens = tokenize(text)
    return Parser(tokens, len(text)).document()


def is_document(text: str) -> bool:
    try:
        parse_document(text)
        return True
    except GraphQLSyntaxError:
        return False


def definitions_in(text: str) -> List[Def]:
    """Definitions in a text that may have prose around them (a served HTML page, a bundle).

    The caller cuts candidates out first; this answers what each candidate is.
    """
    try:
        return parse_document(text)
    except GraphQLSyntaxError:
        return []
