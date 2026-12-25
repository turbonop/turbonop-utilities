# Hexcavator's JSON

Every command that answers takes `--json`. (`dump` has it for whole files; its
`dwarf`, `pdb`, `ltcg`, and `dotnet` print text only.) What it prints is an
interface: scripts, CI, the VS Code extension, and the web version read it.
This page is the convention every command keeps. A test,
`apps/hexcavator/tests/it/json_convention.rs`, asks every command of the test
programs and checks each member of each answer, and a command added without
being asked there fails it.

```
hexcavator symbols --json app.exe "kind=function limit 2"
```

```json
{
  "schemaVersion": 1,
  "matchCount": 5120,
  "rowCount": 5120,
  "rows": [
    { "name": "main(int, char**)", "kind": "function", "file": 202, "vm": 202,
      "address": "0x140001000", "rva": "0x1000", "source": "C:\\app\\main.cpp", "line": 7 }
  ]
}
```

## An answer

- An answer is one object, on standard output, with a `schemaVersion`.
  (`batch` writes one for each image, one to a line.) Members may be added
  without a new version; one removed, renamed, or given another meaning has a
  new version.
- A command that takes several files (`dump`, `info`, `security`, `signature`)
  answers with `files`, a list, of one file too: each its `path`, and what is
  said of it or, if it couldn't be read, its `error`. `symbolize` answers
  likewise with `addresses`, each as it was `asked`.
- `deps`' answer is a file too: a graph saved, which `deps` opens again on
  any machine. So it has a `graphVersion` of its own, and Hexcavator reads
  every version from the first.
- What fails altogether prints nothing on standard output, and says why on
  standard error. The exit status:

  | | |
  | --- | --- |
  | 0 | It is answered. |
  | 1 | The answer is no: the files differ (`diff`), a budget isn't met, a signature doesn't verify, a library isn't found (`deps`). It is printed all the same. |
  | 2 | The command line is wrong. |
  | 3 | It couldn't be done: a file can't be read, nothing has the name given, there is no debug information. |

- What qualifies an answer (no debug information was found, and it rests on
  something else) is in `notes`, a list of sentences, there only if there are
  any. As text, they go to standard error.

## Members

- **Names** are camelCase. A list is named by what it holds (`functions`,
  `sections`). How many there are of something is its name in the singular
  and `Count` (`functionCount`): all there are, though the list has only as
  many as `--limit` asked for.
- **Addresses** are strings, `0x` and lower-case hexadecimal, since they may
  not fit a JSON number: `address` as the format's own tools show it (a PE,
  ELF, or Mach-O image's with its base), and `rva` from the image's start.
  What else is read in hexadecimal (a checksum, a word of flags) is written
  so too. An offset (`offset`, `fileOffset`) is a number.
- **Sizes** are numbers, of bytes: `file`, in the file, and `vm`, in memory;
  `size`, where only one makes sense; and what else is a size says of what
  (`paddingSize`). `bytes` is the bytes themselves, in hexadecimal; `base64`,
  in base64.
- **Places in sources** are `source`, the path as the debug information has
  it, and `line`. (In `disasm`'s listing, `sourceIndex`, into its `sources`.)
- **What a symbol is from** is its `compiland` (the object file or compile
  unit) and its `library`.
- **Two builds**: what the old one had is `old...`, and the new one,
  `new...`: `oldFile` beside `file` and `oldVm` beside `vm`; `before` and
  `after`, where each is an object. What only the new one has is `added`,
  and only the old, `removed`. A line of two listings compared is `in`
  the `"old"`, the `"new"`, or `"both"`.
- **One of a few** (`kind`, `state`, `status`, `severity`) is lower-case
  words with hyphens: `"tail-padding"`.
- **Not known**, or not there, is `null`, or the member is left out.
- A member's name means one thing, and has one type, in every answer. But for
  `old` and `new`, the values of whatever changed, and `id`, a number or a
  name.
- No member's name is data: a list of `{ "name", "value" }`, not an object
  with a member for each.

## Ways to read it

- `hexcavator serve` answers requests, a line of JSON each, without starting
  a program for each: `{ "id": 1, "args": ["symbols", "--json", "app.exe"] }`.
  `hexcavator help serve` describes it.
- `hexcavator mcp` gives an AI agent the same answers as tools.
- `--xlsx <file>` writes an answer as an Excel workbook, a sheet for each
  list in it.
- `budget` reads JSON as well, its limits named by the same convention:
  `hexcavator help budget`.
