# Windows' binary deltas

Made by [tools/msdelta/fixtures.py](../../tools/msdelta/fixtures.py): texts of
our own (`.source`, `.target`) and the deltas `CreateDeltaB` (Windows 11's
`msdelta.dll`) made of them. A case without a `.source` is made from nothing.

| Case | What it has |
| --- | --- |
| `empty`, `byte` | nothing, and one byte |
| `runs` | lengths of every form, to 70,000 |
| `text` | the default codes, copies from the target |
| `same`, `manifest`, `hashed` | copies from the source; a hash of the target |
| `codes` | one table of codes |
| `shifts` | copies near the same place in the source, and far from it |
| `tables` | several tables, each written as its difference from the last |
