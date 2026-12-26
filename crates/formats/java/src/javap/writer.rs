//! javap's line writer.

/// javap's line writer: indentation two spaces a level, spaces held until
/// something follows them (no line ends with one), and comments set at
/// column 40 past the indentation.
pub(super) struct Writer {
    pub(super) out: String,
    line: String,
    /// The line's length in UTF-16 units, as Java counts it.
    line_len: usize,
    pending: usize,
    indent: usize,
}

const INDENT_WIDTH: usize = 2;

const TAB_COLUMN: usize = 40;

impl Writer {
    pub(super) fn new() -> Self {
        Self {
            out: String::new(),
            line: String::new(),
            line_len: 0,
            pending: 0,
            indent: 0,
        }
    }

    pub(super) fn print(&mut self, s: &str) {
        for c in s.chars() {
            match c {
                ' ' => self.pending += 1,
                '\n' => self.println(),
                _ => {
                    if self.line.is_empty() {
                        self.pending += self.indent * INDENT_WIDTH;
                    }
                    for _ in 0..self.pending {
                        self.line.push(' ');
                    }
                    self.line_len += self.pending;
                    self.pending = 0;
                    self.line.push(c);
                    self.line_len += c.len_utf16();
                }
            }
        }
    }

    pub(super) fn println(&mut self) {
        self.pending = 0;
        self.out.push_str(&self.line);
        self.out.push('\n');
        self.line.clear();
        self.line_len = 0;
    }

    pub(super) fn line(&mut self, s: &str) {
        self.print(s);
        self.println();
    }

    pub(super) fn tab(&mut self) {
        let col = self.indent * INDENT_WIDTH + TAB_COLUMN;
        // (As javap's: the line so far, its indentation included once it
        // holds anything, and not the spaces held.)
        let len = self.line_len;
        self.pending += if col <= len { 1 } else { col - len };
    }

    pub(super) fn indent(&mut self, by: isize) {
        self.indent = self.indent.saturating_add_signed(by);
    }
}
