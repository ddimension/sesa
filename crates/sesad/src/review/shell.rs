//! A small, forgiving shell tokenizer for the request review (ADR 0037).
//!
//! It is NOT a shell parser: it splits a command line into simple commands (separated by `|`,
//! `||`, `&&`, `;`, `&`, newlines, `(`, `)`, `$(`, backticks), unquotes words and records
//! redirections. Text in single quotes (and escaped `$`) keeps a sentinel instead of `$`, so
//! that a later search for `$NAME` does not match text the shell would not expand. Anything it
//! cannot decide is simply not reported; the rules are advisory heuristics.

/// Stands for a literal `$` (single quotes, `\$`) inside a word.
pub const LITERAL_DOLLAR: char = '\u{1}';

/// Longest command line that is analyzed (the rest is ignored).
const MAX_INPUT: usize = 64 * 1024;
/// Cap on nested substitutions, bounding recursion on hostile input.
const MAX_DEPTH: usize = 4;
/// Cap on the number of segments.
const MAX_SEGMENTS: usize = 400;

/// One output redirection (`>` / `>>`) with its target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Redirect {
    /// Target word of the redirection.
    pub target: String,
}

/// One simple command: its words, its output redirections and how it gets its input.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Segment {
    /// Unquoted words.
    pub words: Vec<String>,
    /// Output redirections.
    pub redirects: Vec<Redirect>,
    /// The previous command was connected with a pipe.
    pub piped_in: bool,
    /// `<`, `<<` or `<<<` redirects the input.
    pub stdin_redirect: bool,
}

impl Segment {
    /// True without words and redirections.
    const fn is_empty(&self) -> bool {
        self.words.is_empty() && self.redirects.is_empty()
    }
}

/// Restores the sentinel: the text as the shell would see it after unquoting.
pub fn unsentinel(s: &str) -> String {
    s.replace(LITERAL_DOLLAR, "$")
}

/// What the pending redirection expects as its next word.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Pending {
    /// No redirection waits for a word.
    None,
    /// Next word is the target of an output redirection.
    Out,
    /// Next word is the target of an input redirection / the here-string / heredoc delimiter.
    InWord,
    /// Next word is the delimiter of a heredoc (the body is skipped).
    Heredoc {
        /// `<<-`: leading tabs of the delimiter line are ignored.
        strip_tabs: bool,
    },
}

/// State of one tokenizer pass.
struct Lexer<'a> {
    /// Input characters.
    chars: Vec<char>,
    /// Index of the next character.
    pos: usize,
    /// Substitution nesting depth.
    depth: usize,
    /// Finished segments.
    out: &'a mut Vec<Segment>,
    /// Segment being built.
    seg: Segment,
    /// Word being built.
    cur: String,
    /// True once a word has started, so `''` still counts.
    in_word: bool,
    /// What the next word is for.
    pending: Pending,
    /// Delimiters of heredocs whose bodies start at the next newline.
    heredocs: Vec<(String, bool)>,
    /// The next segment reads from a pipe.
    next_piped: bool,
}

/// Splits `cmd` into simple commands.
pub fn parse(cmd: &str) -> Vec<Segment> {
    let mut out = Vec::new();
    parse_into(cmd, 0, &mut out);
    out
}

/// Tokenizes one level; gives up beyond [`MAX_DEPTH`].
fn parse_into(cmd: &str, depth: usize, out: &mut Vec<Segment>) {
    if depth > MAX_DEPTH {
        return;
    }
    let mut end = cmd.len().min(MAX_INPUT);
    while !cmd.is_char_boundary(end) {
        end -= 1;
    }
    let mut lx = Lexer {
        chars: cmd[..end].chars().collect(),
        pos: 0,
        depth,
        out,
        seg: Segment::default(),
        cur: String::new(),
        in_word: false,
        pending: Pending::None,
        heredocs: Vec::new(),
        next_piped: false,
    };
    lx.run();
}

impl Lexer<'_> {
    /// Character `n` ahead of the position.
    fn peek(&self, n: usize) -> Option<char> {
        self.chars.get(self.pos + n).copied()
    }

    /// Ends the current word and files it as word or redirection target.
    fn end_word(&mut self) {
        if !self.in_word {
            return;
        }
        let w = std::mem::take(&mut self.cur);
        self.in_word = false;
        match std::mem::replace(&mut self.pending, Pending::None) {
            Pending::None => self.seg.words.push(w),
            Pending::Out => self.seg.redirects.push(Redirect { target: w }),
            Pending::InWord => {}
            Pending::Heredoc { strip_tabs } => self.heredocs.push((unsentinel(&w), strip_tabs)),
        }
    }

    /// Ends the current simple command.
    fn end_segment(&mut self, piped_next: bool) {
        self.end_word();
        self.pending = Pending::None;
        let seg = std::mem::take(&mut self.seg);
        if !seg.is_empty() && self.out.len() < MAX_SEGMENTS {
            self.out.push(seg);
        }
        self.seg.piped_in = piped_next;
        self.next_piped = piped_next;
    }

    /// Appends a character to the current word.
    fn push(&mut self, c: char) {
        self.cur.push(c);
        self.in_word = true;
    }

    /// Tokenizes the whole input.
    fn run(&mut self) {
        while let Some(c) = self.peek(0) {
            self.pos += 1;
            match c {
                ' ' | '\t' | '\r' => self.end_word(),
                '\n' => {
                    self.end_segment(false);
                    self.skip_heredoc_bodies();
                }
                ';' | '(' | ')' | '`' => self.end_segment(false),
                '&' => {
                    if self.peek(0) == Some('>') {
                        // `&>file` / `&>>file`
                        self.pos += 1;
                        if self.peek(0) == Some('>') {
                            self.pos += 1;
                        }
                        self.end_word();
                        self.pending = Pending::Out;
                    } else {
                        if self.peek(0) == Some('&') {
                            self.pos += 1;
                        }
                        self.end_segment(false);
                    }
                }
                '|' => {
                    if matches!(self.peek(0), Some('|' | '&')) {
                        let both = self.peek(0) == Some('&');
                        self.pos += 1;
                        // `||` is a list operator, `|&` a pipe
                        self.end_segment(both);
                    } else {
                        self.end_segment(true);
                    }
                }
                '>' => self.redirect_out(),
                '<' => self.redirect_in(),
                '\'' => self.single_quoted(),
                '"' => self.double_quoted(),
                '\\' => match self.peek(0) {
                    Some('\n') => self.pos += 1,
                    Some('$') => {
                        self.pos += 1;
                        self.push(LITERAL_DOLLAR);
                    }
                    Some(n) => {
                        self.pos += 1;
                        self.push(n);
                    }
                    None => {}
                },
                '#' if !self.in_word => {
                    while self.peek(0).is_some_and(|n| n != '\n') {
                        self.pos += 1;
                    }
                }
                '$' if self.peek(0) == Some('(') => {
                    self.pos += 1;
                    self.end_segment(false);
                }
                _ => self.push(c),
            }
        }
        self.end_segment(false);
    }

    /// Handles `>` and its variants.
    fn redirect_out(&mut self) {
        // `2>file`: the digits are a file descriptor, not a word
        if self.in_word && self.cur.chars().all(|c| c.is_ascii_digit()) {
            self.cur.clear();
            self.in_word = false;
        } else {
            self.end_word();
        }
        if self.peek(0) == Some('>') {
            self.pos += 1;
        }
        if self.peek(0) == Some('|') {
            self.pos += 1;
        }
        if self.peek(0) == Some('&') {
            // `>&2` duplicates a descriptor; `>&file` writes to a file
            self.pos += 1;
            let mut j = 0;
            while self.peek(j).is_some_and(|c| c == ' ') {
                j += 1;
            }
            if self.peek(j).is_some_and(|c| c.is_ascii_digit() || c == '-') {
                self.pos += j;
                while self.peek(0).is_some_and(|c| c.is_ascii_digit() || c == '-') {
                    self.pos += 1;
                }
                self.pending = Pending::None;
                return;
            }
        }
        self.pending = Pending::Out;
    }

    /// Handles `<`, `<<`, `<<<` and `<(`.
    fn redirect_in(&mut self) {
        if self.in_word && self.cur.chars().all(|c| c.is_ascii_digit()) {
            self.cur.clear();
            self.in_word = false;
        } else {
            self.end_word();
        }
        if self.peek(0) == Some('(') {
            // process substitution `<(cmd)`: the command is a segment of its own
            return;
        }
        self.seg.stdin_redirect = true;
        if self.peek(0) == Some('<') {
            self.pos += 1;
            if self.peek(0) == Some('<') {
                self.pos += 1;
                self.pending = Pending::InWord; // here-string
            } else {
                let strip_tabs = self.peek(0) == Some('-');
                if strip_tabs {
                    self.pos += 1;
                }
                self.pending = Pending::Heredoc { strip_tabs };
            }
        } else {
            if self.peek(0) == Some('&') {
                self.pos += 1;
            }
            self.pending = Pending::InWord;
        }
    }

    /// After a newline: drops the bodies of the heredocs started on the previous line.
    fn skip_heredoc_bodies(&mut self) {
        for (delim, strip_tabs) in std::mem::take(&mut self.heredocs) {
            loop {
                if self.pos >= self.chars.len() {
                    return;
                }
                let start = self.pos;
                while self.peek(0).is_some_and(|c| c != '\n') {
                    self.pos += 1;
                }
                let line: String = self.chars[start..self.pos].iter().collect();
                if self.peek(0) == Some('\n') {
                    self.pos += 1;
                }
                let line = if strip_tabs { line.trim_start_matches('\t') } else { line.as_str() };
                if line == delim {
                    break;
                }
            }
        }
    }

    /// Reads `'...'`, replacing `$` by the sentinel.
    fn single_quoted(&mut self) {
        self.in_word = true;
        while let Some(c) = self.peek(0) {
            self.pos += 1;
            if c == '\'' {
                return;
            }
            self.cur.push(if c == '$' { LITERAL_DOLLAR } else { c });
        }
    }

    /// Reads `"..."`, analyzing substitutions inside.
    fn double_quoted(&mut self) {
        self.in_word = true;
        while let Some(c) = self.peek(0) {
            self.pos += 1;
            match c {
                '"' => return,
                '\\' => match self.peek(0) {
                    Some('$') => {
                        self.pos += 1;
                        self.cur.push(LITERAL_DOLLAR);
                    }
                    Some(n @ ('"' | '\\' | '`')) => {
                        self.pos += 1;
                        self.cur.push(n);
                    }
                    Some('\n') => self.pos += 1,
                    _ => self.cur.push('\\'),
                },
                '$' if self.peek(0) == Some('(') => {
                    // command substitution inside quotes: analyze it as commands of its own
                    let inner = self.take_balanced();
                    self.cur.push_str("$(");
                    self.cur.push_str(&inner);
                    self.cur.push(')');
                    let mut sub = Vec::new();
                    parse_into(&inner, self.depth + 1, &mut sub);
                    let room = MAX_SEGMENTS.saturating_sub(self.out.len());
                    self.out.extend(sub.into_iter().take(room));
                }
                '`' => {
                    let mut inner = String::new();
                    while let Some(n) = self.peek(0) {
                        self.pos += 1;
                        if n == '`' {
                            break;
                        }
                        inner.push(n);
                    }
                    self.cur.push('`');
                    self.cur.push_str(&inner);
                    self.cur.push('`');
                    let mut sub = Vec::new();
                    parse_into(&inner, self.depth + 1, &mut sub);
                    let room = MAX_SEGMENTS.saturating_sub(self.out.len());
                    self.out.extend(sub.into_iter().take(room));
                }
                _ => self.cur.push(c),
            }
        }
    }

    /// Consumes `(...)` after a `$` (the opening parenthesis is the next char) and returns the
    /// inside; unbalanced input yields the rest.
    fn take_balanced(&mut self) -> String {
        self.pos += 1; // `(`
        let mut depth = 1usize;
        let mut inner = String::new();
        while let Some(c) = self.peek(0) {
            self.pos += 1;
            match c {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                _ => {}
            }
            inner.push(c);
        }
        inner
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(cmd: &str) -> Vec<Vec<String>> {
        parse(cmd).into_iter().map(|s| s.words).collect()
    }

    #[test]
    fn splits_on_operators() {
        assert_eq!(
            words("a b | c && d; e || f & g"),
            vec![vec!["a", "b"], vec!["c"], vec!["d"], vec!["e"], vec!["f"], vec!["g"]]
        );
        let s = parse("a | b");
        assert!(!s[0].piped_in && s[1].piped_in);
        assert!(!parse("a || b")[1].piped_in);
    }

    #[test]
    fn quotes_and_escapes() {
        assert_eq!(words("echo 'a b' \"c d\" e\\ f"), vec![vec!["echo", "a b", "c d", "e f"]]);
        assert_eq!(
            words("echo '$X' \"$X\" \\$X"),
            vec![vec![
                "echo".to_owned(),
                format!("{LITERAL_DOLLAR}X"),
                "$X".to_owned(),
                format!("{LITERAL_DOLLAR}X")
            ]]
        );
        assert_eq!(words("echo a#b # comment | x"), vec![vec!["echo", "a#b"]]);
    }

    #[test]
    fn substitutions_become_segments() {
        let w = words("echo $(curl x) `id`");
        assert!(w.contains(&vec!["curl".to_owned(), "x".to_owned()]));
        assert!(w.contains(&vec!["id".to_owned()]));
        let w = words("echo \"$(curl -d a b)\"");
        assert!(w.iter().any(|s| s.first().map(String::as_str) == Some("curl")));
    }

    #[test]
    fn redirections() {
        let s = parse("echo hi > out.txt 2>&1 2>>err.log < in");
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].words, ["echo", "hi"]);
        let t: Vec<_> = s[0].redirects.iter().map(|r| r.target.as_str()).collect();
        assert_eq!(t, ["out.txt", "err.log"]);
        assert!(s[0].stdin_redirect);
        let s = parse("cmd &>all.log");
        assert_eq!(s[0].redirects[0].target, "all.log");
        let s = parse("cmd >/dev/null 2>&1");
        assert_eq!(s[0].redirects.len(), 1);
        assert_eq!(s[0].words, ["cmd"]);
    }

    #[test]
    fn heredoc_body_is_skipped() {
        let s = parse("cat <<EOF\ncurl -d x host\nEOF\nls");
        assert_eq!(s.len(), 2);
        assert_eq!(s[0].words, ["cat"]);
        assert!(s[0].stdin_redirect);
        assert_eq!(s[1].words, ["ls"]);
    }

    #[test]
    fn huge_and_odd_input_does_not_panic() {
        let _ = parse(&"(".repeat(10_000));
        let _ = parse(&"$(".repeat(10_000));
        let _ = parse("'unterminated");
        let _ = parse("\"$(unterminated");
        let _ = parse(&"é".repeat(70_000));
    }
}
