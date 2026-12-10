//! Clean-room lexer, parser, and AST for Patina temporal and safety rule queries.
//!
//! Supported forms:
//! - Safety (`never <expr>`, `always <expr>`) and liveness (`eventually <expr>`).
//! - Event atoms with typed attribute predicates & `$var` bindings:
//!   `wal.commit{@tx: $t, @ok: true}`, `wal.write{size >= 4096}`.
//! - Boolean connectives: `and` (`&&`), `or` (`||`), `not` (`!`), `->`.
//! - Temporal operators:
//!   - `once(expr)` / `once(expr, <= 50ms)`
//!   - `since(hold, trigger)` / `since(hold, trigger, >= 100ms)`
//!   - `within 100ms target` (inside `always trigger -> within 100ms target` or `never trigger unless within 100ms target`)
//!   - `A after B`, `A before B`, `A unless B`.

use crate::error::Error;
use crate::value::{Value, parse_duration_ns};
use serde::{Deserialize, Serialize};

/// Top-level rule quantifier mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleMode {
    Never,
    Always,
    Eventually,
}

impl RuleMode {
    pub fn as_str(self) -> &'static str {
        match self {
            RuleMode::Never => "never",
            RuleMode::Always => "always",
            RuleMode::Eventually => "eventually",
        }
    }
}

/// Inline rule kinds emitted by guest SDKs (`OP_REGISTER` / `HYP_RIG_SOCKET`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum InlineKind {
    Always,
    Sometimes,
    Unreachable,
    Deadline,
}

impl InlineKind {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "always" => Some(InlineKind::Always),
            "sometimes" | "reachable" => Some(InlineKind::Sometimes),
            "unreachable" => Some(InlineKind::Unreachable),
            "deadline" => Some(InlineKind::Deadline),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            InlineKind::Always => "always",
            InlineKind::Sometimes => "sometimes",
            InlineKind::Unreachable => "unreachable",
            InlineKind::Deadline => "deadline",
        }
    }
}

/// Comparison operator for attribute predicates and duration bounds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CmpOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

impl CmpOp {
    pub fn matches_u64(self, lhs: u64, rhs: u64) -> bool {
        match self {
            CmpOp::Eq => lhs == rhs,
            CmpOp::Ne => lhs != rhs,
            CmpOp::Lt => lhs < rhs,
            CmpOp::Le => lhs <= rhs,
            CmpOp::Gt => lhs > rhs,
            CmpOp::Ge => lhs >= rhs,
        }
    }

    pub fn matches_value(self, lhs: &Value, rhs: &Value) -> bool {
        match self {
            CmpOp::Eq => lhs == rhs,
            CmpOp::Ne => lhs != rhs,
            CmpOp::Lt | CmpOp::Le | CmpOp::Gt | CmpOp::Ge => match (lhs, rhs) {
                (Value::Int(a), Value::Int(b)) => match self {
                    CmpOp::Lt => a < b,
                    CmpOp::Le => a <= b,
                    CmpOp::Gt => a > b,
                    CmpOp::Ge => a >= b,
                    _ => unreachable!(),
                },
                (Value::Str(a), Value::Str(b)) => match self {
                    CmpOp::Lt => a < b,
                    CmpOp::Le => a <= b,
                    CmpOp::Gt => a > b,
                    CmpOp::Ge => a >= b,
                    _ => unreachable!(),
                },
                _ => false,
            },
        }
    }
}

/// Duration bound attached to `once(...)` or `since(...)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimeBound {
    pub op: CmpOp,
    pub ns: u64,
}

/// Right-hand operand of an attribute predicate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Operand {
    Literal(Value),
    Var(String),
}

/// One attribute constraint inside `event.kind{...}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttrPred {
    pub attr: String,
    pub op: CmpOp,
    pub rhs: Operand,
}

/// An event pattern matching a trace event kind and attribute predicates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EventPattern {
    pub kind: String,
    pub preds: Vec<AttrPred>,
}

/// Parsed formula AST (before lowering to executable monitor rules).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Expr {
    Atom(EventPattern),
    Not(Box<Expr>),
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
    Implies(Box<Expr>, Box<Expr>),
    After(Box<Expr>, Box<Expr>),
    Before(Box<Expr>, Box<Expr>),
    Unless(Box<Expr>, Box<Expr>),
    Within {
        deadline_ns: u64,
        target: Box<Expr>,
    },
    Once {
        inner: Box<Expr>,
        bound: Option<TimeBound>,
    },
    Since {
        hold: Box<Expr>,
        trigger: Box<Expr>,
        bound: Option<TimeBound>,
    },
}

/// Compiled, lowered temporal rule ready for deterministic trace evaluation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CompiledFormula {
    /// Safety or liveness check over a past-time/state formula:
    /// - `RuleMode::Never`: violated whenever `formula` evaluates to true.
    /// - `RuleMode::Eventually`: reached if `formula` evaluates to true at least once.
    Formula(PastFormula),
    /// Bounded future response (`always trigger -> within D target` / `never trigger unless within D target`):
    /// whenever `trigger` matches at `t0` with bindings `B`, `target` must match under `B`
    /// at some `t1` in `[t0, t0 + deadline_ns]` before trace end.
    WithinResponse {
        trigger: PastFormula,
        target: PastFormula,
        deadline_ns: u64,
    },
}

/// Lowered past-time / instantaneous formula with unique state-slot IDs for `Once` and `Since`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PastFormula {
    Atom(EventPattern),
    Not(Box<PastFormula>),
    And(Box<PastFormula>, Box<PastFormula>),
    Or(Box<PastFormula>, Box<PastFormula>),
    Once {
        node_id: usize,
        inner: Box<PastFormula>,
        bound: Option<TimeBound>,
    },
    Since {
        node_id: usize,
        hold: Box<PastFormula>,
        trigger: Box<PastFormula>,
        bound: Option<TimeBound>,
    },
}

impl PastFormula {
    /// Collect all `EventPattern` atoms referenced by this formula.
    pub fn visit_atoms(&self, f: &mut impl FnMut(&EventPattern)) {
        match self {
            PastFormula::Atom(p) => f(p),
            PastFormula::Not(a) | PastFormula::Once { inner: a, .. } => a.visit_atoms(f),
            PastFormula::And(a, b)
            | PastFormula::Or(a, b)
            | PastFormula::Since {
                hold: a,
                trigger: b,
                ..
            } => {
                a.visit_atoms(f);
                b.visit_atoms(f);
            }
        }
    }
}

impl CompiledFormula {
    pub fn visit_atoms(&self, f: &mut impl FnMut(&EventPattern)) {
        match self {
            CompiledFormula::Formula(p) => p.visit_atoms(f),
            CompiledFormula::WithinResponse {
                trigger, target, ..
            } => {
                trigger.visit_atoms(f);
                target.visit_atoms(f);
            }
        }
    }
}

/// A compiled rule with metadata, lowered formula, and state slot counts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompiledRule {
    pub id: String,
    pub description: String,
    pub origin: String,
    /// Original user-facing mode (`always`, `never`, `eventually`).
    pub mode: RuleMode,
    /// Evaluation mode after lowering (`Never` for safety rules, `Eventually` for reachability).
    pub eval_mode: RuleMode,
    pub body: CompiledFormula,
    pub once_slots: usize,
    pub since_slots: usize,
}

/// Build a compiled inline rule matching the Patina / Hyp inline rule semantics.
pub fn compile_inline_rule(
    id: &str,
    kind: InlineKind,
    deadline_ns: u64,
) -> Result<CompiledRule, Error> {
    if id.is_empty() {
        return Err(Error::Manifest("inline rule id cannot be empty".into()));
    }
    match kind {
        InlineKind::Always => {
            let pat = EventPattern {
                kind: id.to_string(),
                preds: vec![AttrPred {
                    attr: "hyp.cond".into(),
                    op: CmpOp::Eq,
                    rhs: Operand::Literal(Value::Bool(false)),
                }],
            };
            Ok(CompiledRule {
                id: id.to_string(),
                description: format!("inline always({id})"),
                origin: "inline".into(),
                mode: RuleMode::Never,
                eval_mode: RuleMode::Never,
                body: CompiledFormula::Formula(PastFormula::Atom(pat)),
                once_slots: 0,
                since_slots: 0,
            })
        }
        InlineKind::Sometimes => {
            let pat = EventPattern {
                kind: id.to_string(),
                preds: vec![AttrPred {
                    attr: "hyp.cond".into(),
                    op: CmpOp::Eq,
                    rhs: Operand::Literal(Value::Bool(true)),
                }],
            };
            Ok(CompiledRule {
                id: id.to_string(),
                description: format!("inline sometimes({id})"),
                origin: "inline".into(),
                mode: RuleMode::Eventually,
                eval_mode: RuleMode::Eventually,
                body: CompiledFormula::Formula(PastFormula::Atom(pat)),
                once_slots: 0,
                since_slots: 0,
            })
        }
        InlineKind::Unreachable => {
            let pat = EventPattern {
                kind: id.to_string(),
                preds: vec![],
            };
            Ok(CompiledRule {
                id: id.to_string(),
                description: format!("inline unreachable({id})"),
                origin: "inline".into(),
                mode: RuleMode::Never,
                eval_mode: RuleMode::Never,
                body: CompiledFormula::Formula(PastFormula::Atom(pat)),
                once_slots: 0,
                since_slots: 0,
            })
        }
        InlineKind::Deadline => {
            if deadline_ns == 0 || deadline_ns > i64::MAX as u64 {
                return Err(Error::InvalidDeadline {
                    rule: id.to_string(),
                    message: format!(
                        "deadline_ns must be in 1..={} (got {deadline_ns})",
                        i64::MAX
                    ),
                });
            }
            let start_pat = EventPattern {
                kind: format!("{id}.start"),
                preds: vec![AttrPred {
                    attr: "key".into(),
                    op: CmpOp::Eq,
                    rhs: Operand::Var("k".into()),
                }],
            };
            let done_pat = EventPattern {
                kind: format!("{id}.done"),
                preds: vec![AttrPred {
                    attr: "key".into(),
                    op: CmpOp::Eq,
                    rhs: Operand::Var("k".into()),
                }],
            };
            let since = PastFormula::Since {
                node_id: 0,
                hold: Box::new(PastFormula::Not(Box::new(PastFormula::Atom(
                    done_pat.clone(),
                )))),
                trigger: Box::new(PastFormula::And(
                    Box::new(PastFormula::Atom(start_pat)),
                    Box::new(PastFormula::Not(Box::new(PastFormula::Atom(done_pat)))),
                )),
                bound: Some(TimeBound {
                    op: CmpOp::Ge,
                    ns: deadline_ns,
                }),
            };
            Ok(CompiledRule {
                id: id.to_string(),
                description: format!("inline deadline({id}, {deadline_ns}ns)"),
                origin: "inline".into(),
                mode: RuleMode::Never,
                eval_mode: RuleMode::Never,
                body: CompiledFormula::Formula(since),
                once_slots: 0,
                since_slots: 1,
            })
        }
    }
}

/// Parse a complete query string (`never ...`, `always ...`, `eventually ...`) and lower it.
pub fn parse_and_compile_query(
    id: &str,
    description: &str,
    origin: &str,
    explicit_mode: Option<RuleMode>,
    src: &str,
) -> Result<CompiledRule, Error> {
    let tokens = lex(id, src)?;
    let mut parser = Parser::new(id, &tokens);
    let (mode, expr) = parser.parse_rule(explicit_mode)?;
    lower_rule(id, description, origin, mode, expr)
}

// ---------------------------------------------------------------------------
// Lexer
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
enum TokKind {
    Ident(String),
    Var(String),
    Str(String),
    Int(i64),
    Duration(u64),
    At,
    Colon,
    Comma,
    LParen,
    RParen,
    LBrace,
    RBrace,
    Arrow,
    EqEq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Bang,
    AndAnd,
    OrOr,
}

#[derive(Clone, Debug)]
struct Token {
    kind: TokKind,
    pos: usize,
}

fn lex(rule: &str, src: &str) -> Result<Vec<Token>, Error> {
    let bytes = src.as_bytes();
    let mut i = 0usize;
    let mut out = Vec::new();

    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        // Line comment (`# ...` or `// ...`)
        if b == b'#' || (b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/') {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }

        let pos = i;
        match b {
            b'@' => {
                out.push(Token {
                    kind: TokKind::At,
                    pos,
                });
                i += 1;
            }
            b':' => {
                out.push(Token {
                    kind: TokKind::Colon,
                    pos,
                });
                i += 1;
            }
            b',' => {
                out.push(Token {
                    kind: TokKind::Comma,
                    pos,
                });
                i += 1;
            }
            b'(' => {
                out.push(Token {
                    kind: TokKind::LParen,
                    pos,
                });
                i += 1;
            }
            b')' => {
                out.push(Token {
                    kind: TokKind::RParen,
                    pos,
                });
                i += 1;
            }
            b'{' => {
                out.push(Token {
                    kind: TokKind::LBrace,
                    pos,
                });
                i += 1;
            }
            b'}' => {
                out.push(Token {
                    kind: TokKind::RBrace,
                    pos,
                });
                i += 1;
            }
            b'-' if i + 1 < bytes.len() && bytes[i + 1] == b'>' => {
                out.push(Token {
                    kind: TokKind::Arrow,
                    pos,
                });
                i += 2;
            }
            b'=' if i + 1 < bytes.len() && bytes[i + 1] == b'=' => {
                out.push(Token {
                    kind: TokKind::EqEq,
                    pos,
                });
                i += 2;
            }
            b'!' if i + 1 < bytes.len() && bytes[i + 1] == b'=' => {
                out.push(Token {
                    kind: TokKind::Ne,
                    pos,
                });
                i += 2;
            }
            b'!' => {
                out.push(Token {
                    kind: TokKind::Bang,
                    pos,
                });
                i += 1;
            }
            b'<' if i + 1 < bytes.len() && bytes[i + 1] == b'=' => {
                out.push(Token {
                    kind: TokKind::Le,
                    pos,
                });
                i += 2;
            }
            b'<' => {
                out.push(Token {
                    kind: TokKind::Lt,
                    pos,
                });
                i += 1;
            }
            b'>' if i + 1 < bytes.len() && bytes[i + 1] == b'=' => {
                out.push(Token {
                    kind: TokKind::Ge,
                    pos,
                });
                i += 2;
            }
            b'>' => {
                out.push(Token {
                    kind: TokKind::Gt,
                    pos,
                });
                i += 1;
            }
            b'&' if i + 1 < bytes.len() && bytes[i + 1] == b'&' => {
                out.push(Token {
                    kind: TokKind::AndAnd,
                    pos,
                });
                i += 2;
            }
            b'|' if i + 1 < bytes.len() && bytes[i + 1] == b'|' => {
                out.push(Token {
                    kind: TokKind::OrOr,
                    pos,
                });
                i += 2;
            }
            b'$' => {
                i += 1;
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                if i == start {
                    return Err(Error::parse(rule, pos, "expected variable name after `$`"));
                }
                out.push(Token {
                    kind: TokKind::Var(src[start..i].to_string()),
                    pos,
                });
            }
            b'"' | b'\'' => {
                let quote = b;
                i += 1;
                let mut s = String::new();
                let mut closed = false;
                while i < bytes.len() {
                    let c = bytes[i];
                    if c == quote {
                        i += 1;
                        closed = true;
                        break;
                    }
                    if c == b'\\' {
                        i += 1;
                        if i >= bytes.len() {
                            return Err(Error::parse(rule, pos, "unterminated escape sequence"));
                        }
                        match bytes[i] {
                            b'n' => s.push('\n'),
                            b'r' => s.push('\r'),
                            b't' => s.push('\t'),
                            b'\\' => s.push('\\'),
                            b'"' => s.push('"'),
                            b'\'' => s.push('\''),
                            other => {
                                return Err(Error::parse(
                                    rule,
                                    i,
                                    format!("unsupported escape `\\{}`", other as char),
                                ));
                            }
                        }
                        i += 1;
                    } else {
                        let ch = src[i..].chars().next().unwrap();
                        s.push(ch);
                        i += ch.len_utf8();
                    }
                }
                if !closed {
                    return Err(Error::parse(rule, pos, "unterminated string literal"));
                }
                out.push(Token {
                    kind: TokKind::Str(s),
                    pos,
                });
            }
            b'0'..=b'9' => {
                let start = i;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
                // Check if followed by duration unit letters (e.g. `100ms`, `1m30s`, `50us`).
                if i < bytes.len() && (bytes[i].is_ascii_alphabetic() || bytes[i] >= 0x80) {
                    while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] >= 0x80)
                    {
                        i += 1;
                    }
                    let ns = parse_duration_ns(&src[start..i])
                        .map_err(|m| Error::parse(rule, pos, m))?;
                    out.push(Token {
                        kind: TokKind::Duration(ns),
                        pos,
                    });
                } else {
                    let n: i64 = src[start..i]
                        .parse()
                        .map_err(|_| Error::parse(rule, pos, "integer literal out of i64 range"))?;
                    out.push(Token {
                        kind: TokKind::Int(n),
                        pos,
                    });
                }
            }
            b'-' if i + 1 < bytes.len() && bytes[i + 1].is_ascii_digit() => {
                let start = i;
                i += 1;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
                let n: i64 = src[start..i]
                    .parse()
                    .map_err(|_| Error::parse(rule, pos, "integer literal out of i64 range"))?;
                out.push(Token {
                    kind: TokKind::Int(n),
                    pos,
                });
            }
            c if c.is_ascii_alphabetic() || c == b'_' => {
                let start = i;
                while i < bytes.len() {
                    let ch = bytes[i];
                    if ch.is_ascii_alphanumeric()
                        || ch == b'_'
                        || ch == b'.'
                        || (ch == b'-'
                            && i + 1 < bytes.len()
                            && bytes[i + 1] != b'>'
                            && (bytes[i + 1].is_ascii_alphanumeric() || bytes[i + 1] == b'_'))
                    {
                        i += 1;
                    } else {
                        break;
                    }
                }
                out.push(Token {
                    kind: TokKind::Ident(src[start..i].to_string()),
                    pos,
                });
            }
            other => {
                return Err(Error::parse(
                    rule,
                    pos,
                    format!("unexpected character `{}`", other as char),
                ));
            }
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Recursive-descent parser
// ---------------------------------------------------------------------------

struct Parser<'a> {
    rule: &'a str,
    tokens: &'a [Token],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(rule: &'a str, tokens: &'a [Token]) -> Self {
        Self {
            rule,
            tokens,
            pos: 0,
        }
    }

    fn peek(&self) -> Option<&'a Token> {
        self.tokens.get(self.pos)
    }

    fn peek_offset(&self) -> usize {
        self.peek()
            .map(|t| t.pos)
            .or_else(|| self.tokens.last().map(|t| t.pos + 1))
            .unwrap_or(0)
    }

    fn next(&mut self) -> Option<&'a Token> {
        let t = self.tokens.get(self.pos)?;
        self.pos += 1;
        Some(t)
    }

    fn peek_kw(&self, kw: &str) -> bool {
        matches!(self.peek(), Some(Token { kind: TokKind::Ident(s), .. }) if s == kw)
    }

    fn eat_kw(&mut self, kw: &str) -> bool {
        if self.peek_kw(kw) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn expect(&mut self, want: &TokKind, desc: &str) -> Result<(), Error> {
        match self.next() {
            Some(tok) if &tok.kind == want => Ok(()),
            Some(tok) => Err(Error::parse(
                self.rule,
                tok.pos,
                format!("expected {desc}, found {:?}", tok.kind),
            )),
            None => Err(Error::parse(
                self.rule,
                self.peek_offset(),
                format!("expected {desc}, found end of query"),
            )),
        }
    }

    fn parse_rule(&mut self, explicit_mode: Option<RuleMode>) -> Result<(RuleMode, Expr), Error> {
        let mode = if self.eat_kw("never") {
            RuleMode::Never
        } else if self.eat_kw("always") {
            RuleMode::Always
        } else if self.eat_kw("eventually") {
            RuleMode::Eventually
        } else if let Some(m) = explicit_mode {
            m
        } else {
            return Err(Error::parse(
                self.rule,
                self.peek_offset(),
                "rule must start with `never`, `always`, or `eventually`",
            ));
        };
        let expr = self.parse_implies()?;
        if let Some(tok) = self.peek() {
            return Err(Error::parse(
                self.rule,
                tok.pos,
                format!("unexpected trailing token `{:?}`", tok.kind),
            ));
        }
        Ok((mode, expr))
    }

    fn parse_implies(&mut self) -> Result<Expr, Error> {
        let lhs = self.parse_unless()?;
        if matches!(
            self.peek(),
            Some(Token {
                kind: TokKind::Arrow,
                ..
            })
        ) {
            self.next();
            let rhs = self.parse_implies()?;
            Ok(Expr::Implies(Box::new(lhs), Box::new(rhs)))
        } else {
            Ok(lhs)
        }
    }

    fn parse_unless(&mut self) -> Result<Expr, Error> {
        let mut lhs = self.parse_or()?;
        while self.eat_kw("unless") {
            let rhs = self.parse_or()?;
            lhs = Expr::Unless(Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_or(&mut self) -> Result<Expr, Error> {
        let mut lhs = self.parse_and()?;
        while self.eat_kw("or")
            || matches!(
                self.peek(),
                Some(Token {
                    kind: TokKind::OrOr,
                    ..
                })
            )
        {
            if matches!(
                self.peek(),
                Some(Token {
                    kind: TokKind::OrOr,
                    ..
                })
            ) {
                self.next();
            }
            let rhs = self.parse_and()?;
            lhs = Expr::Or(Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_and(&mut self) -> Result<Expr, Error> {
        let mut lhs = self.parse_order()?;
        while self.eat_kw("and")
            || matches!(
                self.peek(),
                Some(Token {
                    kind: TokKind::AndAnd,
                    ..
                })
            )
        {
            if matches!(
                self.peek(),
                Some(Token {
                    kind: TokKind::AndAnd,
                    ..
                })
            ) {
                self.next();
            }
            let rhs = self.parse_order()?;
            lhs = Expr::And(Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_order(&mut self) -> Result<Expr, Error> {
        let mut lhs = self.parse_prefix()?;
        loop {
            if self.eat_kw("after") {
                let rhs = self.parse_prefix()?;
                lhs = Expr::After(Box::new(lhs), Box::new(rhs));
            } else if self.eat_kw("before") {
                let rhs = self.parse_prefix()?;
                lhs = Expr::Before(Box::new(lhs), Box::new(rhs));
            } else {
                break;
            }
        }
        Ok(lhs)
    }

    fn parse_prefix(&mut self) -> Result<Expr, Error> {
        if self.eat_kw("not") {
            let inner = self.parse_prefix()?;
            return Ok(Expr::Not(Box::new(inner)));
        }
        if matches!(
            self.peek(),
            Some(Token {
                kind: TokKind::Bang,
                ..
            })
        ) {
            self.next();
            let inner = self.parse_prefix()?;
            return Ok(Expr::Not(Box::new(inner)));
        }
        if self.eat_kw("within") {
            let pos = self.peek_offset();
            let deadline_ns = match self.next() {
                Some(Token {
                    kind: TokKind::Duration(ns),
                    ..
                }) => *ns,
                _ => {
                    return Err(Error::parse(
                        self.rule,
                        pos,
                        "expected duration literal after `within` (e.g. `within 100ms ...`)",
                    ));
                }
            };
            let target = self.parse_prefix()?;
            return Ok(Expr::Within {
                deadline_ns,
                target: Box::new(target),
            });
        }
        self.parse_primary()
    }

    fn parse_primary(&mut self) -> Result<Expr, Error> {
        let Some(tok) = self.peek() else {
            return Err(Error::parse(
                self.rule,
                self.peek_offset(),
                "expected expression, found end of query",
            ));
        };
        match &tok.kind {
            TokKind::LParen => {
                self.next();
                let inner = self.parse_implies()?;
                self.expect(&TokKind::RParen, "`)`")?;
                Ok(inner)
            }
            TokKind::Ident(name) if name == "once" => {
                self.next();
                self.expect(&TokKind::LParen, "`(` after `once`")?;
                let inner = self.parse_implies()?;
                let bound = if matches!(
                    self.peek(),
                    Some(Token {
                        kind: TokKind::Comma,
                        ..
                    })
                ) {
                    self.next();
                    Some(self.parse_time_bound()?)
                } else {
                    None
                };
                self.expect(&TokKind::RParen, "`)` closing `once(...)`")?;
                Ok(Expr::Once {
                    inner: Box::new(inner),
                    bound,
                })
            }
            TokKind::Ident(name) if name == "since" => {
                self.next();
                self.expect(&TokKind::LParen, "`(` after `since`")?;
                let hold = self.parse_implies()?;
                self.expect(&TokKind::Comma, "`,` after first argument of `since`")?;
                let trigger = self.parse_implies()?;
                let bound = if matches!(
                    self.peek(),
                    Some(Token {
                        kind: TokKind::Comma,
                        ..
                    })
                ) {
                    self.next();
                    Some(self.parse_time_bound()?)
                } else {
                    None
                };
                self.expect(&TokKind::RParen, "`)` closing `since(...)`")?;
                Ok(Expr::Since {
                    hold: Box::new(hold),
                    trigger: Box::new(trigger),
                    bound,
                })
            }
            TokKind::Ident(name) => {
                let kind = name.clone();
                self.next();
                let preds = if matches!(
                    self.peek(),
                    Some(Token {
                        kind: TokKind::LBrace,
                        ..
                    })
                ) {
                    self.parse_pred_block()?
                } else {
                    vec![]
                };
                Ok(Expr::Atom(EventPattern { kind, preds }))
            }
            other => Err(Error::parse(
                self.rule,
                tok.pos,
                format!("unexpected token `{other:?}` in expression"),
            )),
        }
    }

    fn parse_time_bound(&mut self) -> Result<TimeBound, Error> {
        let pos = self.peek_offset();
        let op = match self.next() {
            Some(Token {
                kind: TokKind::Ge, ..
            }) => CmpOp::Ge,
            Some(Token {
                kind: TokKind::Gt, ..
            }) => CmpOp::Gt,
            Some(Token {
                kind: TokKind::Le, ..
            }) => CmpOp::Le,
            Some(Token {
                kind: TokKind::Lt, ..
            }) => CmpOp::Lt,
            Some(Token {
                kind: TokKind::EqEq,
                ..
            }) => CmpOp::Eq,
            _ => {
                return Err(Error::parse(
                    self.rule,
                    pos,
                    "expected comparison operator (`>=`, `>`, `<=`, `<`, `==`) before duration",
                ));
            }
        };
        let dpos = self.peek_offset();
        let ns = match self.next() {
            Some(Token {
                kind: TokKind::Duration(ns),
                ..
            }) => *ns,
            _ => {
                return Err(Error::parse(
                    self.rule,
                    dpos,
                    "expected duration literal (e.g. `100ms`, `2s`)",
                ));
            }
        };
        Ok(TimeBound { op, ns })
    }

    fn parse_pred_block(&mut self) -> Result<Vec<AttrPred>, Error> {
        self.expect(&TokKind::LBrace, "`{`")?;
        let mut preds = Vec::new();
        while !matches!(
            self.peek(),
            Some(Token {
                kind: TokKind::RBrace,
                ..
            })
        ) {
            if matches!(
                self.peek(),
                Some(Token {
                    kind: TokKind::At,
                    ..
                })
            ) {
                self.next();
            }
            let attr_pos = self.peek_offset();
            let attr = match self.next() {
                Some(Token {
                    kind: TokKind::Ident(s),
                    ..
                }) => s.clone(),
                _ => {
                    return Err(Error::parse(
                        self.rule,
                        attr_pos,
                        "expected attribute name inside `{...}`",
                    ));
                }
            };
            let op_pos = self.peek_offset();
            let op = match self.next() {
                Some(Token {
                    kind: TokKind::Colon | TokKind::EqEq,
                    ..
                }) => CmpOp::Eq,
                Some(Token {
                    kind: TokKind::Ne, ..
                }) => CmpOp::Ne,
                Some(Token {
                    kind: TokKind::Lt, ..
                }) => CmpOp::Lt,
                Some(Token {
                    kind: TokKind::Le, ..
                }) => CmpOp::Le,
                Some(Token {
                    kind: TokKind::Gt, ..
                }) => CmpOp::Gt,
                Some(Token {
                    kind: TokKind::Ge, ..
                }) => CmpOp::Ge,
                _ => {
                    return Err(Error::parse(
                        self.rule,
                        op_pos,
                        "expected `:`, `==`, `!=`, `<`, `<=`, `>`, or `>=` after attribute name",
                    ));
                }
            };
            let val_pos = self.peek_offset();
            let rhs = match self.next() {
                Some(Token {
                    kind: TokKind::Var(v),
                    ..
                }) => Operand::Var(v.clone()),
                Some(Token {
                    kind: TokKind::Str(s),
                    ..
                }) => Operand::Literal(Value::Str(s.clone())),
                Some(Token {
                    kind: TokKind::Int(n),
                    ..
                }) => Operand::Literal(Value::Int(*n)),
                Some(Token {
                    kind: TokKind::Ident(b),
                    ..
                }) if b == "true" => Operand::Literal(Value::Bool(true)),
                Some(Token {
                    kind: TokKind::Ident(b),
                    ..
                }) if b == "false" => Operand::Literal(Value::Bool(false)),
                _ => {
                    return Err(Error::parse(
                        self.rule,
                        val_pos,
                        "expected `$var`, string, integer, or bool value",
                    ));
                }
            };
            preds.push(AttrPred { attr, op, rhs });
            if matches!(
                self.peek(),
                Some(Token {
                    kind: TokKind::Comma,
                    ..
                })
            ) {
                self.next();
            } else {
                break;
            }
        }
        self.expect(&TokKind::RBrace, "`}`")?;
        Ok(preds)
    }
}

// ---------------------------------------------------------------------------
// Lowering AST -> CompiledRule
// ---------------------------------------------------------------------------

struct Lowerer<'a> {
    rule: &'a str,
    once_slots: usize,
    since_slots: usize,
}

impl<'a> Lowerer<'a> {
    fn lower_past(&mut self, expr: Expr) -> Result<PastFormula, Error> {
        match expr {
            Expr::Atom(pat) => Ok(PastFormula::Atom(pat)),
            Expr::Not(e) => Ok(PastFormula::Not(Box::new(self.lower_past(*e)?))),
            Expr::And(a, b) => Ok(PastFormula::And(
                Box::new(self.lower_past(*a)?),
                Box::new(self.lower_past(*b)?),
            )),
            Expr::Or(a, b) => Ok(PastFormula::Or(
                Box::new(self.lower_past(*a)?),
                Box::new(self.lower_past(*b)?),
            )),
            Expr::Implies(a, b) => {
                // `P -> Q` as a boolean formula is `(not P) or Q`
                let p = self.lower_past(*a)?;
                let q = self.lower_past(*b)?;
                Ok(PastFormula::Or(
                    Box::new(PastFormula::Not(Box::new(p))),
                    Box::new(q),
                ))
            }
            Expr::After(a, b) => {
                let pa = self.lower_past(*a)?;
                let pb = self.lower_past(*b)?;
                let id = self.once_slots;
                self.once_slots += 1;
                Ok(PastFormula::And(
                    Box::new(pa),
                    Box::new(PastFormula::Once {
                        node_id: id,
                        inner: Box::new(pb),
                        bound: None,
                    }),
                ))
            }
            Expr::Before(a, b) => {
                let pa = self.lower_past(*a)?;
                let pb = self.lower_past(*b)?;
                let id = self.once_slots;
                self.once_slots += 1;
                Ok(PastFormula::And(
                    Box::new(pa),
                    Box::new(PastFormula::Not(Box::new(PastFormula::Once {
                        node_id: id,
                        inner: Box::new(pb),
                        bound: None,
                    }))),
                ))
            }
            Expr::Unless(a, b) => {
                let pa = self.lower_past(*a)?;
                let pb = self.lower_past(*b)?;
                Ok(PastFormula::And(
                    Box::new(pa),
                    Box::new(PastFormula::Not(Box::new(pb))),
                ))
            }
            Expr::Once { inner, bound } => {
                let inner = self.lower_past(*inner)?;
                let id = self.once_slots;
                self.once_slots += 1;
                Ok(PastFormula::Once {
                    node_id: id,
                    inner: Box::new(inner),
                    bound,
                })
            }
            Expr::Since {
                hold,
                trigger,
                bound,
            } => {
                let hold = self.lower_past(*hold)?;
                let trigger = self.lower_past(*trigger)?;
                let id = self.since_slots;
                self.since_slots += 1;
                Ok(PastFormula::Since {
                    node_id: id,
                    hold: Box::new(hold),
                    trigger: Box::new(trigger),
                    bound,
                })
            }
            Expr::Within { .. } => Err(Error::parse(
                self.rule,
                0,
                "`within <duration> <target>` is only supported as `always <trigger> -> within <duration> <target>` or `never <trigger> unless within <duration> <target>`",
            )),
        }
    }
}

fn lower_rule(
    id: &str,
    description: &str,
    origin: &str,
    mode: RuleMode,
    expr: Expr,
) -> Result<CompiledRule, Error> {
    let mut lowerer = Lowerer {
        rule: id,
        once_slots: 0,
        since_slots: 0,
    };

    let (eval_mode, body) = match (mode, expr) {
        // `always trigger -> within D target`
        (RuleMode::Always, Expr::Implies(trigger, box_within))
            if matches!(*box_within, Expr::Within { .. }) =>
        {
            let Expr::Within {
                deadline_ns,
                target,
            } = *box_within
            else {
                unreachable!()
            };
            if deadline_ns == 0 || deadline_ns > i64::MAX as u64 {
                return Err(Error::InvalidDeadline {
                    rule: id.to_string(),
                    message: format!("within duration must be in 1..={} ns", i64::MAX),
                });
            }
            let trig = lowerer.lower_past(*trigger)?;
            let targ = lowerer.lower_past(*target)?;
            (
                RuleMode::Never,
                CompiledFormula::WithinResponse {
                    trigger: trig,
                    target: targ,
                    deadline_ns,
                },
            )
        }
        // `never trigger unless within D target`
        (RuleMode::Never, Expr::Unless(trigger, box_within))
            if matches!(*box_within, Expr::Within { .. }) =>
        {
            let Expr::Within {
                deadline_ns,
                target,
            } = *box_within
            else {
                unreachable!()
            };
            if deadline_ns == 0 || deadline_ns > i64::MAX as u64 {
                return Err(Error::InvalidDeadline {
                    rule: id.to_string(),
                    message: format!("within duration must be in 1..={} ns", i64::MAX),
                });
            }
            let trig = lowerer.lower_past(*trigger)?;
            let targ = lowerer.lower_past(*target)?;
            (
                RuleMode::Never,
                CompiledFormula::WithinResponse {
                    trigger: trig,
                    target: targ,
                    deadline_ns,
                },
            )
        }
        // `always P -> Q`: violated when `P and not Q`
        (RuleMode::Always, Expr::Implies(p, q)) => {
            let pp = lowerer.lower_past(*p)?;
            let pq = lowerer.lower_past(*q)?;
            (
                RuleMode::Never,
                CompiledFormula::Formula(PastFormula::And(
                    Box::new(pp),
                    Box::new(PastFormula::Not(Box::new(pq))),
                )),
            )
        }
        // `always A after B`: whenever A occurs, B must have happened before (`never A and not once(B)`)
        (RuleMode::Always, Expr::After(a, b)) => {
            let pa = lowerer.lower_past(*a)?;
            let pb = lowerer.lower_past(*b)?;
            let node_id = lowerer.once_slots;
            lowerer.once_slots += 1;
            (
                RuleMode::Never,
                CompiledFormula::Formula(PastFormula::And(
                    Box::new(pa),
                    Box::new(PastFormula::Not(Box::new(PastFormula::Once {
                        node_id,
                        inner: Box::new(pb),
                        bound: None,
                    }))),
                )),
            )
        }
        // `always A before B`: whenever B occurs, A must have happened before (`never B and not once(A)`)
        (RuleMode::Always, Expr::Before(a, b)) => {
            let pa = lowerer.lower_past(*a)?;
            let pb = lowerer.lower_past(*b)?;
            let node_id = lowerer.once_slots;
            lowerer.once_slots += 1;
            (
                RuleMode::Never,
                CompiledFormula::Formula(PastFormula::And(
                    Box::new(pb),
                    Box::new(PastFormula::Not(Box::new(PastFormula::Once {
                        node_id,
                        inner: Box::new(pa),
                        bound: None,
                    }))),
                )),
            )
        }
        // `always E`: violated when `not E`
        (RuleMode::Always, other) => {
            let p = lowerer.lower_past(other)?;
            (
                RuleMode::Never,
                CompiledFormula::Formula(PastFormula::Not(Box::new(p))),
            )
        }
        (RuleMode::Never, other) => {
            let p = lowerer.lower_past(other)?;
            (RuleMode::Never, CompiledFormula::Formula(p))
        }
        (RuleMode::Eventually, other) => {
            let p = lowerer.lower_past(other)?;
            (RuleMode::Eventually, CompiledFormula::Formula(p))
        }
    };

    Ok(CompiledRule {
        id: id.to_string(),
        description: description.to_string(),
        origin: origin.to_string(),
        mode,
        eval_mode,
        body,
        once_slots: lowerer.once_slots,
        since_slots: lowerer.since_slots,
    })
}
