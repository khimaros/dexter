//! the update expressions of a derivation, parsed and evaluated
//!
//! an expression rewrites one byte of the state, and sees the byte before the
//! update (`v`), the indexes of the input and the state (`i` and `j`), the
//! lengths of both (`m` and `n`) and the two byte streams `S(k)` and `D(k)`.
//! it is checked for shape before it runs, so that a config naming an operator
//! that does not exist fails when it is loaded rather than in the middle of a
//! search.
//!
//! the operators keep the meaning python gives them, since that is what the
//! configs here were written against: `//` and `%` floor, `~` counts from the
//! negative side, and only the result of the whole expression is taken modulo
//! 256.

use crate::der::Result;

/// the scalars an expression is given for each byte it rewrites
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Var {
    V,
    I,
    J,
    N,
    M,
}

/// the byte streams, each called with an index that wraps
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stream {
    Source,
    Data,
}

/// the operators, of both the named and the written kind
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    Add,
    Mul,
    Xor,
    Bor,
    Band,
    Bnot,
    Sub,
    /// `%`, which fails on a zero divisor, unlike the guarded `mod()`
    Rem,
    /// `mod()`, which reads a zero divisor as zero
    Mod,
    FloorDiv,
    Min,
    Max,
    Shl,
    Shr,
    Rotl,
    Rotr,
    Neg,
}

/// an expression, already checked
#[derive(Debug)]
pub enum Node {
    Num(i128),
    Var(Var),
    Stream(Stream, Box<Node>),
    Op(Op, Vec<Node>),
}

/// what a step is mixing over: bytes of its own, or the live state
#[derive(Clone, Copy)]
pub enum Data<'a> {
    Slice(&'a [u8]),
    /// the state itself, read as it is being rewritten
    State,
}

/// everything an expression may read for one byte of one round
pub struct Ctx<'a> {
    pub v: i128,
    pub i: usize,
    pub j: usize,
    pub state: &'a [u8],
    pub source: &'a [u8],
    pub data: Data<'a>,
}

impl Ctx<'_> {
    fn m(&self) -> usize {
        match self.data {
            Data::Slice(bytes) => bytes.len(),
            Data::State => self.state.len(),
        }
    }

    /// a byte of a stream, with the index wrapping either way, as a config's
    /// `source[j % len(source)]` does
    fn byte(&self, stream: Stream, at: i128) -> i128 {
        let bytes = match (stream, self.data) {
            (Stream::Source, _) => self.source,
            (Stream::Data, Data::Slice(bytes)) => bytes,
            (Stream::Data, Data::State) => self.state,
        };
        if bytes.is_empty() {
            return 0;
        }
        let length = bytes.len() as i128;
        i128::from(bytes[floor_mod(at, length) as usize])
    }
}

/// an expression, ready to run
#[derive(Debug)]
pub struct Expr {
    text: String,
    root: Node,
}

impl Expr {
    /// check an expression and hold it, so a step's pass runs it many times
    pub fn compile(text: &str) -> Result<Expr> {
        let mut parser = Parser::new(text)?;
        let root = parser.expression()?;
        if let Some(left) = parser.peek() {
            return Err(format!("{text:?}: unexpected {left:?}"));
        }
        Ok(Expr {
            text: text.to_string(),
            root,
        })
    }

    /// the state byte this expression asks for, already taken modulo 256
    pub fn eval(&self, ctx: &Ctx<'_>) -> Result<u8> {
        Ok((self.root.eval(ctx)? & 0xFF) as u8)
    }

    pub fn text(&self) -> &str {
        &self.text
    }
}

impl Node {
    fn eval(&self, ctx: &Ctx<'_>) -> Result<i128> {
        match self {
            Node::Num(number) => Ok(*number),
            Node::Var(name) => Ok(match name {
                Var::V => ctx.v,
                Var::I => ctx.i as i128,
                Var::J => ctx.j as i128,
                Var::N => ctx.source.len() as i128,
                Var::M => ctx.m() as i128,
            }),
            Node::Stream(stream, index) => Ok(ctx.byte(*stream, index.eval(ctx)?)),
            Node::Op(op, args) => apply(*op, args, ctx),
        }
    }
}

/// the value of one operator over its already evaluated arguments
fn apply(op: Op, args: &[Node], ctx: &Ctx<'_>) -> Result<i128> {
    use Op::*;
    let folded = |seed: i128, binary: fn(i128, i128) -> i128| -> Result<i128> {
        let mut value = seed;
        for arg in args {
            value = binary(value, arg.eval(ctx)?);
        }
        Ok(value)
    };
    match op {
        Add => folded(0, i128::wrapping_add),
        Mul => folded(1, i128::wrapping_mul),
        Xor => folded(0, |a, b| a ^ b),
        Bor => folded(0, |a, b| a | b),
        Band => folded(-1, |a, b| a & b),
        Min => least(args, ctx, true),
        Max => least(args, ctx, false),
        Bnot => Ok(!args[0].eval(ctx)?),
        Neg => Ok(args[0].eval(ctx)?.wrapping_neg()),
        Sub => Ok(args[0].eval(ctx)?.wrapping_sub(args[1].eval(ctx)?)),
        Shl => Ok(shift(args[0].eval(ctx)?, args[1].eval(ctx)?)),
        Shr => Ok((args[0].eval(ctx)? & 0xFF) >> small(args[1].eval(ctx)?)),
        Rotl => Ok(rotate(args[0].eval(ctx)?, args[1].eval(ctx)?)),
        Rotr => Ok(rotate(
            args[0].eval(ctx)?,
            args[1].eval(ctx)?.wrapping_neg(),
        )),
        FloorDiv => {
            let (a, b) = (args[0].eval(ctx)?, args[1].eval(ctx)?);
            if b == 0 {
                return Err(format!("divide by zero in {:?}", args[0]));
            }
            Ok(floor_div(a, b))
        }
        Rem => {
            let (a, b) = (args[0].eval(ctx)?, args[1].eval(ctx)?);
            if b == 0 {
                return Err(format!("modulo by zero in {:?}", args[0]));
            }
            Ok(floor_mod(a, b))
        }
        Mod => {
            let (a, b) = (args[0].eval(ctx)?, args[1].eval(ctx)?);
            Ok(if b == 0 { 0 } else { floor_mod(a, b) })
        }
    }
}

fn least(args: &[Node], ctx: &Ctx<'_>, want_min: bool) -> Result<i128> {
    let mut value = args[0].eval(ctx)?;
    for arg in &args[1..] {
        let next = arg.eval(ctx)?;
        if (want_min && next < value) || (!want_min && next > value) {
            value = next;
        }
    }
    Ok(value)
}

/// python's floor division and modulo, which is what the constants here assume
fn floor_div(a: i128, b: i128) -> i128 {
    let quotient = a / b;
    if (a % b != 0) && ((a < 0) != (b < 0)) {
        quotient - 1
    } else {
        quotient
    }
}

fn floor_mod(a: i128, b: i128) -> i128 {
    let rest = a % b;
    if rest != 0 && ((rest < 0) != (b < 0)) {
        rest + b
    } else {
        rest
    }
}

/// `<<` far enough that nothing is left of a byte
fn shift(value: i128, by: i128) -> i128 {
    if by >= i128::BITS as i128 {
        0
    } else {
        value.wrapping_shl(by as u32)
    }
}

fn small(by: i128) -> u32 {
    if by >= 8 { 8 } else { by as u32 }
}

/// a byte rotated by any number of places, left or right, as the apps do
fn rotate(value: i128, by: i128) -> i128 {
    let byte = (value & 0xFF) as u32;
    let by = floor_mod(by, 8) as u32;
    i128::from(((byte << by) | (byte >> (8 - by))) & 0xFF)
}

// the names, as a config spells them
fn variable(name: &str) -> Option<Var> {
    Some(match name {
        "v" => Var::V,
        "i" => Var::I,
        "j" => Var::J,
        "n" => Var::N,
        "m" => Var::M,
        _ => return None,
    })
}

fn stream(name: &str) -> Option<Stream> {
    Some(match name {
        "S" => Stream::Source,
        "D" => Stream::Data,
        _ => return None,
    })
}

fn operator(name: &str) -> Option<Op> {
    Some(match name {
        "add" => Op::Add,
        "mul" => Op::Mul,
        "xor" => Op::Xor,
        "bor" => Op::Bor,
        "band" => Op::Band,
        "bnot" => Op::Bnot,
        "sub" => Op::Sub,
        "mod" => Op::Mod,
        "min" => Op::Min,
        "max" => Op::Max,
        "shl" => Op::Shl,
        "shr" => Op::Shr,
        "rotl" => Op::Rotl,
        "rotr" => Op::Rotr,
        _ => return None,
    })
}

/// how many arguments an operator takes, None for as many as are given
fn arity(op: Op) -> Option<usize> {
    match op {
        Op::Add | Op::Mul | Op::Xor | Op::Bor | Op::Band | Op::Min | Op::Max => None,
        Op::Bnot | Op::Neg => Some(1),
        _ => Some(2),
    }
}

const OPERATOR_NAMES: &str = "add band bnot bor max min mod mul rotl rotr shl shr sub xor";
const VARIABLE_NAMES: &str = "i j m n v";

#[derive(Clone, Debug, PartialEq, Eq)]
enum Token {
    Number(i128),
    Name(String),
    Sym(char),
    FloorDiv,
    Shl,
    Shr,
}

impl Token {
    fn describe(&self) -> String {
        match self {
            Token::Number(n) => format!("{n:?}"),
            Token::Name(name) => format!("{name:?}"),
            Token::Sym(sym) => format!("{sym:?}"),
            Token::FloorDiv => "\"//\"".to_string(),
            Token::Shl => "\"<<\"".to_string(),
            Token::Shr => "\">>\"".to_string(),
        }
    }
}

struct Parser {
    text: String,
    tokens: Vec<Token>,
    at: usize,
}

impl Parser {
    fn new(text: &str) -> Result<Parser> {
        Ok(Parser {
            text: text.to_string(),
            tokens: tokenize(text)?,
            at: 0,
        })
    }

    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.at)
    }

    fn take(&mut self) -> Option<Token> {
        let token = self.tokens.get(self.at).cloned();
        if token.is_some() {
            self.at += 1;
        }
        token
    }

    fn expect(&mut self, sym: char) -> Result<()> {
        match self.take() {
            Some(Token::Sym(found)) if found == sym => Ok(()),
            other => {
                let found = other.map_or("end".to_string(), |each| each.describe());
                Err(format!("{}: expected {sym:?}, got {found}", self.text))
            }
        }
    }

    /// the lowest precedence level, so the whole expression comes through here
    fn expression(&mut self) -> Result<Node> {
        self.binary(0)
    }

    /// the operators of a precedence level and tighter, left to right
    fn binary(&mut self, level: usize) -> Result<Node> {
        let mut left = self.unary()?;
        while let Some((op, own)) = self.binary_op(level) {
            self.at += 1;
            // the right hand side may only hold operators that bind tighter, so
            // that a looser one is left for the frame this one is inside of
            let right = self.binary(own + 1)?;
            left = Node::Op(op, vec![left, right]);
        }
        Ok(left)
    }

    /// the operator at the top of the expression, when it binds at this level
    fn binary_op(&self, level: usize) -> Option<(Op, usize)> {
        let (op, own) = match *self.peek()? {
            Token::Sym('|') => (Op::Bor, 0),
            Token::Sym('^') => (Op::Xor, 1),
            Token::Sym('&') => (Op::Band, 2),
            Token::Shl => (Op::Shl, 3),
            Token::Shr => (Op::Shr, 3),
            Token::Sym('+') => (Op::Add, 4),
            Token::Sym('-') => (Op::Sub, 4),
            Token::Sym('*') => (Op::Mul, 5),
            Token::FloorDiv => (Op::FloorDiv, 5),
            Token::Sym('%') => (Op::Rem, 5),
            _ => return None,
        };
        if own >= level { Some((op, own)) } else { None }
    }

    fn unary(&mut self) -> Result<Node> {
        match self.peek() {
            Some(Token::Sym('-')) => {
                self.at += 1;
                return Ok(Node::Op(Op::Neg, vec![self.unary()?]));
            }
            Some(Token::Sym('~')) => {
                self.at += 1;
                return Ok(Node::Op(Op::Bnot, vec![self.unary()?]));
            }
            _ => {}
        }
        self.atom()
    }

    fn atom(&mut self) -> Result<Node> {
        let token = self
            .take()
            .ok_or_else(|| format!("{}: expected a value, but it ends here", self.text))?;
        match token {
            Token::Number(number) => Ok(Node::Num(number)),
            Token::Name(name) if self.peek() == Some(&Token::Sym('(')) => {
                self.at += 1;
                self.call(name)
            }
            Token::Name(name) => self.plain(&name),
            Token::Sym('(') => {
                let inner = self.expression()?;
                self.expect(')')?;
                Ok(inner)
            }
            other => Err(format!("{}: no value {}", self.text, other.describe())),
        }
    }

    /// a call, with its arguments and their number checked against the operator
    fn call(&mut self, name: String) -> Result<Node> {
        let mut args = Vec::new();
        if self.peek() != Some(&Token::Sym(')')) {
            loop {
                args.push(self.expression()?);
                if self.peek() == Some(&Token::Sym(',')) {
                    self.at += 1;
                    continue;
                }
                break;
            }
        }
        self.expect(')')?;
        if let Some(stream) = stream(&name) {
            if args.len() != 1 {
                return Err(format!(
                    "{}: {name}() takes one index, got {}",
                    self.text,
                    args.len()
                ));
            }
            return Ok(Node::Stream(stream, Box::new(args.remove(0))));
        }
        let Some(op) = operator(&name) else {
            return Err(format!(
                "{}: no operator {name}(), only {OPERATOR_NAMES}",
                self.text
            ));
        };
        let given = args.len();
        match arity(op) {
            None if given == 0 => {
                return Err(format!(
                    "{}: {name}() takes at least one argument(s), got 0",
                    self.text
                ));
            }
            Some(want) if want != given => {
                return Err(format!(
                    "{}: {name}() takes {} argument(s), got {given}",
                    self.text, want
                ));
            }
            _ => {}
        }
        Ok(Node::Op(op, args))
    }

    fn plain(&self, name: &str) -> Result<Node> {
        if let Some(var) = variable(name) {
            return Ok(Node::Var(var));
        }
        if stream(name).is_some() {
            return Err(format!(
                "{}: {name} is a byte stream, write {name}(k)",
                self.text
            ));
        }
        Err(format!(
            "{}: no scalar {name:?}, only {VARIABLE_NAMES}",
            self.text
        ))
    }
}

fn tokenize(text: &str) -> Result<Vec<Token>> {
    let bytes = text.as_bytes();
    let mut tokens = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        let byte = bytes[at];
        if byte.is_ascii_whitespace() {
            at += 1;
        } else if byte.is_ascii_digit() {
            let hex = text[at..].starts_with("0x") || text[at..].starts_with("0X");
            let start = if hex { at + 2 } else { at };
            let mut end = start;
            while matches!(bytes.get(end), Some(digit) if digit.is_ascii_hexdigit() && (hex || digit.is_ascii_digit()))
            {
                end += 1;
            }
            let digits = &text[start..end];
            let number = i128::from_str_radix(digits, if hex { 16 } else { 10 })
                .map_err(|why| format!("{text:?}: {why}"))?;
            tokens.push(Token::Number(number));
            at = end;
        } else if byte.is_ascii_alphabetic() || byte == b'_' {
            let mut end = at;
            while matches!(bytes.get(end), Some(next) if next.is_ascii_alphanumeric() || *next == b'_')
            {
                end += 1;
            }
            tokens.push(Token::Name(text[at..end].to_string()));
            at = end;
        } else {
            let (token, width) = match byte {
                b'/' if bytes.get(at + 1) == Some(&b'/') => (Token::FloorDiv, 2),
                b'<' if bytes.get(at + 1) == Some(&b'<') => (Token::Shl, 2),
                b'>' if bytes.get(at + 1) == Some(&b'>') => (Token::Shr, 2),
                b'+' | b'-' | b'*' | b'%' | b'&' | b'|' | b'^' | b'~' | b'(' | b')' | b',' => {
                    (Token::Sym(byte as char), 1)
                }
                _ => return Err(format!("{text:?}: cannot use {:?}", &text[at..at + 1])),
            };
            tokens.push(token);
            at += width;
        }
    }
    Ok(tokens)
}

#[cfg(test)]
mod tests {
    use super::{Ctx, Data, Expr};
    use crate::der::Result;

    fn value(text: &str, v: i128, i: usize, j: usize, source: &[u8], data: &[u8]) -> Result<u8> {
        let expr = Expr::compile(text)?;
        let state = [0u8; 0];
        let ctx = Ctx {
            v,
            i,
            j,
            state: &state,
            source,
            data: Data::Slice(data),
        };
        expr.eval(&ctx)
    }

    #[test]
    fn evaluates_the_operators_the_configs_write() {
        assert_eq!(
            value("add(rotl(v, 1), 33) ^ S(j) ^ D(i)", 1, 0, 0, &[7], &[9]).unwrap(),
            45
        );
        assert_eq!(value("v", 200, 0, 0, &[], &[]).unwrap(), 200);
        assert_eq!(value("v + 1", 255, 0, 0, &[], &[]).unwrap(), 0);
        assert!(
            value("bnot v", 0, 0, 0, &[], &[]).is_err_and(|why| why.contains("no scalar")),
            "an operator must be called"
        );
        assert_eq!(value("bnot(v)", 0, 0, 0, &[], &[]).unwrap(), 255);
        assert_eq!(value("rotl(1, 9)", 0, 0, 0, &[], &[]).unwrap(), 2);
        assert_eq!(value("rotr(1, 1)", 0, 0, 0, &[], &[]).unwrap(), 128);
        assert_eq!(value("shr(255, 8)", 0, 0, 0, &[], &[]).unwrap(), 0);
        assert_eq!(value("min(3, 1, 2)", 0, 0, 0, &[], &[]).unwrap(), 1);
        assert_eq!(value("mod(7, 0)", 0, 0, 0, &[], &[]).unwrap(), 0);
    }

    #[test]
    fn keeps_python_precedence() {
        assert_eq!(value("1 + 2 * 3", 0, 0, 0, &[], &[]).unwrap(), 7);
        assert_eq!(value("1 | 2 ^ 3 & 4", 0, 0, 0, &[], &[]).unwrap(), 3);
        assert_eq!(value("1 + 2 << 2", 0, 0, 0, &[], &[]).unwrap(), 12);
        assert_eq!(value("-7 % 5", 0, 0, 0, &[], &[]).unwrap(), 3);
        assert_eq!(
            value("-7 // 2", 0, 0, 0, &[], &[]).unwrap(),
            252,
            "-7 // 2 is -4, which is 252 as a byte"
        );
        assert_eq!(value("~~5", 0, 0, 0, &[], &[]).unwrap(), 5);
    }

    #[test]
    fn reads_a_missing_source_as_zero() {
        assert_eq!(value("S(0) + D(0)", 0, 0, 0, &[], &[]).unwrap(), 0);
        assert_eq!(value("S(3)", 0, 0, 0, &[1, 2, 3], &[]).unwrap(), 1);
    }

    #[test]
    fn refuses_what_a_step_cannot_run() {
        assert!(Expr::compile("xor(v, q)").is_err_and(|why| why.contains("no scalar")));
        assert!(Expr::compile("rol(v, 1)").is_err_and(|why| why.contains("no operator rol")));
        assert!(Expr::compile("rotl(v)").is_err_and(|why| why.contains("rotl() takes 2 argument")));
        assert!(Expr::compile("add(v, S)").is_err_and(|why| why.contains("byte stream")));
        assert!(Expr::compile("__import__('os')").is_err_and(|why| why.contains("cannot use")));
        assert!(Expr::compile("v +").is_err_and(|why| why.contains("expected a value")));
        assert!(Expr::compile("(v").is_err_and(|why| why.contains("expected ')'")));
        assert!(Expr::compile("v v").is_err_and(|why| why.contains("unexpected")));
        assert!(Expr::compile("1 / 2").is_err_and(|why| why.contains("cannot use")));
        assert!(Expr::compile("2 ** 3").is_err_and(|why| why.contains("no value")));
    }

    #[test]
    fn a_zero_divisor_in_an_operator_is_an_error() {
        assert!(value("1 % 0", 0, 0, 0, &[], &[]).is_err());
        assert!(value("1 // 0", 0, 0, 0, &[], &[]).is_err());
    }

    #[test]
    fn reads_hex_and_decimal_constants() {
        assert_eq!(value("0x10 + 16", 0, 0, 0, &[], &[]).unwrap(), 32);
    }
}
