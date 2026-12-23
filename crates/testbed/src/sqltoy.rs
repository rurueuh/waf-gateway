use std::collections::HashMap;

pub type Row = HashMap<&'static str, String>;

#[derive(Debug)]
enum Val {
    Col(String),
    Lit(String),
}

#[derive(Debug)]
enum Node {
    Or(Box<Node>, Box<Node>),
    And(Box<Node>, Box<Node>),
    Eq(Val, Val),
    Truthy(Val),
}

#[derive(Debug, PartialEq)]
enum Tok {
    Ident(String),
    Str(String),
    Num(String),
    Eq,
    LParen,
    RParen,
}

pub fn matches(predicate: &str, row: &Row) -> bool {
    let cleaned = strip_comments(predicate);
    let toks = lex(&cleaned);
    let mut parser = Parser {
        toks: &toks,
        pos: 0,
    };
    match parser.parse_or() {
        Some(node) if parser.pos == toks.len() => eval(&node, row),
        _ => false,
    }
}

fn strip_comments(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if (bytes[i] == b'-' && i + 1 < bytes.len() && bytes[i + 1] == b'-') || bytes[i] == b'#' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
        } else if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i += 2;
        } else {
            out.push(bytes[i] as char);
            i += 1;
        }
    }
    out
}

fn lex(input: &str) -> Vec<Tok> {
    let mut toks = Vec::new();
    let b = input.as_bytes();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b' ' | b'\t' | b'\n' | b'\r' => i += 1,
            b'\'' => {
                let mut s = String::new();
                i += 1;
                while i < b.len() {
                    if b[i] == b'\'' {
                        if i + 1 < b.len() && b[i + 1] == b'\'' {
                            s.push('\'');
                            i += 2;
                            continue;
                        }
                        i += 1;
                        break;
                    }
                    s.push(b[i] as char);
                    i += 1;
                }
                toks.push(Tok::Str(s));
            }
            b'=' => {
                toks.push(Tok::Eq);
                i += 1;
            }
            b'(' => {
                toks.push(Tok::LParen);
                i += 1;
            }
            b')' => {
                toks.push(Tok::RParen);
                i += 1;
            }
            b'0'..=b'9' => {
                let start = i;
                while i < b.len() && (b[i].is_ascii_digit() || b[i] == b'.') {
                    i += 1;
                }
                toks.push(Tok::Num(input[start..i].to_string()));
            }
            c if c.is_ascii_alphabetic() || c == b'_' => {
                let start = i;
                while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                    i += 1;
                }
                toks.push(Tok::Ident(input[start..i].to_string()));
            }
            _ => i += 1,
        }
    }
    toks
}

struct Parser<'a> {
    toks: &'a [Tok],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos)
    }

    fn is_kw(&self, kw: &str) -> bool {
        matches!(self.peek(), Some(Tok::Ident(id)) if id.eq_ignore_ascii_case(kw))
    }

    fn parse_or(&mut self) -> Option<Node> {
        let mut lhs = self.parse_and()?;
        while self.is_kw("or") {
            self.pos += 1;
            let rhs = self.parse_and()?;
            lhs = Node::Or(Box::new(lhs), Box::new(rhs));
        }
        Some(lhs)
    }

    fn parse_and(&mut self) -> Option<Node> {
        let mut lhs = self.parse_unary()?;
        while self.is_kw("and") {
            self.pos += 1;
            let rhs = self.parse_unary()?;
            lhs = Node::And(Box::new(lhs), Box::new(rhs));
        }
        Some(lhs)
    }

    fn parse_unary(&mut self) -> Option<Node> {
        if matches!(self.peek(), Some(Tok::LParen)) {
            self.pos += 1;
            let inner = self.parse_or()?;
            if matches!(self.peek(), Some(Tok::RParen)) {
                self.pos += 1;
                return Some(inner);
            }
            return None;
        }
        let left = self.parse_value()?;
        if matches!(self.peek(), Some(Tok::Eq)) {
            self.pos += 1;
            let right = self.parse_value()?;
            Some(Node::Eq(left, right))
        } else {
            Some(Node::Truthy(left))
        }
    }

    fn parse_value(&mut self) -> Option<Val> {
        match self.peek() {
            Some(Tok::Str(s)) => {
                let v = Val::Lit(s.clone());
                self.pos += 1;
                Some(v)
            }
            Some(Tok::Num(n)) => {
                let v = Val::Lit(n.clone());
                self.pos += 1;
                Some(v)
            }
            Some(Tok::Ident(id)) if !is_keyword(id) => {
                let v = Val::Col(id.clone());
                self.pos += 1;
                Some(v)
            }
            _ => None,
        }
    }
}

fn is_keyword(id: &str) -> bool {
    id.eq_ignore_ascii_case("and") || id.eq_ignore_ascii_case("or")
}

fn eval(node: &Node, row: &Row) -> bool {
    match node {
        Node::Or(a, b) => eval(a, row) || eval(b, row),
        Node::And(a, b) => eval(a, row) && eval(b, row),
        Node::Eq(l, r) => resolve(l, row) == resolve(r, row),
        Node::Truthy(v) => {
            let s = resolve(v, row);
            !s.is_empty() && s != "0"
        }
    }
}

fn resolve(v: &Val, row: &Row) -> String {
    match v {
        Val::Col(c) => row.get(c.as_str()).cloned().unwrap_or_default(),
        Val::Lit(s) => s.clone(),
    }
}
