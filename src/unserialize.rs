//! Strict decoder for PHP `serialize()` output used in session payloads.

use crate::Error;

/// A decoded PHP value. Objects, custom classes and references are refused:
/// session payloads never need them, and decoding them is a classic
/// deserialization attack surface.
#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    /// PHP strings are byte strings; use [`Value::as_str`] for UTF-8.
    Str(Vec<u8>),
    /// Ordered array; keys are ints or strings, as in PHP.
    Array(Vec<(Key, Value)>),
}

/// A PHP array key.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Key {
    Int(i64),
    Str(String),
}

impl Value {
    /// The value as UTF-8 text, for strings.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Str(b) => std::str::from_utf8(b).ok(),
            _ => None,
        }
    }
    /// The value as an integer (ints, and strings holding a plain integer).
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Value::Int(i) => Some(*i),
            Value::Str(_) => self.as_str()?.parse().ok(),
            _ => None,
        }
    }
    /// The value as a bool, for booleans.
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(b) => Some(*b),
            _ => None,
        }
    }
    /// Looks up a string key in an array.
    pub fn get(&self, key: &str) -> Option<&Value> {
        self.entry(&Key::Str(key.to_string()))
    }
    /// Looks up an integer key in an array.
    pub fn index(&self, i: i64) -> Option<&Value> {
        self.entry(&Key::Int(i))
    }
    fn entry(&self, key: &Key) -> Option<&Value> {
        match self {
            Value::Array(items) => items.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
}

/// Decodes PHP `serialize()` output: null, bool, int, float, string and
/// (nested) arrays. String lengths are byte lengths, so multi-byte UTF-8 is
/// handled correctly.
pub fn unserialize(data: &[u8]) -> Result<Value, Error> {
    let mut d = Decoder {
        b: data,
        i: 0,
        depth: 0,
    };
    let v = d.value()?;
    if d.i != data.len() {
        return Err(d.fail("trailing data"));
    }
    Ok(v)
}

struct Decoder<'a> {
    b: &'a [u8],
    i: usize,
    depth: usize,
}

const MAX_DEPTH: usize = 64;

impl Decoder<'_> {
    fn fail(&self, msg: &str) -> Error {
        Error::Unserialize(format!("{msg} at offset {}", self.i))
    }

    fn expect(&mut self, c: u8) -> Result<(), Error> {
        if self.b.get(self.i) != Some(&c) {
            return Err(self.fail(&format!("expected {:?}", c as char)));
        }
        self.i += 1;
        Ok(())
    }

    fn until(&mut self, c: u8) -> Result<&str, Error> {
        let rest = &self.b[self.i..];
        let j = rest
            .iter()
            .position(|&x| x == c)
            .ok_or_else(|| self.fail(&format!("missing {:?}", c as char)))?;
        let s = std::str::from_utf8(&rest[..j]).map_err(|_| self.fail("invalid token"))?;
        self.i += j + 1;
        Ok(s)
    }

    fn value(&mut self) -> Result<Value, Error> {
        let t = *self
            .b
            .get(self.i)
            .ok_or_else(|| self.fail("unexpected end"))?;
        self.i += 1;
        if t == b'N' {
            self.expect(b';')?;
            return Ok(Value::Null);
        }
        self.expect(b':')?;
        match t {
            b'b' => Ok(Value::Bool(self.until(b';')? == "1")),
            b'i' => {
                let s = self.until(b';')?;
                s.parse().map(Value::Int).map_err(|_| self.fail("bad int"))
            }
            b'd' => {
                let s = self.until(b';')?;
                s.parse()
                    .map(Value::Float)
                    .map_err(|_| self.fail("bad float"))
            }
            b's' => {
                let n: usize = self
                    .until(b':')?
                    .parse()
                    .map_err(|_| self.fail("bad string length"))?;
                self.expect(b'"')?;
                if self.i + n > self.b.len() {
                    return Err(self.fail("string overflows input"));
                }
                let s = self.b[self.i..self.i + n].to_vec();
                self.i += n;
                self.expect(b'"')?;
                self.expect(b';')?;
                Ok(Value::Str(s))
            }
            b'a' => {
                let n: usize = self
                    .until(b':')?
                    .parse()
                    .map_err(|_| self.fail("bad array length"))?;
                self.expect(b'{')?;
                self.depth += 1;
                if self.depth > MAX_DEPTH {
                    return Err(self.fail("nesting too deep"));
                }
                let mut items = Vec::with_capacity(n.min(1024));
                for _ in 0..n {
                    let key = match self.value()? {
                        Value::Int(i) => Key::Int(i),
                        Value::Str(s) => Key::Str(String::from_utf8_lossy(&s).into_owned()),
                        _ => return Err(self.fail("array key must be int or string")),
                    };
                    let v = self.value()?;
                    items.push((key, v));
                }
                self.depth -= 1;
                self.expect(b'}')?;
                Ok(Value::Array(items))
            }
            other => Err(Error::UnsupportedType(other as char)),
        }
    }
}
