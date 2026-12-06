//! the config driven byte mixer
//!
//! an app that keeps a key encrypted in its own code usually keys it with a
//! stream it mixes out of material it carries. those mixers are all the same
//! shape, a byte at a time over a fixed state, and differ in their constants and
//! the operators between them, so a config describes one as a list of steps,
//! each with an input to mix over, a number of rounds, a loop order and an
//! update expression.
//!
//! the state is rewritten while it is read, so a step whose input is the state
//! itself mixes in what the round before left there, as these apps do.

use crate::config::{Derive, Input, Kind, Order, Vary};
use crate::der::Result;
use crate::expr::{Ctx, Data, Expr};

/// a derivation, checked and with every step's expression compiled once
pub struct Program {
    size: usize,
    seed: String,
    steps: Vec<Step>,
}

struct Step {
    input: StepInput,
    rounds: usize,
    order: Order,
    update: Expr,
}

/// what a step mixes over: something of the run's, or bytes the config itself
/// carries, which are read once when the config is loaded
enum StepInput {
    None,
    Certs,
    State,
    Source,
    Fixed(Vec<u8>),
}

/// a [derive] config table as a mixer, or an empty one when it has no steps
pub fn program(derive: &Derive) -> Result<Program> {
    let mut steps = Vec::new();
    for spec in &derive.steps {
        if spec.update.is_empty() {
            return Err("a step needs an update expression".to_string());
        }
        let input = match &spec.input {
            Input::Kind(Kind::None) => StepInput::None,
            Input::Kind(Kind::Certs) => StepInput::Certs,
            Input::Kind(Kind::State) => StepInput::State,
            Input::Kind(Kind::Source) => StepInput::Source,
            Input::Text { text } => StepInput::Fixed(text.as_bytes().to_vec()),
            Input::Bytes { bytes } => {
                StepInput::Fixed(from_hex(bytes).map_err(|why| format!("a step input: {why}"))?)
            }
        };
        let update =
            Expr::compile(&spec.update).map_err(|why| format!("step {:?}: {why}", spec.update))?;
        steps.push(Step {
            input,
            rounds: spec.rounds,
            order: spec.order,
            update,
        });
    }
    let compiled = Program {
        size: derive.state,
        seed: derive.seed.clone(),
        steps,
    };
    compiled.seed(&[])?;
    Ok(compiled)
}

impl Program {
    /// the state this app would derive from some certificates and one source array
    pub fn state_of(&self, certs: &[&[u8]], source: &[u8]) -> Result<Vec<u8>> {
        let mut state = self.seed(source)?;
        for step in &self.steps {
            for _ in 0..step.rounds {
                for data in step.inputs(certs, source) {
                    step.mix(&mut state, data, source)?;
                }
            }
        }
        Ok(state)
    }

    /// the state an app starts mixing from
    fn seed(&self, source: &[u8]) -> Result<Vec<u8>> {
        Ok(match self.seed.as_str() {
            "zero" => vec![0; self.size],
            "source" => source
                .iter()
                .copied()
                .chain(std::iter::repeat(0))
                .take(self.size)
                .collect(),
            hex => {
                let start = from_hex(hex)?;
                if start.len() != self.size {
                    return Err(format!(
                        "config: derive.seed is {} bytes, not {}",
                        start.len(),
                        self.size
                    ));
                }
                start
            }
        })
    }
}

impl Step {
    /// what this step mixes over, in order. the state is handed over live, so
    /// that mixing it over itself reads what the round before left there
    fn inputs<'a>(&'a self, certs: &[&'a [u8]], source: &'a [u8]) -> Vec<Data<'a>> {
        match &self.input {
            StepInput::None => vec![],
            StepInput::Certs => certs.iter().map(|pem| Data::Slice(pem)).collect(),
            StepInput::State => vec![Data::State],
            StepInput::Source => vec![Data::Slice(source)],
            StepInput::Fixed(bytes) => vec![Data::Slice(bytes)],
        }
    }

    /// one pass of this step's expression over the state
    fn mix(&self, state: &mut [u8], data: Data<'_>, source: &[u8]) -> Result<()> {
        let length = match data {
            Data::Slice(bytes) => bytes.len(),
            Data::State => state.len(),
        };
        match self.order {
            Order::Byte => {
                for i in 0..length {
                    for j in 0..state.len() {
                        self.update_one(state, data, source, i, j);
                    }
                }
            }
            Order::State => {
                for j in 0..state.len() {
                    for i in 0..length {
                        self.update_one(state, data, source, i, j);
                    }
                }
            }
        }
        Ok(())
    }

    fn update_one(&self, state: &mut [u8], data: Data<'_>, source: &[u8], i: usize, j: usize) {
        let ctx = Ctx {
            v: i128::from(state[j]),
            i,
            j,
            state,
            source,
            data,
        };
        // an expression that cannot be evaluated was refused with the config, so
        // the one thing left to meet is a divisor of zero, which leaves the byte
        // as it was rather than abandoning the search halfway
        state[j] = self.update.eval(&ctx).unwrap_or(state[j]);
    }
}

/// what a configuration of the app's certificates a search tries, so that an app
/// whose order is unknown does not have to be described in its order
pub fn selections<'a>(vary: Vary, certs: &[&'a [u8]]) -> Result<Vec<Vec<&'a [u8]>>> {
    Ok(match vary {
        Vary::None => vec![certs.to_vec()],
        Vary::Cert => certs.iter().map(|pem| vec![*pem]).collect(),
        Vary::CertPair => {
            let mut pairs = Vec::new();
            for (left, first) in certs.iter().enumerate() {
                for (right, second) in certs.iter().enumerate() {
                    if left != right {
                        pairs.push(vec![*first, *second]);
                    }
                }
            }
            pairs
        }
    })
}

/// a byte string written as hex
pub fn from_hex(text: &str) -> Result<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return Err(format!("{text:?} is not a whole number of bytes"));
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    for pair in text.as_bytes().chunks(2) {
        let byte = std::str::from_utf8(pair)
            .ok()
            .and_then(|each| u8::from_str_radix(each, 16).ok())
            .ok_or_else(|| format!("{text:?} is not hex"))?;
        out.push(byte);
    }
    Ok(out)
}

/// a byte string as hex, for the cipher that asks for one
pub fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::{from_hex, program, selections, to_hex};
    use crate::config::{Config, Vary};

    const MIXER: &str = r#"
[derive]
state = 32
vary = "cert_pair"
key_slice = [0, 16]
iv_slice = [16, 32]
decrypt = ["aes-128-cbc"]

[[derive.steps]]
input = "certs"
update = "add(rotl(v, 3), 17) ^ S(j) ^ D(i)"
"#;

    #[test]
    fn mixes_a_state_the_way_the_config_says() {
        let config = Config::load(MIXER).unwrap();
        let mix = program(&config.derive).unwrap();
        let source: Vec<u8> = (1..=32).collect();
        let state = mix.state_of(&[b"first", b"second"], &source).unwrap();
        // the same mixer, written out again rather than imported, so the config
        // is checked against a second reading of what a mixer is
        let mut other = [0u8; 32];
        for pem in [b"first".as_slice(), b"second".as_slice()] {
            for byte in pem {
                for j in 0..32 {
                    let v = u16::from(other[j]);
                    let mixed = ((v << 3) | (v >> 5)) + 17;
                    other[j] = (mixed ^ u16::from(source[j]) ^ u16::from(*byte)) as u8;
                }
            }
        }
        assert_eq!(state, other.to_vec());
    }

    #[test]
    fn a_step_mixing_the_state_reads_what_the_round_before_left() {
        let config = Config::load(
            "[derive]\nstate = 4\nkey_slice = [0, 2]\niv_slice = [2, 4]\ndecrypt = [\"aes-128-cbc\"]\n\
             [[derive.steps]]\ninput = \"state\"\nrounds = 2\nupdate = \"v + 1\"\n",
        )
        .unwrap();
        let mix = program(&config.derive).unwrap();
        // two rounds, each holding one state byte and working through four of
        // the input, so every byte of the state moves by four each round
        assert_eq!(mix.state_of(&[], &[]).unwrap(), vec![8, 8, 8, 8]);
    }

    #[test]
    fn a_seed_is_zero_the_source_or_hex() {
        let config = Config::load("[derive]\nstate = 4\nseed = \"source\"\n").unwrap();
        assert_eq!(
            program(&config.derive)
                .unwrap()
                .state_of(&[], &[9, 8])
                .unwrap(),
            vec![9, 8, 0, 0]
        );
        let config = Config::load("[derive]\nstate = 4\nseed = \"01020304\"\n").unwrap();
        assert_eq!(
            program(&config.derive).unwrap().state_of(&[], &[]).unwrap(),
            vec![1, 2, 3, 4]
        );
        assert!(Config::load("[derive]\nstate = 4\nseed = \"0102\"\n").is_err());
    }

    #[test]
    fn every_certificate_order_is_a_selection() {
        let certs: Vec<&[u8]> = vec![b"a".as_slice(), b"b".as_slice()];
        assert_eq!(selections(Vary::None, &certs).unwrap().len(), 1);
        assert_eq!(selections(Vary::Cert, &certs).unwrap().len(), 2);
        assert_eq!(selections(Vary::CertPair, &certs).unwrap().len(), 2);
    }

    #[test]
    fn hex_goes_both_ways() {
        assert_eq!(from_hex("ff00").unwrap(), vec![255, 0]);
        assert!(from_hex("ff0").is_err());
        assert!(from_hex("zz").is_err());
        assert_eq!(to_hex(&[255, 0]), "ff00");
    }
}
