//! The reference spam model (§11.11.1, informative): dense 16 ReLU → 16 ReLU
//! → 16 ReLU → 1 sigmoid over the 2304 inputs, trained with Adam on binary
//! cross-entropy at batch size 32, at most 1000 recent records per class,
//! and the decision threshold that depends on the ham/spam ratio. Weights
//! serialise for keeping between runs.

use serde::{Deserialize, Serialize};

use super::INPUT_LEN;

const HIDDEN: usize = 16;
const BATCH: usize = 32;
/// Epochs of a full training and of an incremental update.
pub const EPOCHS: usize = 16;
pub const INCREMENTAL_EPOCHS: usize = 8;
/// Records per class a training reads.
pub const MAX_PER_CLASS: usize = 1000;
const LEARNING_RATE: f32 = 0.001;
const BETA1: f32 = 0.9;
const BETA2: f32 = 0.999;
const EPSILON: f32 = 1e-7;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
struct Dense {
    inputs: usize,
    outputs: usize,
    /// Row-major: `w[i * outputs + o]`.
    w: Vec<f32>,
    b: Vec<f32>,
}

impl Dense {
    /// Glorot-uniform weights from a seeded generator, so training is repeatable.
    fn new(inputs: usize, outputs: usize, rng: &mut SplitMix) -> Self {
        let limit = (6.0 / (inputs + outputs) as f32).sqrt();
        Dense { inputs, outputs, w: (0..inputs * outputs).map(|_| (rng.next_f32() * 2.0 - 1.0) * limit).collect(), b: vec![0.0; outputs] }
    }

    fn forward(&self, x: &[f32]) -> Vec<f32> {
        let mut out = self.b.clone();
        for (i, &xi) in x.iter().enumerate() {
            if xi == 0.0 {
                continue;
            }
            let row = &self.w[i * self.outputs..(i + 1) * self.outputs];
            for (o, w) in out.iter_mut().zip(row) {
                *o += xi * w;
            }
        }
        out
    }
}

/// SplitMix64, for weight initialisation and shuffling.
struct SplitMix(u64);

impl SplitMix {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn next_f32(&mut self) -> f32 {
        (self.next() >> 40) as f32 / (1u64 << 24) as f32
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
struct Moments {
    m: Vec<f32>,
    v: Vec<f32>,
}

/// The network with its optimiser state.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SpamModel {
    layers: Vec<Dense>,
    moments: Vec<(Moments, Moments)>,
    step: u32,
    /// The decision threshold from the last training's class balance.
    pub threshold: f32,
}

/// `clamp(0.65 − 0.1·log10(10·ham/spam), 0.55, 0.75)`.
pub fn threshold(ham: usize, spam: usize) -> f32 {
    let ratio = 10.0 * ham as f64 / spam as f64;
    (0.65 - 0.1 * ratio.log10()).clamp(0.55, 0.75) as f32
}

fn relu(v: &mut [f32]) {
    for x in v {
        *x = x.max(0.0);
    }
}

fn sigmoid(x: f32) -> f32 {
    1.0 / (1.0 + (-x).exp())
}

impl SpamModel {
    pub fn new(seed: u64) -> Self {
        let mut rng = SplitMix(seed);
        let layers = vec![Dense::new(INPUT_LEN, HIDDEN, &mut rng), Dense::new(HIDDEN, HIDDEN, &mut rng), Dense::new(HIDDEN, HIDDEN, &mut rng), Dense::new(HIDDEN, 1, &mut rng)];
        let moments = layers.iter().map(|l| (Moments { m: vec![0.0; l.w.len()], v: vec![0.0; l.w.len()] }, Moments { m: vec![0.0; l.b.len()], v: vec![0.0; l.b.len()] })).collect();
        SpamModel { layers, moments, step: 0, threshold: 0.65 }
    }

    /// Activations of every layer (the last is the logit).
    fn activations(&self, input: &[f32]) -> Vec<Vec<f32>> {
        let mut acts = vec![input.to_vec()];
        for (n, l) in self.layers.iter().enumerate() {
            let mut a = l.forward(acts.last().expect("input"));
            if n + 1 < self.layers.len() {
                relu(&mut a);
            }
            acts.push(a);
        }
        acts
    }

    /// The probability that the mail is spam.
    pub fn probability(&self, input: &[u8]) -> f32 {
        let x: Vec<f32> = input.iter().map(|&v| v as f32).collect();
        sigmoid(self.activations(&x).last().expect("output")[0])
    }

    pub fn is_spam(&self, input: &[u8]) -> bool {
        self.probability(input) >= self.threshold
    }

    /// Trains on `(input, is spam)` records for `epochs`, shuffled with `seed`,
    /// and sets the threshold from the class balance.
    pub fn train(&mut self, records: &[(Vec<u8>, bool)], epochs: usize, seed: u64) {
        let spam = records.iter().filter(|(_, s)| *s).count();
        self.threshold = threshold(records.len() - spam, spam);
        let data: Vec<(Vec<f32>, f32)> = records.iter().map(|(x, s)| (x.iter().map(|&v| v as f32).collect(), if *s { 1.0 } else { 0.0 })).collect();
        let mut order: Vec<usize> = (0..data.len()).collect();
        let mut rng = SplitMix(seed);
        for _ in 0..epochs {
            for i in (1..order.len()).rev() {
                order.swap(i, (rng.next() % (i as u64 + 1)) as usize);
            }
            for batch in order.chunks(BATCH) {
                self.train_batch(batch.iter().map(|&i| &data[i]));
            }
        }
    }

    fn train_batch<'a>(&mut self, batch: impl Iterator<Item = &'a (Vec<f32>, f32)>) {
        let mut grads: Vec<(Vec<f32>, Vec<f32>)> = self.layers.iter().map(|l| (vec![0.0; l.w.len()], vec![0.0; l.b.len()])).collect();
        let mut n = 0;
        for (x, y) in batch {
            n += 1;
            let acts = self.activations(x);
            // d(BCE)/d(logit) = p − y.
            let mut delta = vec![sigmoid(acts.last().expect("output")[0]) - y];
            for (l, layer) in self.layers.iter().enumerate().rev() {
                let input = &acts[l];
                let (gw, gb) = &mut grads[l];
                for (o, d) in delta.iter().enumerate() {
                    gb[o] += d;
                }
                for (i, &xi) in input.iter().enumerate() {
                    if xi == 0.0 {
                        continue;
                    }
                    for (o, d) in delta.iter().enumerate() {
                        gw[i * layer.outputs + o] += xi * d;
                    }
                }
                if l == 0 {
                    break;
                }
                // Back through the ReLU of the previous layer's output.
                let mut prev = vec![0.0; layer.inputs];
                for (i, p) in prev.iter_mut().enumerate() {
                    if input[i] > 0.0 {
                        *p = delta.iter().enumerate().map(|(o, d)| layer.w[i * layer.outputs + o] * d).sum();
                    }
                }
                delta = prev;
            }
        }
        if n == 0 {
            return;
        }
        self.step += 1;
        let t = self.step as i32;
        let (c1, c2) = (1.0 - BETA1.powi(t), 1.0 - BETA2.powi(t));
        for ((layer, (gw, gb)), (mw, mb)) in self.layers.iter_mut().zip(grads).zip(self.moments.iter_mut()) {
            for (params, grads, m) in [(&mut layer.w, gw, mw), (&mut layer.b, gb, mb)] {
                for ((p, g), (m, v)) in params.iter_mut().zip(grads).zip(m.m.iter_mut().zip(m.v.iter_mut())) {
                    let g = g / n as f32;
                    if g == 0.0 && *m == 0.0 {
                        continue;
                    }
                    *m = BETA1 * *m + (1.0 - BETA1) * g;
                    *v = BETA2 * *v + (1.0 - BETA2) * g * g;
                    *p -= LEARNING_RATE * (*m / c1) / ((*v / c2).sqrt() + EPSILON);
                }
            }
        }
    }
}
