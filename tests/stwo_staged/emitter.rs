// Stack-tracking script assembler adapted from the Rusty Kaspa PR #1195 verifier.
use kaspa_txscript::opcodes::codes::*;

pub(super) const P: u32 = (1 << 31) - 1;
pub(super) type Q = [u32; 4];
pub(super) type Pt = [u32; 2];
pub(super) const ZERO: Q = [0; 4];
pub(super) const ONE: Q = [1, 0, 0, 0];

pub(super) fn e4(x: u32) -> Vec<u8> {
    x.to_le_bytes().to_vec()
}
pub(super) fn eq_(q: Q) -> Vec<u8> {
    q.iter().flat_map(|l| l.to_le_bytes()).collect()
}
pub(super) fn ept(p: Pt) -> Vec<u8> {
    p.iter().flat_map(|l| l.to_le_bytes()).collect()
}

#[derive(Clone, PartialEq, Debug)]
pub(super) struct Slot {
    pub(super) name: Option<String>,
    pub(super) width: usize,
}

pub(super) const FAIL_BASE: i64 = 1_000_000_000;

pub(super) struct G {
    pub(super) s: Vec<u8>,
    pub(super) st: Vec<Slot>,
    debug: bool,
    pub(super) checks: Vec<String>,
}

impl G {
    pub(super) fn new(debug: bool, inputs: &[(&str, usize)]) -> Self {
        let st = inputs.iter().map(|(n, w)| Slot { name: Some(n.to_string()), width: *w }).collect();
        Self { s: vec![], st, debug, checks: vec![] }
    }
    pub(super) fn raw_num(s: &mut Vec<u8>, n: i64) {
        match n {
            -1 => s.push(Op1Negate),
            0 => s.push(OpFalse),
            1..=16 => s.push(OpTrue + (n - 1) as u8),
            _ => Self::raw_data(s, &kaspa_txscript::serialize_i64(n, None).unwrap()),
        }
    }

    pub(super) fn raw_data(s: &mut Vec<u8>, d: &[u8]) {
        match d.len() {
            0 => s.push(OpFalse),
            n @ 1..=75 => s.push(n as u8),
            n @ 76..=255 => s.extend([OpPushData1, n as u8]),
            n @ 256..=65535 => {
                s.push(OpPushData2);
                s.extend((n as u16).to_le_bytes())
            }
            n => {
                s.push(OpPushData4);
                s.extend((n as u32).to_le_bytes())
            }
        }
        s.extend_from_slice(d);
    }
    pub(super) fn push(&mut self, width: usize) {
        self.st.push(Slot { name: None, width });
    }
    pub(super) fn data(&mut self, d: &[u8]) {
        Self::raw_data(&mut self.s, d);
        self.push(d.len());
    }
    pub(super) fn num(&mut self, n: i64) {
        Self::raw_num(&mut self.s, n);
        self.push(0);
    }
    pub(super) fn op(&mut self, code: u8, pops: usize, push: Option<usize>) {
        self.s.push(code);
        assert!(self.st.len() >= pops, "stack underflow at {code:#x}");
        self.st.truncate(self.st.len() - pops);
        if let Some(w) = push {
            self.push(w);
        }
    }
    pub(super) fn top(&self) -> &Slot {
        self.st.last().unwrap()
    }
    pub(super) fn name(&mut self, n: &str) {
        assert!(self.st.iter().all(|s| s.name.as_deref() != Some(n)), "duplicate slot {n}");
        self.st.last_mut().unwrap().name = Some(n.to_string());
    }
    pub(super) fn depth(&self, n: &str) -> usize {
        self.st.iter().rev().position(|s| s.name.as_deref() == Some(n)).unwrap_or_else(|| panic!("no slot {n}"))
    }
    pub(super) fn pick(&mut self, n: &str) {
        let d = self.depth(n);
        let width = self.st[self.st.len() - 1 - d].width;
        match d {
            0 => self.dup(),
            1 => self.op(OpOver, 0, Some(width)),
            _ => {
                self.num(d as i64);
                self.op(OpPick, 1, Some(width));
            }
        }
    }

    pub(super) fn dup(&mut self) {
        self.op(OpDup, 0, Some(self.top().width));
    }

    pub(super) fn take(&mut self, n: &str) {
        let d = self.depth(n);
        let idx = self.st.len() - 1 - d;
        let slot = self.st.remove(idx);
        match d {
            0 => {}
            1 => self.s.push(OpSwap),
            2 => self.s.push(OpRot),
            _ => {
                Self::raw_num(&mut self.s, d as i64);
                self.s.push(OpRoll);
            }
        }
        self.st.push(Slot { name: None, width: slot.width });
    }
    pub(super) fn drop_slot(&mut self, n: &str) {
        self.take(n);
        self.op(OpDrop, 1, None);
    }
    pub(super) fn roll(&mut self, depth: usize) {
        Self::raw_num(&mut self.s, depth as i64);
        self.s.push(OpRoll);
        let slot = self.st.remove(self.st.len() - 1 - depth);
        self.st.push(slot);
    }
    pub(super) fn swap(&mut self) {
        self.s.push(OpSwap);
        let n = self.st.len();
        self.st.swap(n - 1, n - 2);
    }
    pub(super) fn f(&mut self, code: u8) {
        let n = self.st.len();
        let w = self.st[n - 1].width.max(self.st[n - 2].width);
        self.op(code, 2, Some(w));
    }
    pub(super) fn inv(&mut self) {
        let w = self.top().width;
        self.op(OpQm31Inv, 1, Some(w));
    }
    pub(super) fn cat(&mut self) {
        let n = self.st.len();
        let w = self.st[n - 1].width + self.st[n - 2].width;
        self.op(OpCat, 2, Some(w));
    }
    pub(super) fn blake(&mut self) {
        self.op(OpBlake2s, 1, Some(32));
    }
    pub(super) fn substr(&mut self, from: usize, to: usize) {
        self.num(from as i64);
        self.num(to as i64);
        self.op(OpSubstr, 3, Some(to - from));
    }
    pub(super) fn substr_dyn(&mut self, len: usize) {
        self.dup();
        self.num(len as i64);
        self.op(OpAdd, 2, Some(0));
        self.op(OpSubstr, 3, Some(len));
    }
    pub(super) fn read(&mut self, at: usize, len: usize) {
        self.num(at as i64);
        self.num((at + len) as i64);
        self.op(OpTxPayloadSubstr, 2, Some(len));
    }
    pub(super) fn read_dyn(&mut self, len: usize) {
        self.op(OpDup, 0, Some(0));
        self.num(len as i64);
        self.op(OpAdd, 2, Some(0));
        self.op(OpTxPayloadSubstr, 2, Some(len));
    }
    pub(super) fn widen(&mut self) {
        if self.top().width != 16 {
            self.data(&eq_(ZERO));
            self.f(OpQm31Add);
        }
    }
    pub(super) fn fail_branch(&mut self, label: String) {
        let id = self.checks.len() as i64;
        self.checks.push(label);
        Self::raw_num(&mut self.s, FAIL_BASE + 2 * id);
        Self::raw_num(&mut self.s, FAIL_BASE + 2 * id + 1);
        self.s.push(OpTxPayloadSubstr);
    }
    pub(super) fn check(&mut self, label: &str) {
        if self.debug {
            self.op(OpEqual, 2, Some(0));
            self.op(OpNotIf, 1, None);
            self.fail_branch(label.to_string());
            self.s.push(OpEndIf);
        } else {
            self.op(OpEqualVerify, 2, None);
        }
    }
    pub(super) fn check_num(&mut self, label: &str) {
        if self.debug {
            self.op(OpNumEqual, 2, Some(0));
            self.op(OpNotIf, 1, None);
            self.fail_branch(label.to_string());
            self.s.push(OpEndIf);
        } else {
            self.op(OpNumEqualVerify, 2, None);
        }
    }
    pub(super) fn iff(&mut self, body: impl FnOnce(&mut G)) {
        self.op(OpIf, 1, None);
        let before = self.st.clone();
        body(self);
        assert_eq!(self.st, before, "branch must be stack-neutral");
        self.s.push(OpEndIf);
    }
    pub(super) fn bit(&mut self, n: &str, i: u32) {
        self.pick(n);
        if i > 0 {
            self.num(1i64 << i);
            self.op(OpDiv, 2, Some(0));
        }
        self.num(2);
        self.op(OpMod, 2, Some(0));
    }
}
