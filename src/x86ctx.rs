// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Alice
//! A **causal x86-64 length decoder**, used as an entropy-coder context.
//!
//! `binaries` is the largest non-media pot in this corpus set and the one place where the
//! CM lane codes bytes whose *structure* it knows nothing about: after `BCJ3` the stream is
//! undifferentiated to the mixer, which sees orders 1-6, sparse pairs, words, a line model
//! and a match model over it and cannot tell an opcode from a displacement. This module
//! derives that structure from the bytes themselves - no side information, no header,
//! nothing the decoder does not already have - so a context built on it costs exactly
//! nothing on data that is not code.
//!
//! ## Why a linear sweep is the right model here
//!
//! The CM lane codes byte `i` knowing only bytes `0..i`; whatever it derives must be a
//! function of the prefix. A **linear sweep** - start at a byte, decode one instruction at
//! a time - is exactly such a function: the role of byte `i` is decided by the opcodes and
//! ModRM bytes before it. Real `.text` is compiler output, and a sweep from its start stays
//! in sync for long stretches; where it drifts (an inline jump table, an alignment pad) it
//! drifts for a bounded stretch and the next instruction boundary brings it back. That is
//! enough for a *context*: a context that is 90 % right reads 90 % of the structure, and
//! the mixer allocates weight to it by how much it is worth.
//!
//! `BCJ3` is length-preserving and rewrites only operand bytes, so the sweep over the
//! *filtered* bytes - the only bytes the CM lane is given - parses the same instructions
//! the unfiltered stream would: the operands differ, the boundaries do not.
//!
//! ## The roles
//!
//! Eight, three bits, and they are the field a byte belongs to:
//!
//! | code | role | what the byte is |
//! |---|---|---|
//! | 0 | `START` | the first byte of an instruction: a prefix or the opcode, not yet known |
//! | 1 | `PREFIX` | a legacy prefix, a `REX`, or a `VEX`/`EVEX` payload byte |
//! | 2 | `OP1` | the opcode byte, one-byte map |
//! | 3 | `OP2` | the opcode byte after `0F`, after `0F 38`/`0F 3A`, or a `VEX` one |
//! | 4 | `MODRM` | the ModRM byte |
//! | 5 | `SIB` | the SIB byte |
//! | 6 | `DISP` | a displacement byte (1 or 4 of them) |
//! | 7 | `IMM` | an immediate byte (1, 2, 3, 4 or 8 of them) |
//!
//! Every role is a *prediction made before the byte is coded*: the model knows the opcode
//! and the ModRM long before the displacement arrives, so a `DISP` byte can be coded by a
//! counter table keyed on "a displacement, column 2 of 4, of a `mov`" instead of by an
//! order-2 context that also sees the byte in front of it.
//!
//! ## What it is not
//!
//! It is **not** a disassembler: it does not validate operand forms, it does not follow
//! branches, and where the ISA is ambiguous (the group opcodes whose immediate width the
//! ModRM's reg field decides) it resolves the ambiguity with the bytes it has. A wrong
//! entry costs a desynchronised stretch, never a wrong byte - nothing here is inverted, and
//! a reader runs the same sweep over the same bytes.
//!
//! The one bounded resource is the 15-byte x86 instruction limit; a sweep that would exceed
//! it restarts at `PREFIX`, which is the fault a real decoder reports anyway.

// ---------------------------------------------------------------- role codes

/// The first byte of an instruction: no prefix has been read yet, so this byte is either
/// the first legacy prefix or the opcode.
pub const ROLE_START: u8 = 0;
/// A legacy prefix, a `REX`, or a `VEX`/`EVEX` payload byte, after the first one.
pub const ROLE_PREFIX: u8 = 1;
/// The opcode byte.
pub const ROLE_OP1: u8 = 2;
/// The opcode byte after `0F`, after `0F 38`/`0F 3A`, or selected by a `VEX` prefix.
pub const ROLE_OP2: u8 = 3;
/// The ModRM byte.
pub const ROLE_MODRM: u8 = 4;
/// The SIB byte.
pub const ROLE_SIB: u8 = 5;
/// A displacement byte.
pub const ROLE_DISP: u8 = 6;
/// An immediate byte.
pub const ROLE_IMM: u8 = 7;

/// The longest x86 instruction, in bytes. A sweep that exceeds it restarts.
pub const MAX_LEN: u8 = 15;

// -------------------------------------------------------------- opcode tables

/// What a length decoder needs to know about one opcode.
#[derive(Clone, Copy)]
struct Info {
    /// The opcode takes a ModRM byte.
    modrm: bool,
    /// Immediate bytes after the ModRM/SIB/displacement chain: 0, 1, 2, 3, 4 or 8.
    imm: u8,
    /// The immediate width depends on `modrm.reg`: `1` = only `reg <= 1` has one (the
    /// `F6`/`F7` group), `2` = only `reg == 0` (the `C6`/`C7` group), `0` = never.
    group: u8,
    /// The opcode does not exist in 64-bit mode, or is unassigned. This is the signal the
    /// region class is built on: compiler output is nearly all valid opcodes, data is a
    /// third unassigned ones, and that rate is what separates the two.
    invalid: bool,
}

const NONE: Info = Info {
    modrm: false,
    imm: 0,
    group: 0,
    invalid: false,
};
const BAD: Info = Info {
    modrm: false,
    imm: 0,
    group: 0,
    invalid: true,
};
const MODRM: Info = Info {
    modrm: true,
    imm: 0,
    group: 0,
    invalid: false,
};
const fn m_i(n: u8) -> Info {
    Info {
        modrm: true,
        imm: n,
        group: 0,
        invalid: false,
    }
}
const fn i_(n: u8) -> Info {
    Info {
        modrm: false,
        imm: n,
        group: 0,
        invalid: false,
    }
}

/// The one-byte opcode map, as the three things a length decoder needs.
///
/// The 64-bit map is not the 32-bit one: `06/07/0E/16/17/1E/60/61/82/9A/CE/D4/D5/D6` are
/// invalid and therefore single bytes, `40-4F` are `REX` rather than `inc`/`dec`, and the
/// `0F` escape never reaches this table. Invalid entries decode as one-byte instructions,
/// which is what keeps the sweep moving instead of stopping.
fn one_byte(op: u8) -> Info {
    match op {
        // ALU r/m forms, `mov`, `lea`, `pop r/m`.
        0x00..=0x03
        | 0x08..=0x0B
        | 0x10..=0x13
        | 0x18..=0x1B
        | 0x20..=0x23
        | 0x28..=0x2B
        | 0x30..=0x33
        | 0x38..=0x3B
        | 0x84..=0x8F => MODRM,
        // The AL/eAX, imm forms.
        0x04 | 0x0C | 0x14 | 0x1C | 0x24 | 0x2C | 0x34 | 0x3C => i_(1),
        0x05 | 0x0D | 0x15 | 0x1D | 0x25 | 0x2D | 0x35 | 0x3D => i_(4),
        // DAA/DAS/AAA/AAS and the invalid slots: one byte each, and counted as such.
        0x06 | 0x07 | 0x0E | 0x16 | 0x17 | 0x1E | 0x27 | 0x2F | 0x37 | 0x3F | 0x60 | 0x61
        | 0x82 | 0x9A | 0xCE | 0xD4 | 0xD5 | 0xD6 => BAD,
        // push/pop r64.
        0x50..=0x5F => NONE,
        // MOVSXD and the rest of the 0x63 slot.
        0x63 => MODRM,
        0x68 => i_(4),
        0x69 => m_i(4),
        0x6A => i_(1),
        0x6B => m_i(1),
        // String I/O.
        0x6C..=0x6F => NONE,
        // Jcc rel8.
        0x70..=0x7F => i_(1),
        // Group 1 arithmetic with an immediate.
        0x80 => m_i(1),
        0x81 => m_i(4),
        0x83 => m_i(1),
        // nop/xchg, cwde/cdq, fwait, pushf/popf, sahf/lahf.
        0x90..=0x99 | 0x9B..=0x9F => NONE,
        // The moffs forms: an address-sized immediate, 8 bytes in 64-bit mode.
        0xA0..=0xA3 => i_(8),
        0xA4..=0xA7 | 0xAA..=0xAF => NONE,
        0xA8 => i_(1),
        0xA9 => i_(4),
        // mov r8,imm8 / mov an earlier sweep,imm32 (imm64 under `REX.W`).
        0xB0..=0xB7 => i_(1),
        0xB8..=0xBF => i_(4),
        // The shift group's imm8 forms.
        0xC0 | 0xC1 => m_i(1),
        0xC2 => i_(2),
        0xC3 => NONE,
        // Group 11 `mov r/m, imm`: only `/0` has an immediate.
        0xC6 => Info {
            modrm: true,
            imm: 1,
            group: 2,
            invalid: false,
        },
        0xC7 => Info {
            modrm: true,
            imm: 4,
            group: 2,
            invalid: false,
        },
        0xC8 => i_(3),
        0xC9 => NONE,
        0xCA => i_(2),
        0xCB..=0xCF => NONE,
        // The shift/rotate group, x87, xlat.
        0xD0..=0xD3 => MODRM,
        0xD7 => NONE,
        0xD8..=0xDF => MODRM,
        // loop/jcxz rel8, in/out imm8, call/jmp rel32, jmp rel8.
        0xE0..=0xE7 => i_(1),
        0xE8 | 0xE9 => i_(4),
        0xEA => NONE,
        0xEB => i_(1),
        0xEC..=0xEF => NONE,
        0xF1 | 0xF4 | 0xF5 | 0xF8..=0xFD => NONE,
        // Group 3: `/0` and `/1` are `test r/m, imm`.
        0xF6 => Info {
            modrm: true,
            imm: 1,
            group: 1,
            invalid: false,
        },
        0xF7 => Info {
            modrm: true,
            imm: 4,
            group: 1,
            invalid: false,
        },
        0xFE | 0xFF => MODRM,
        // `0F` is the escape and is handled before this table is consulted.
        _ => BAD,
    }
}

/// The `0F` map. `0F 38` and `0F 3A` are three-byte escapes and are handled by the state
/// machine, not here.
fn two_byte(op: u8) -> Info {
    match op {
        // Group 6/7/9, `syscall`.., `prefetch`, `femms`; `0F 0F` is 3DNow (ModRM + imm8).
        0x00..=0x03 => MODRM,
        0x05..=0x0B => NONE,
        0x0D | 0x0E => MODRM,
        0x0F => m_i(1),
        0x10..=0x1F => MODRM,
        // mov to/from CR/DR.
        0x20..=0x23 => MODRM,
        0x24..=0x27 => NONE,
        0x28..=0x2F => MODRM,
        0x30..=0x37 => NONE,
        // cmovcc.
        0x40..=0x4F => MODRM,
        // SSE/SSE2 and MMX. `0F 77` is `emms`, the one slot in the block with no ModRM.
        0x50..=0x76 => MODRM,
        0x77 => NONE,
        0x78..=0x7F => MODRM,
        // Jcc rel32.
        0x80..=0x8F => i_(4),
        // setcc.
        0x90..=0x9F => MODRM,
        0xA0..=0xA2 => NONE,
        0xA3 => MODRM,
        0xA4 => m_i(1),
        0xA5 => MODRM,
        0xA6..=0xAA => NONE,
        0xAB => MODRM,
        0xAC => m_i(1),
        0xAD..=0xAF => MODRM,
        0xB0..=0xB9 => MODRM,
        0xBA => m_i(1),
        0xBB..=0xBF => MODRM,
        0xC0 | 0xC1 => MODRM,
        0xC2 => m_i(1),
        0xC3 => MODRM,
        0xC4..=0xC6 => m_i(1),
        0xC7 => MODRM,
        0xC8..=0xCF => NONE,
        0xD0..=0xFF => MODRM,
        // Unassigned low slots: one byte, and a signal that the sweep is not in code.
        _ => BAD,
    }
}

/// Legacy prefixes, `REX`, and the `VEX`/`EVEX` lead bytes.
fn is_prefix(b: u8) -> bool {
    matches!(
        b,
        0xF0 | 0xF2 | 0xF3 | 0x2E | 0x36 | 0x3E | 0x26 | 0x64 | 0x65 | 0x66 | 0x67 | 0x40..=0x4F
    )
}

// -------------------------------------------------------------------- the state

/// Stage of the sweep: which field the *next* byte belongs to.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Stage {
    /// No byte of this instruction has been read: the next one is the first prefix or
    /// the opcode.
    Start,
    /// At least one prefix has been read; the next byte is another prefix or the opcode.
    Prefix,
    /// Inside a `VEX`/`EVEX` prefix's payload, `vex_left` bytes still to come.
    Vex,
    Op1,
    Op2,
    Op3,
    ModRm,
    Sib,
    Disp,
    Imm,
}

/// Where the sweep is, and everything a *context* wants to know about it.
///
/// `Copy`, small, no allocation: `CmModel` holds one and steps it once per coded byte, in
/// the same place the word and line state are advanced.
#[derive(Clone, Copy, Debug)]
pub struct State {
    stage: Stage,
    /// Bytes left in the current `DISP`/`IMM` field.
    rem: u8,
    /// Bytes left in the current `VEX`/`EVEX` payload.
    vex_left: u8,
    /// The opcode byte that opened the current instruction, kept for the rest of it.
    op: u8,
    /// The second opcode byte for the `0F` forms; `0` when the one-byte map was used.
    op2: u8,
    /// Column inside the current field: `0` for its first byte.
    col: u8,
    /// The ModRM byte, which the `SIB` and the displacement are read against.
    modrm: u8,
    /// Bytes of the current instruction decoded so far.
    len: u8,
    /// Prefixes read for this instruction, clipped at 3.
    prefix_n: u8,
    /// The current instruction takes a ModRM.
    has_modrm: bool,
    /// Immediate bytes to append after the ModRM/SIB/displacement chain.
    imm: u8,
    /// Who decides the immediate width: `0` nobody, `1` `reg <= 1`, `2` `reg == 0`.
    group: u8,
    /// `REX.W`: `B8..BF` carry an 8-byte immediate instead of a 4-byte one.
    rex_w: bool,
    /// The opcode now being read comes from the `0F` map, because a `VEX` prefix said so.
    vex_map: u8,

    // ----------------------------------------------- derived signals, for contexts
    /// Zero bytes immediately before this position, clipped at 15.
    zero_run: u8,
    /// A leaky integral of bytes the sweep could not place: an unassigned opcode or a
    /// run past the 15-byte instruction limit. Compiler output keeps this near zero,
    /// data drives it up, and that is what [`State::region`] reads.
    bad_score: u8,
    /// Bytes since the last `E8`/`E9` opcode byte, clipped at 15 (`15` = further or none).
    since_call: u8,
    /// Column inside the four-byte operand of the most recent `E8`/`E9`, `4` outside one.
    call_col: u8,
    /// The operand of the last *completed* `E8`/`E9` site, as it lies in the stream.
    prev_target: u32,
    /// The operand being accumulated for the site in progress.
    cur_target: u32,
    /// Length of the instruction before the current one, clipped at 15.
    prev_len: u8,

    // ------------------------------------- second-order signals (`exp4` bit 15)
    /// The opcode byte of the last *completed* instruction, and its `0F`-map partner
    /// (`0` when the one-byte map was used). The first rung of the structure ladder
    /// above the role: two instructions and the pair between them.
    prev_op: u8,
    prev_op2: u8,
    /// A `0x66` operand-size prefix was read for the instruction in progress. With
    /// `rex_w` this is the whole of the operand size a length decoder can know.
    p66: bool,
    /// The bytes of the current field so far, as a sign class: `0` no byte yet, `1` all
    /// `0x00`, `2` all `0xFF`, `3` anything else. This is the signal that says whether a
    /// four-byte field is an **address** (`BCJ` rewrote a RIP-relative displacement into
    /// an absolute one, whose high bytes are nearly always `00`) or an **immediate**.
    field_sign: u8,
    /// The byte just stepped completed a four-byte `E8`/`E9` operand.
    call_done: bool,
}

impl Default for State {
    fn default() -> Self {
        Self::new()
    }
}

impl State {
    pub fn new() -> Self {
        State {
            stage: Stage::Start,
            rem: 0,
            vex_left: 0,
            op: 0,
            op2: 0,
            col: 0,
            modrm: 0,
            len: 0,
            prefix_n: 0,
            has_modrm: false,
            imm: 0,
            group: 0,
            rex_w: false,
            vex_map: 0,
            zero_run: 0,
            bad_score: 0,
            since_call: 15,
            call_col: 4,
            prev_target: 0,
            cur_target: 0,
            prev_len: 0,
            prev_op: 0,
            prev_op2: 0,
            p66: false,
            field_sign: 0,
            call_done: false,
        }
    }

    /// The role of the byte at the current position, decided before it is decoded.
    #[inline]
    pub fn role(&self) -> u8 {
        match self.stage {
            Stage::Start => ROLE_START,
            Stage::Prefix | Stage::Vex => ROLE_PREFIX,
            Stage::Op1 => ROLE_OP1,
            Stage::Op2 | Stage::Op3 => ROLE_OP2,
            Stage::ModRm => ROLE_MODRM,
            Stage::Sib => ROLE_SIB,
            Stage::Disp => ROLE_DISP,
            Stage::Imm => ROLE_IMM,
        }
    }

    /// Which of the field's bytes this is, clipped at 3. A displacement's four bytes are
    /// four distributions and so are an `imm32`'s; a prefix run's are not.
    #[inline]
    pub fn column(&self) -> u8 {
        self.col.min(3)
    }

    /// The opcode byte of the instruction in progress; `0` before one is read.
    #[inline]
    pub fn op(&self) -> u8 {
        self.op
    }

    /// Legacy/`REX`/`VEX` prefixes read so far for this instruction, clipped at 3. `0`
    /// means "this byte may still be the opcode".
    #[inline]
    pub fn prefixes(&self) -> u8 {
        self.prefix_n.min(3)
    }

    /// The instruction's opcode byte, folded to sixteen groups.
    ///
    /// The high nibble of the one-byte map is a real grouping - `0x0-0x3` arithmetic,
    /// `0x4` `REX`, `0x5` push/pop, `0x7` short branches, `0x8` `mov`, `0xB` `mov`-imm,
    /// `0xC`/`0xD` shifts, `0xE` calls and jumps, `0xF` the flag and group block - and an
    /// `0F`-map opcode carries bit 4 so the SSE block cannot collide with `mov`.
    #[inline]
    pub fn op_class(&self) -> u8 {
        if self.vex_map != 0 || self.op2 != 0 {
            0x10 | (self.op2 >> 4)
        } else {
            self.op >> 4
        }
    }

    /// The leaky integral behind [`State::region`], for a probe that wants the raw value.
    #[inline]
    pub fn bad_score(&self) -> u8 {
        self.bad_score
    }

    /// Zero bytes behind this position, clipped at 15. Inter-section padding and `.rdata`
    /// are runs of `00`, and the entropy there is not the entropy of code.
    #[inline]
    pub fn zero_run(&self) -> u8 {
        self.zero_run
    }

    /// How much of the recent past the sweep could not place, as four classes.
    ///
    /// `0` is compiler output and `3` is data. This is the section-boundary proxy: a
    /// block that crosses out of `.text` into resources is a block whose opcode stream
    /// stops being a stream of real instructions, and that crossing is the entropy dip
    /// the coder pays for. It is derived from the bytes alone, so the reader computes the
    /// same thing.
    #[inline]
    pub fn region(&self) -> u8 {
        match self.bad_score {
            0..=15 => 0,
            16..=39 => 1,
            40..=71 => 2,
            _ => 3,
        }
    }

    /// Bytes since the last `E8`/`E9` opcode byte, clipped at 15.
    #[inline]
    pub fn since_call(&self) -> u8 {
        self.since_call
    }

    /// Column inside the four-byte operand of the most recent `E8`/`E9`, or `4` outside one.
    #[inline]
    pub fn call_col(&self) -> u8 {
        self.call_col
    }

    /// Byte `col` of the previous completed call/jmp operand.
    ///
    /// `BCJ` rewrote that operand from a displacement into an absolute target, and the four
    /// bytes of an absolute target are four different distributions: the *same* column of
    /// the previous target predicts this one, and no order-k context can see it, because
    /// the distance back to the previous call is not a fixed offset.
    #[inline]
    pub fn prev_target_col(&self, col: u8) -> u8 {
        (self.prev_target >> (8 * (col & 3))) as u8
    }

    /// The whole operand of the last completed `E8`/`E9` site.
    #[inline]
    pub fn prev_target(&self) -> u32 {
        self.prev_target
    }

    /// Length of the instruction before the current one, clipped at 15.
    #[inline]
    pub fn prev_len(&self) -> u8 {
        self.prev_len
    }

    /// Bytes of the current instruction decoded so far, clipped at 15.
    #[inline]
    pub fn ins_pos(&self) -> u8 {
        self.len.min(15)
    }

    /// The opcode byte of the **last completed instruction**; `0` before one is read.
    ///
    /// [`State::op`] is this instruction's opcode, which says what *this* opcode is
    /// likely to be only through the byte already coded. This one is the previous
    /// instruction's, so it is available on the **first** byte of an instruction - which
    /// is the byte an opcode bigram has to predict.
    #[inline]
    pub fn prev_op(&self) -> u8 {
        self.prev_op
    }

    /// The `0F`-map opcode byte of the last completed instruction; `0` when it came from
    /// the one-byte map. With [`State::prev_op`] this is the whole of the previous
    /// instruction's identity, which [`State::op`] alone cannot be (a `0F`-prefixed
    /// opcode reads as `0F` there).
    #[inline]
    pub fn prev_op2(&self) -> u8 {
        self.prev_op2
    }

    /// The **operand size** the instruction in progress implies: `0` default (32-bit),
    /// `1` `0x66` (16-bit), `2` `REX.W` (64-bit).
    ///
    /// `REX.W` wins over the operand-size prefix in 64-bit mode, which is the rule a
    /// length decoder already applies to the `B8..BF` immediate and to nothing else. A
    /// four-byte displacement and an eight-byte immediate are the same eight bytes to
    /// orders 1-6; this is the one bit of state that says which form the operands will
    /// take before they arrive.
    #[inline]
    pub fn opsize(&self) -> u8 {
        match (self.rex_w, self.p66) {
            (true, _) => 2,
            (false, true) => 1,
            (false, false) => 0,
        }
    }

    /// The current field's bytes so far as a sign class: `0` none yet, `1` all `0x00`,
    /// `2` all `0xFF`, `3` other. Valid for any field; the context built on it is offered
    /// only inside operand fields, where address-or-immediate is the question.
    #[inline]
    pub fn field_sign(&self) -> u8 {
        self.field_sign
    }

    /// The byte just stepped completed a four-byte `E8`/`E9` operand, so
    /// [`State::prev_target`] was updated by that step.
    #[inline]
    pub fn call_done(&self) -> bool {
        self.call_done
    }

    /// Whether the role is an operand field: the ModRM/SIB/displacement chain or the
    /// immediate. These are the four slots of the instruction where "an address or a
    /// constant" is the thing to decide.
    #[inline]
    pub fn in_operand_field(&self) -> bool {
        matches!(self.role(), ROLE_MODRM | ROLE_SIB | ROLE_DISP | ROLE_IMM)
    }

    /// Advance with the byte that was just coded.
    ///
    /// The only caller is the model's per-byte hook, so the argument is always the byte at
    /// the position the last [`State::role`] described.
    pub fn step(&mut self, b: u8) {
        // The signals every branch below keeps up to date, and that cost nothing to keep.
        self.zero_run = if b == 0 {
            (self.zero_run + 1).min(15)
        } else {
            0
        };
        // Leaky: `-1/8` per byte, `+16` for a byte the sweep cannot place. A quarter of
        // unassigned opcodes - what data gives - holds it pinned near the top; the odd
        // pad byte in code cannot lift it at all.
        self.bad_score = self.bad_score.saturating_sub(self.bad_score >> 3);
        self.since_call = (self.since_call + 1).min(15);
        self.call_done = false;
        // The field's sign class, accumulated over the bytes of the field *before* this
        // one. `col` is this byte's index inside the field and every field start resets
        // it to zero, so `col == 0` is exactly "this byte opens the field".
        let sign = if b == 0 {
            1
        } else if b == 0xFF {
            2
        } else {
            3
        };
        self.field_sign = if self.col == 0 {
            sign
        } else if self.field_sign == sign {
            sign
        } else {
            3
        };
        if self.call_col < 4 {
            self.cur_target |= (b as u32) << (8 * self.call_col);
            self.call_col += 1;
            if self.call_col == 4 {
                self.prev_target = self.cur_target;
                self.call_done = true;
            }
        }

        let role = self.role();
        if role == ROLE_START {
            self.stage = Stage::Prefix;
        }
        self.len = self.len.saturating_add(1);
        if self.len > MAX_LEN {
            // A real decoder calls this a fault; restarting is what keeps a sweep that
            // went wrong from staying wrong for a megabyte.
            self.finish_instr();
            self.bad_score = self.bad_score.saturating_add(16);
            self.start_op1(b);
            return;
        }
        self.col = self.col.saturating_add(1);
        match role {
            ROLE_START | ROLE_PREFIX => self.step_prefix(b),
            ROLE_OP1 => self.start_op1(b),
            // Two-byte and three-byte maps share a role code but not a body: the third
            // opcode byte of `0F 38`/`0F 3A` is not a `0F`-map opcode and does not get
            // the second map's immediate table.
            ROLE_OP2 => {
                if self.stage == Stage::Op3 {
                    self.step_op3(b);
                } else {
                    self.step_op2(b);
                }
            }
            ROLE_MODRM => self.step_modrm(b),
            ROLE_SIB => self.step_sib(b),
            ROLE_DISP => self.step_disp(),
            ROLE_IMM => self.step_imm(),
            _ => {}
        }
    }

    /// End the current instruction and start the next one at `PREFIX`.
    fn finish_instr(&mut self) {
        self.prev_len = self.len.min(15);
        // The completed instruction's identity becomes the next one's history. Read
        // before the resets below, because that is what makes the opcode bigram available
        // on an instruction's *first* byte.
        self.prev_op = self.op;
        self.prev_op2 = self.op2;
        self.len = 0;
        self.prefix_n = 0;
        self.col = 0;
        self.op = 0;
        self.op2 = 0;
        self.modrm = 0;
        self.has_modrm = false;
        self.imm = 0;
        self.group = 0;
        self.rex_w = false;
        self.p66 = false;
        self.vex_map = 0;
        self.vex_left = 0;
        self.rem = 0;
        self.stage = Stage::Start;
    }

    /// A prefix byte: stay in the prefix region, or start a `VEX`/`EVEX` payload, or - if
    /// the byte is not a prefix at all - read it as the opcode it must be.
    fn step_prefix(&mut self, b: u8) {
        if self.stage == Stage::Vex {
            // The first payload byte carries the map: `VEX` 3-byte keeps `mmmmm` in bits
            // 0-4, `EVEX` keeps `mmm` in bits 0-2. The 2-byte `VEX` has no map bits and is
            // always the `0F` map.
            if self.vex_map == 0 {
                let m = if b & 0x04 != 0 && b & 0x08 == 0 {
                    b & 0x07
                } else {
                    b & 0x1F
                };
                self.vex_map = match m {
                    1 => 1,
                    2 => 2,
                    3 => 3,
                    _ => 1,
                };
            }
            self.vex_left -= 1;
            self.col = 0;
            if self.vex_left == 0 {
                self.stage = Stage::Op1;
            }
            return;
        }
        match b {
            0x40..=0x4F => {
                if b & 0x08 != 0 {
                    self.rex_w = true;
                }
                self.col = 0;
            }
            // `VEX`/`EVEX` lead bytes: two-byte `VEX` has one payload byte, three-byte
            // `VEX` two, `EVEX` three. Treating them as ordinary prefixes would misparse
            // every AVX instruction, which in a modern `cargo.exe` is a large slice of
            // `.text`.
            0xC4 => {
                self.prefix_n = (self.prefix_n + 1).min(3);
                self.vex_left = 2;
                self.vex_map = 0;
                self.stage = Stage::Vex;
                self.col = 0;
            }
            0xC5 => {
                self.prefix_n = (self.prefix_n + 1).min(3);
                self.vex_left = 1;
                self.vex_map = 1;
                self.stage = Stage::Vex;
                self.col = 0;
            }
            0x62 => {
                self.prefix_n = (self.prefix_n + 1).min(3);
                self.vex_left = 3;
                self.vex_map = 0;
                self.stage = Stage::Vex;
                self.col = 0;
            }
            _ => {
                if is_prefix(b) {
                    self.prefix_n = (self.prefix_n + 1).min(3);
                    if b == 0x66 {
                        self.p66 = true;
                    }
                    self.col = 0;
                } else {
                    self.start_op1(b);
                }
            }
        }
    }

    /// Read a one-byte-map (or `VEX`-selected) opcode byte.
    fn start_op1(&mut self, b: u8) {
        self.op = b;
        self.col = 0;
        if b == 0xE8 || b == 0xE9 {
            // A `call`/`jmp rel32` site: the four bytes after it are the operand, and
            // `BCJ` has already rewritten them into an absolute target.
            self.since_call = 0;
            self.call_col = 0;
            self.cur_target = 0;
        }
        if self.vex_map != 0 {
            // Every `VEX`/`EVEX` instruction takes a ModRM, and its map supplies the
            // immediate: the `0F 3A` map always has an `imm8`.
            self.op2 = b;
            self.has_modrm = true;
            self.imm = if self.vex_map == 3 {
                1
            } else {
                two_byte(b).imm
            };
            self.group = 0;
            self.stage = Stage::ModRm;
            return;
        }
        if b == 0x0F {
            self.stage = Stage::Op2;
            return;
        }
        let info = one_byte(b);
        if info.invalid {
            self.bad_score = self.bad_score.saturating_add(16);
        }
        self.has_modrm = info.modrm;
        self.imm = info.imm;
        self.group = info.group;
        if self.rex_w && (0xB8..=0xBF).contains(&b) {
            self.imm = 8;
        }
        self.enter_operands();
    }

    /// After the opcode: ModRM, or the immediate chain, or the end.
    fn enter_operands(&mut self) {
        if self.has_modrm {
            self.stage = Stage::ModRm;
            self.col = 0;
        } else {
            self.enter_tail();
        }
    }

    /// After the ModRM/SIB/displacement chain: the immediate, if any, or the end.
    fn enter_tail(&mut self) {
        if self.imm > 0 {
            self.stage = Stage::Imm;
            self.rem = self.imm;
            self.col = 0;
        } else {
            self.finish_instr();
        }
    }

    fn step_op2(&mut self, b: u8) {
        self.op2 = b;
        self.col = 0;
        if b == 0x38 || b == 0x3A {
            self.vex_map = if b == 0x38 { 2 } else { 3 };
            self.stage = Stage::Op3;
            return;
        }
        let info = two_byte(b);
        if info.invalid {
            self.bad_score = self.bad_score.saturating_add(16);
        }
        self.has_modrm = info.modrm;
        self.imm = info.imm;
        self.group = info.group;
        if !info.modrm && !matches!(info.imm, 0) {
            // `0F 80..8F` are `Jcc rel32`: no ModRM, one immediate.
            self.enter_tail();
        } else {
            self.enter_operands();
        }
    }

    fn step_op3(&mut self, b: u8) {
        self.op2 = b;
        self.col = 0;
        // Both three-byte maps take a ModRM; `0F 3A` adds an `imm8`.
        self.has_modrm = true;
        self.imm = if self.vex_map == 3 { 1 } else { 0 };
        self.group = 0;
        self.enter_operands();
    }

    fn step_modrm(&mut self, b: u8) {
        self.modrm = b;
        self.col = 0;
        if self.group != 0 {
            let reg = (b >> 3) & 7;
            let limit = if self.group == 1 { 1 } else { 0 };
            if reg > limit {
                self.imm = 0;
            }
        }
        let md = b >> 6;
        let rm = b & 7;
        if md == 3 {
            self.enter_tail();
        } else if rm == 4 {
            self.stage = Stage::Sib;
        } else if md == 0 && rm == 5 {
            self.stage = Stage::Disp;
            self.rem = 4;
        } else if md == 1 {
            self.stage = Stage::Disp;
            self.rem = 1;
        } else if md == 2 {
            self.stage = Stage::Disp;
            self.rem = 4;
        } else {
            self.enter_tail();
        }
    }

    fn step_sib(&mut self, b: u8) {
        self.col = 0;
        // The displacement after a SIB byte is decided by the *ModRM's* mode, and a
        // `mod = 00` frame with `base = 101` is the one form that carries one anyway. The
        // two together are `[rsp+disp32]` and its relatives, which is a large share of
        // compiled code: getting this wrong desynchronised the sweep on every one of them.
        match self.modrm >> 6 {
            0 if b & 7 == 5 => {
                self.stage = Stage::Disp;
                self.rem = 4;
            }
            1 => {
                self.stage = Stage::Disp;
                self.rem = 1;
            }
            2 => {
                self.stage = Stage::Disp;
                self.rem = 4;
            }
            _ => self.enter_tail(),
        }
    }

    fn step_disp(&mut self) {
        self.rem -= 1;
        if self.rem == 0 {
            self.enter_tail();
        }
    }

    fn step_imm(&mut self) {
        self.rem -= 1;
        if self.rem == 0 {
            self.finish_instr();
        }
    }
}

/// One row of the sweep, for a probe's own diagnostics: every derived signal the
/// candidate contexts key on, for one byte position. The model itself calls
/// [`State::step`] and reads the accessors; this exists so a measurement can be checked
/// against the same numbers without a second implementation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Row {
    pub role: u8,
    pub column: u8,
    pub prefixes: u8,
    pub op: u8,
    pub region: u8,
    pub since_call: u8,
    pub call_col: u8,
    pub prev_target: u32,
    pub prev_len: u8,
    pub ins_pos: u8,
    pub zero_run: u8,
}

/// Sweep a whole buffer, one [`Row`] per input byte, taken *before* the byte is stepped -
/// which is exactly what the model sees when it codes that byte.
pub fn sweep(data: &[u8]) -> Vec<Row> {
    let mut st = State::new();
    let mut out = Vec::with_capacity(data.len());
    for &b in data {
        out.push(Row {
            role: st.role(),
            column: st.column(),
            prefixes: st.prefixes(),
            op: st.op(),
            region: st.region(),
            since_call: st.since_call(),
            call_col: st.call_col(),
            prev_target: st.prev_target(),
            prev_len: st.prev_len(),
            ins_pos: st.ins_pos(),
            zero_run: st.zero_run(),
        });
        st.step(b);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Roles for a byte string, taken before each byte is stepped - exactly what the
    /// model reads when it codes that byte.
    fn roles(data: &[u8]) -> Vec<u8> {
        sweep(data).into_iter().map(|r| r.role).collect()
    }

    #[test]
    fn a_call_and_its_operand_are_five_instructions_worth_of_roles() {
        // `E8 rel32` then `C3` (ret): the operand's four bytes are `IMM`, not opcodes, and
        // the instruction after the call starts a fresh instruction.
        let s = roles(&[0xE8, 0x11, 0x22, 0x33, 0x44, 0xC3]);
        assert_eq!(
            s,
            vec![ROLE_START, ROLE_IMM, ROLE_IMM, ROLE_IMM, ROLE_IMM, ROLE_START],
            "E8 takes a 4-byte immediate and C3 starts the next instruction"
        );
    }

    #[test]
    fn a_modrm_with_a_displacement_puts_the_displacement_where_it_belongs() {
        // `48 8B 84 24 F0 FF FF FF` = mov rax, [rsp-0x10]: REX.W, opcode, ModRM (mod=10,
        // rm=100 -> SIB), SIB, then the four displacement bytes.
        let s = roles(&[0x48, 0x8B, 0x84, 0x24, 0xF0, 0xFF, 0xFF, 0xFF, 0xC3]);
        assert_eq!(
            s,
            vec![
                ROLE_START,  // 48 - the REX is read as a prefix-or-opcode, then accepted
                ROLE_PREFIX, // 8B - the opcode follows a prefix
                ROLE_MODRM,
                ROLE_SIB,
                ROLE_DISP,
                ROLE_DISP,
                ROLE_DISP,
                ROLE_DISP,
                ROLE_START, // C3 ret
            ]
        );
    }

    #[test]
    fn the_two_byte_map_and_the_three_byte_escape_land_on_their_own_roles() {
        // `0F 10 00` = movups xmm0, [rax]; `0F 38 F0 00` = movbe eax, [rax].
        let s = roles(&[0x0F, 0x10, 0x00, 0x0F, 0x38, 0xF0, 0x07, 0xC3]);
        assert_eq!(
            s,
            vec![
                ROLE_START, ROLE_OP2, ROLE_MODRM, ROLE_START, ROLE_OP2,
                ROLE_OP2, // the third opcode byte of the `0F 38` escape
                ROLE_MODRM, ROLE_START,
            ]
        );
    }

    #[test]
    fn a_vex_prefix_is_three_role_bytes_and_its_opcode_takes_a_modrm() {
        // `C5 F8 28 08` = vmovaps xmm1, [rax]: 2-byte VEX payload, opcode, ModRM.
        let s = roles(&[0xC5, 0xF8, 0x28, 0x08, 0xC3]);
        assert_eq!(
            s,
            vec![ROLE_START, ROLE_PREFIX, ROLE_OP1, ROLE_MODRM, ROLE_START]
        );
    }

    #[test]
    fn the_sweep_never_looks_at_a_byte_before_stepping_it() {
        // Causality is the contract: the role of byte `i` must be the same whether the
        // buffer ends there or runs on. Anything that peeks ahead would break this, and a
        // reader has no way to reproduce it.
        let data: Vec<u8> = (0..4096u32)
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
            .collect();
        let full = sweep(&data);
        for cut in [1usize, 2, 3, 7, 64, 4095] {
            let part = sweep(&data[..cut]);
            assert_eq!(part, full[..cut], "prefix of length {cut} differs");
        }
    }

    #[test]
    fn the_instruction_position_never_leaves_the_architectural_limit() {
        // `ins_pos` is what the model reads, so what it may never do is wander past 15:
        // the sweep restarts an instruction that would exceed the limit, which is the
        // fault a real decoder reports. `ins_pos` is clipped at `MAX_LEN`, and the byte
        // that *trips* the limit is the one observed at 15 - the restart happens on it.
        let data: Vec<u8> = (0..65536u32).map(|i| (i >> 3) as u8).collect();
        let rows = sweep(&data);
        let worst = rows.iter().map(|r| r.ins_pos).max().unwrap_or(0);
        assert!(worst <= MAX_LEN, "ins_pos reached {worst}");
        assert!(
            worst == MAX_LEN,
            "a monotone byte ramp has to reach the limit"
        );
        // And the restart is real: the ramp desynchronises, so the sweep reports faults.
        let mut st = State::new();
        let mut faults = 0usize;
        for &b in &data {
            let before = st.ins_pos();
            st.step(b);
            if before == MAX_LEN && st.ins_pos() == 0 {
                faults += 1;
            }
        }
        assert!(faults > 0, "no overflow restart on a byte ramp");
    }

    #[test]
    fn a_call_site_tracks_its_operand_column_and_the_previous_target() {
        let mut st = State::new();
        // Two `call rel32` sites back to back, each with a distinct operand.
        let mut seen = Vec::new();
        for b in [0xE8u8, 0x10, 0x00, 0x00, 0x00, 0xE8, 0x20, 0x00, 0x00, 0x00] {
            seen.push((st.call_col(), st.prev_target()));
            st.step(b);
        }
        // The column walks 0..3 across the operand and then parks at 4, and the target
        // only becomes "the previous one" once all four bytes have arrived.
        assert_eq!(
            seen,
            vec![
                (4, 0),
                (0, 0),
                (1, 0),
                (2, 0),
                (3, 0),
                (4, 0x10),
                (0, 0x10),
                (1, 0x10),
                (2, 0x10),
                (3, 0x10),
            ]
        );
        assert_eq!(st.prev_target(), 0x20, "the second site completed");
        assert_eq!(st.call_col(), 4);
        st.step(0xC3);
        assert_eq!(st.prev_target(), 0x20);
        assert_eq!(st.call_col(), 4);
        assert_eq!(st.since_call(), 5, "five bytes since the last call opcode");
    }

    #[test]
    fn compiler_output_keeps_the_region_class_at_zero_and_data_does_not() {
        // The region class is the section-boundary signal: a run of unassigned opcodes -
        // which is what data is and what compiler output is not - has to lift it. This
        // pins the direction, not a threshold on any particular corpus.
        let code: Vec<u8> = (0..4096u32)
            .flat_map(|i| match i % 8 {
                0 => vec![0x48],
                1 => vec![0x8B],
                2 => vec![(i >> 3) as u8 & 0x3f],
                3 => vec![0x24],
                _ => vec![0x00, 0x00, 0x00, 0x00][..1].to_vec(),
            })
            .collect();
        let rows = sweep(&code);
        let zero = rows.iter().filter(|r| r.region == 0).count();
        assert!(
            zero * 10 > rows.len() * 9,
            "plain code should stay in class 0: {zero} of {}",
            rows.len()
        );
        // `0x06 0x07 0x0E 0x16 0x17 0x1E 0x60 0x61` are invalid in 64-bit mode.
        let data: Vec<u8> = (0..4096)
            .map(|i| [0x06u8, 0x07, 0x0E, 0x16][i % 4])
            .collect();
        let rows = sweep(&data);
        let top = rows.iter().filter(|r| r.region >= 2).count();
        assert!(top * 10 > rows.len() * 8, "invalid opcodes should lift it");
    }
}
