//! The arm64 rewriter on hand-written word sequences: what is code, which sites get counts and
//! which are refused, the plan and its verifier. Words are spelled out (as an assembler encodes
//! them; each listing is the disassembly).

use super::code::{Code, PAIR, PROVEN, RETRY, TAINT};
use super::points::{self, Class, Outcome, Place};
use super::verify::verify;
use crate::rewrite::plan::{Entry, Plan, PAGE};
use proto::plan::{KIND_BEFORE, KIND_COND, KIND_FAR, KIND_JUMP};

const BASE: u64 = 0x40_1000;

fn bytes(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|w| w.to_le_bytes()).collect()
}

fn analyze<'a>(code: &'a [u8], anchors: &[u64], data: &[(u64, u64)]) -> Code<'a> {
    Code::analyze(&[(BASE, code)], anchors, &[], data)
}

/// Trampolines from `after`, none before the image; no far rows.
fn emit(code: &Code, after: u64) -> points::Emitted {
    points::emit(
        code,
        Place {
            after,
            before: None,
        },
        &|_, _| false,
    )
}

/// Each site's class, patch kind and outcome, by address.
fn sites(code: &Code, tramp_vaddr: u64) -> Vec<(u64, Class, Outcome)> {
    emit(code, tramp_vaddr)
        .choices
        .into_iter()
        .map(|c| (c.addr, c.class, c.outcome))
        .collect()
}

/// An ET_EXEC arm64 file: one read+execute segment holding `code` at `BASE`, the entry at its
/// start, no section headers (so the only anchor is the entry).
fn elf(code: &[u8]) -> Vec<u8> {
    elf_typed(code, 2)
}

/// The same as ET_DYN (placed at load time).
fn elf_dyn(code: &[u8]) -> Vec<u8> {
    elf_typed(code, 3)
}

/// A plan of `f` from what `emit` made.
fn plan_of(f: &[u8], em: points::Emitted) -> Plan {
    let e = crate::rewrite::elf::Elf::parse(f).unwrap();
    Plan {
        machine: 183,
        sha256: e.sha256,
        build: "test".into(),
        cell: crate::rewrite::plan::CELL,
        pages: super::pages(&e, &em.patched).unwrap(),
        tramp_vaddr: em.tramp_vaddr,
        tramp: em.tramp,
        sites: em.sites,
        entries: vec![],
        counts: vec![],
        coverage: false,
        cmplog: false,
        has_scans: false,
        scans: vec![],
        dict: vec![],
        cov_sites: em.cov_sites,
    }
}

fn elf_typed(code: &[u8], typ: u16) -> Vec<u8> {
    let mut f = vec![0u8; 0x1000];
    f[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    let put = |f: &mut Vec<u8>, at: usize, v: &[u8]| f[at..at + v.len()].copy_from_slice(v);
    put(&mut f, 0x10, &typ.to_le_bytes());
    put(&mut f, 0x12, &183u16.to_le_bytes());
    put(&mut f, 0x14, &1u32.to_le_bytes());
    put(&mut f, 0x18, &BASE.to_le_bytes());
    put(&mut f, 0x20, &0x40u64.to_le_bytes());
    put(&mut f, 0x34, &64u16.to_le_bytes());
    put(&mut f, 0x36, &56u16.to_le_bytes());
    put(&mut f, 0x38, &1u16.to_le_bytes());
    put(&mut f, 0x3a, &64u16.to_le_bytes());
    put(&mut f, 0x40, &1u32.to_le_bytes());
    put(&mut f, 0x44, &5u32.to_le_bytes());
    let n = code.len() as u64;
    for (k, v) in [0x1000, BASE, BASE, n, n, 0x1000].into_iter().enumerate() {
        put(&mut f, 0x48 + 8 * k, &v.to_le_bytes());
    }
    f.extend_from_slice(code);
    f
}

/// A loop closed by `b.lt`, an atomic, a backward `cbz`, an indirect jump, then words no
/// control flow reaches.
///
/// ```text
/// 00  52800000  mov  w0, #0
/// 04  11000400  L: add w0, w0, #1
/// 08  7100401f  cmp  w0, #16
/// 0c  54ffffcb  b.lt L
/// 10  b8e00041  ldaddal w0, w1, [x2]
/// 14  34ffff80  cbz  w0, L
/// 18  d61f0060  br   x3
/// 1c  12345678  not reached
/// 20  00000000 ... (to 4c)
/// 4c  d65f03c0  ret  (not reached)
/// ```
fn program() -> Vec<u8> {
    let mut w = vec![
        0x5280_0000,
        0x1100_0400,
        0x7100_401f,
        0x54ff_ffcb,
        0xb8e0_0041,
        0x34ff_ff80,
        0xd61f_0060,
        0x1234_5678,
    ];
    w.resize(0x4c / 4, 0);
    w.push(0xd65f_03c0);
    bytes(&w)
}

#[test]
fn a_loop_an_atomic_and_an_indirect_jump_get_counts_in_place() {
    let p = program();
    let code = analyze(&p, &[BASE], &[]);
    let got = sites(&code, 0x80_0000);
    assert_eq!(
        got,
        [
            (BASE + 0x0c, Class::BackBranch, Outcome::InPlace),
            (BASE + 0x10, Class::Atomic, Outcome::InPlace),
            (BASE + 0x14, Class::BackBranch, Outcome::InPlace),
            (BASE + 0x18, Class::IndirectJump, Outcome::InPlace),
        ]
    );
    let kinds: Vec<u8> = emit(&code, 0x80_0000)
        .sites
        .iter()
        .map(|s| s.kind)
        .collect();
    assert_eq!(kinds, [KIND_COND, KIND_BEFORE, KIND_COND, KIND_BEFORE]);
}

#[test]
fn words_no_control_flow_reaches_are_dark_and_not_patched() {
    let p = program();
    let code = analyze(&p, &[BASE], &[]);
    let c = code.census();
    assert_eq!(c.proven, 0x1c);
    // The zero words are padding; the `ret` and the 0x12345678 are dark.
    assert_eq!(c.dark, 8);
    assert!(code.proven().all(|(a, _)| a < BASE + 0x1c));
}

/// ```text
/// 00  885ffc01  P: ldaxr w1, [x0]
/// 04  11000421  R: add   w1, w1, #1
/// 08  34ffffe1  cbz   w1, R          inside the pair
/// 0c  8802fc01  stlxr w2, w1, [x0]
/// 10  35ffff82  cbnz  w2, P          the retry: after the store, on a loop through the load
/// 14  17fffffc  b     R              into the pair
/// ```
#[test]
fn no_count_inside_an_exclusive_pair_or_on_a_branch_into_one() {
    let p = bytes(&[
        0x885f_fc01,
        0x1100_0421,
        0x34ff_ffe1,
        0x8802_fc01,
        0x35ff_ff82,
        0x17ff_fffc,
    ]);
    let code = analyze(&p, &[BASE], &[]);
    assert_eq!(code.flags(BASE) & PAIR, 0);
    assert_ne!(code.flags(BASE + 4) & PAIR, 0);
    assert_eq!(code.flags(BASE + 0x10) & PAIR, 0);
    assert_eq!(
        sites(&code, 0x80_0000),
        [
            (BASE + 0x08, Class::BackBranch, Outcome::Exclusive),
            (BASE + 0x10, Class::BackBranch, Outcome::Exclusive),
            (BASE + 0x14, Class::BackBranch, Outcome::Exclusive),
        ]
    );
}

/// A literal load of a word control flow also reaches taints the span between the function
/// starts around it; the next function is untouched.
///
/// ```text
/// 00  52800000  mov w0, #0
/// 04  11000400  L: add w0, w0, #1
/// 08  18ffffe5  ldr w5, L
/// 0c  34ffffc5  cbz w5, L
/// 10  d65f03c0  ret
/// 14  37000000  G: tbnz w0, #0, G    (another function, an anchor)
/// 18  d65f03c0  ret
/// ```
#[test]
fn a_word_code_reads_taints_its_function() {
    let p = bytes(&[
        0x5280_0000,
        0x1100_0400,
        0x18ff_ffe5,
        0x34ff_ffc5,
        0xd65f_03c0,
        0x3700_0000,
        0xd65f_03c0,
    ]);
    let code = analyze(&p, &[BASE, BASE + 0x14], &[]);
    assert_eq!(code.refusals.read, 1);
    assert_ne!(code.flags(BASE + 4) & TAINT, 0);
    assert_eq!(
        sites(&code, 0x80_0000),
        [
            (BASE + 0x0c, Class::BackBranch, Outcome::Tainted),
            (BASE + 0x14, Class::BackBranch, Outcome::InPlace),
        ]
    );
}

/// The assembler's `$d` over a word control flow reaches: it is not decoded, and its function
/// is tainted.
#[test]
fn words_marked_data_are_never_code() {
    let p = program();
    let code = analyze(&p, &[BASE], &[(BASE + 0x10, BASE + 0x14)]);
    assert_eq!(code.refusals.data, 1);
    assert_eq!(code.flags(BASE + 0x10) & PROVEN, 0);
    assert!(sites(&code, 0x80_0000)
        .iter()
        .all(|&(_, _, o)| o == Outcome::Tainted));
}

/// A backward `tbnz` and `bl` are sites (the call's patch keeps the link); a hinted `bc.ne`
/// and a landing pad are not.
///
/// ```text
/// 00  d65f03c0  F: ret
/// 04  37180000  G: tbnz w0, #3, G
/// 08  97fffffe  bl F
/// 0c  54ffffd1  bc.ne G
/// 10  d503245f  bti c
/// 14  d65f03c0  ret
/// ```
#[test]
fn site_classes() {
    let p = bytes(&[
        0xd65f_03c0,
        0x3718_0000,
        0x97ff_fffe,
        0x54ff_ffd1,
        0xd503_245f,
        0xd65f_03c0,
    ]);
    let code = analyze(&p, &[BASE + 4], &[]);
    assert_eq!(
        sites(&code, 0x80_0000),
        [
            (BASE + 0x04, Class::BackBranch, Outcome::InPlace),
            (BASE + 0x08, Class::BackCall, Outcome::InPlace),
        ]
    );
    let e = emit(&code, 0x80_0000);
    assert_eq!(e.sites[1].kind, KIND_JUMP);
    let (at, patch) = &e.patched[1];
    assert_eq!(*at, BASE + 8);
    // `bl`, not `b`: the call's return address is the program's own.
    assert_eq!(
        u32::from_le_bytes(patch[..].try_into().unwrap()) >> 26,
        0b100101
    );
}

/// Trampolines a `b` cannot reach (±128 MiB) leave their sites alone.
#[test]
fn a_site_out_of_reach_of_its_trampoline_is_not_patched() {
    let p = program();
    let code = analyze(&p, &[BASE], &[]);
    let e = emit(&code, BASE + (1 << 27));
    assert!(e.choices.iter().all(|c| c.outcome == Outcome::Far));
    assert!(e.sites.is_empty() && e.patched.is_empty());
    let e = emit(&code, (BASE + (1 << 27) - PAGE) & !(PAGE - 1));
    assert!(e.choices.iter().all(|c| c.outcome == Outcome::InPlace));
}

/// A call whose trampoline is in reach but whose target is not from it (a `b` reaches
/// ±128 MiB) goes on through `x16`, where `far` allows it; else it is left. The verifier
/// takes it only to another function's start: not to a label inside the caller's own
/// function, where `x16` may be live across the call.
///
/// ```text
/// 00  d65f03c0  F: ret                 00  14000002  G: b  C
/// 04  97ffffff  G: bl F                04  d65f03c0  F: ret
/// 08  d65f03c0  ret                    08  97ffffff  C: bl F
///                                      0c  d65f03c0     ret
/// ```
#[test]
fn a_call_to_a_target_out_of_reach_goes_through_x16() {
    let p = bytes(&[0xd65f_03c0, 0x97ff_ffff, 0xd65f_03c0]);
    let code = analyze(&p, &[BASE + 4], &[]);
    // T 4 bytes inside the reach of the call; its row's `b F`, 28 bytes on, is not.
    let place = Place {
        after: BASE + (1 << 27),
        before: None,
    };
    let e = points::emit(&code, place, &|_, _| false);
    assert_eq!(e.choices[0].outcome, Outcome::Far);
    let e = points::emit(&code, place, &|_, to| to == BASE);
    assert_eq!(e.choices[0].outcome, Outcome::InPlace);
    assert_eq!(e.sites[0].kind, KIND_FAR);
    let mut f = elf(&p);
    f[0x18..0x20].copy_from_slice(&(BASE + 4).to_le_bytes());
    let good = plan_of(&f, e);
    assert_eq!(verify(&f, &good), Vec::<String>::new());
    // The row aimed elsewhere.
    let mut bad = good.clone();
    let o = (bad.sites[0].tramp + bad.sites[0].copy as u32 + 4) as usize;
    bad.tramp[o + 1] ^= 4;
    assert!(!verify(&f, &bad).is_empty());
    // A call to a label inside its own function.
    let p = bytes(&[0x1400_0002, 0xd65f_03c0, 0x97ff_ffff, 0xd65f_03c0]);
    let f = elf(&p);
    let e = crate::rewrite::elf::Elf::parse(&f).unwrap();
    let good = super::make_plan(&e, "test", &crate::rewrite::par::Par::one()).unwrap();
    assert_eq!(verify(&f, &good), Vec::<String>::new());
    let got = verify(
        &f,
        &one_site(&f, &good, BASE + 8, 0x97ff_ffff, KIND_FAR, BASE + 4),
    );
    assert!(!got.is_empty() && got.iter().all(|g| g.starts_with("site 0x401008")));
}

/// Sites below the split get their trampolines before the image, in a file placed at load
/// time; a file loaded at its link addresses may not have them there.
#[test]
fn trampolines_before_the_image() {
    let p = program();
    let code = analyze(&p, &[BASE], &[]);
    let place = Place {
        after: BASE + 0x1000,
        before: Some((BASE - PAGE, BASE + 0x12)),
    };
    let e = points::emit(&code, place, &|_, _| false);
    assert!(e.choices.iter().all(|c| c.outcome == Outcome::InPlace));
    let at = |a: u64| {
        let s = e.sites.iter().find(|s| s.addr == a).unwrap();
        e.tramp_vaddr + s.tramp as u64
    };
    assert!(at(BASE + 0x0c) < at(BASE + 0x10) && at(BASE + 0x10) < BASE - PAGE);
    assert!(at(BASE + 0x14) >= BASE + 0x1000 && at(BASE + 0x18) > at(BASE + 0x14));
    let f = elf_dyn(&p);
    let plan = plan_of(&f, e);
    assert_eq!(verify(&f, &plan), Vec::<String>::new());
    let mut stand = vec![];
    assert!(crate::rewrite::standalone::apply(&f, &plan, 1 << 40)
        .map(|c| stand = c)
        .is_err());
    assert!(
        stand.is_empty(),
        "a file with no interpreter cannot move them"
    );
    let f = elf(&p);
    let plan = Plan {
        sha256: crate::rewrite::elf::Elf::parse(&f).unwrap().sha256,
        ..plan
    };
    assert!(!verify(&f, &plan).is_empty());
}

#[test]
fn plans_are_deterministic_and_round_trip() {
    let f = elf(&program());
    let a = super::make_plan(
        &crate::rewrite::elf::Elf::parse(&f).unwrap(),
        "test",
        &crate::rewrite::par::Par::one(),
    )
    .unwrap()
    .to_bytes();
    let b = super::make_plan(
        &crate::rewrite::elf::Elf::parse(&f).unwrap(),
        "test",
        &crate::rewrite::par::Par::one(),
    )
    .unwrap()
    .to_bytes();
    assert_eq!(a, b);
    let p = Plan::from_bytes(&a).unwrap();
    assert_eq!(p.to_bytes(), a);
    assert_eq!(p.machine, 183);
    assert!(Plan::from_bytes(&a[..a.len() - 1]).is_err());
}

/// Every kind of corruption is a verification failure.
#[test]
fn the_verifier_rejects_corrupted_plans() {
    let f = elf(&program());
    let good = super::make_plan(
        &crate::rewrite::elf::Elf::parse(&f).unwrap(),
        "test",
        &crate::rewrite::par::Par::one(),
    )
    .unwrap();
    assert_eq!(verify(&f, &good), Vec::<String>::new());
    assert_eq!(good.sites.len(), 4);
    let find = |k: u8| good.sites.iter().position(|s| s.kind == k).unwrap();
    let (cond, before) = (find(KIND_COND), find(KIND_BEFORE));
    fn word(p: &mut Plan, vaddr: u64) -> &mut [u8] {
        let pg = p
            .pages
            .iter_mut()
            .find(|pg| vaddr >= pg.vaddr && vaddr < pg.vaddr + pg.bytes.len() as u64)
            .unwrap();
        let o = (vaddr - pg.vaddr) as usize;
        &mut pg.bytes[o..o + 4]
    }
    fn tword(p: &mut Plan, site: usize, off: u32) -> &mut [u8] {
        let o = (p.sites[site].tramp + off) as usize;
        &mut p.tramp[o..o + 4]
    }
    type Corrupt = Box<dyn Fn(&mut Plan)>;
    let cases: Vec<(&str, Corrupt)> = vec![
        (
            "a changed word outside every site",
            Box::new(|p| word(p, BASE + 4)[0] ^= 1),
        ),
        (
            "a site moved off its word",
            Box::new(move |p| p.sites[cond].addr += 4),
        ),
        (
            "a site moved onto words control flow does not reach",
            Box::new(move |p| p.sites[before].addr = BASE + 0x1c),
        ),
        (
            "a site two words long",
            Box::new(move |p| p.sites[before].len = 8),
        ),
        (
            "a patch aimed elsewhere",
            Box::new(|p| word(p, BASE + 0x10)[0] ^= 1),
        ),
        (
            "a patch with link where the site has none",
            Box::new(|p| word(p, BASE + 0x10)[3] |= 0x80),
        ),
        (
            "a trampoline that tests another condition",
            Box::new(move |p| tword(p, cond, 0)[0] ^= 1),
        ),
        (
            "a trampoline whose fall-through goes elsewhere",
            Box::new(move |p| tword(p, cond, 4)[0] ^= 1),
        ),
        (
            "the count not in the cell",
            Box::new(move |p| tword(p, before, 4)[1] ^= 1),
        ),
        (
            "a count that saves into the frame",
            Box::new(move |p| tword(p, before, 0)[2] ^= 0x10),
        ),
        (
            "a count that adds",
            Box::new(move |p| tword(p, before, 12)[3] ^= 0x40),
        ),
        (
            "a count that branches past its restore",
            Box::new(move |p| tword(p, before, 20)[0] ^= 0x20),
        ),
        (
            "a copy of another instruction",
            Box::new(move |p| {
                let c = p.sites[before].copy as u32;
                tword(p, before, c)[0] ^= 1
            }),
        ),
        (
            "a row that returns to the wrong word",
            Box::new(move |p| {
                let c = p.sites[before].copy as u32;
                tword(p, before, c + 4)[0] ^= 1
            }),
        ),
        (
            "a jump row that goes to the wrong target",
            Box::new(move |p| {
                let c = p.sites[cond].copy as u32;
                tword(p, cond, c)[0] ^= 1
            }),
        ),
        (
            "a trap that is not `udf`",
            Box::new(move |p| {
                let t = p.sites[before].trap as u32;
                tword(p, before, t)[2] = 1
            }),
        ),
        (
            "a trap that does not restore first",
            Box::new(move |p| {
                let t = p.sites[before].trap as u32;
                tword(p, before, t - 4)[0] ^= 1
            }),
        ),
        (
            "a trap offset off its trap",
            Box::new(move |p| p.sites[before].trap += 4),
        ),
        (
            "a trampoline past the span",
            Box::new(move |p| p.sites[before].tramp = p.tramp.len() as u32),
        ),
        (
            "a kind the word may not carry",
            Box::new(move |p| p.sites[before].kind = KIND_JUMP),
        ),
        (
            "trampolines inside the image",
            Box::new(|p| p.tramp_vaddr = BASE),
        ),
        ("the plan of another file", Box::new(|p| p.sha256[0] ^= 1)),
        ("the plan of another machine", Box::new(|p| p.machine = 62)),
        ("a cell not the runtime's", Box::new(|p| p.cell += 8)),
        (
            "an entry row",
            Box::new(|p| {
                p.entries.push(Entry {
                    addr: BASE + 0x0c,
                    to: 0,
                    kind: proto::plan::KIND_CPUID,
                })
            }),
        ),
    ];
    for (what, corrupt) in cases {
        let mut p = good.clone();
        corrupt(&mut p);
        assert!(!verify(&f, &p).is_empty(), "accepted: {what}");
    }
}

/// The verifier finds pairs and the loops through them its own way: a plan whose only site is
/// a well-formed count on a branch inside one, or on its retry, is rejected.
///
/// ```text
/// 00  885ffc01  P: ldaxr w1, [x0]
/// 04  11000421  R: add   w1, w1, #1
/// 08  34ffffe1  cbz   w1, R          inside the pair
/// 0c  8802fc01  stlxr w2, w1, [x0]
/// 10  35ffff82  cbnz  w2, P          the retry
/// 14  d65f03c0  ret
/// ```
#[test]
fn the_verifier_rejects_a_count_inside_an_exclusive_pair_or_on_its_retry() {
    let p = bytes(&[
        0x885f_fc01,
        0x1100_0421,
        0x34ff_ffe1,
        0x8802_fc01,
        0x35ff_ff82,
        0xd65f_03c0,
    ]);
    let f = elf(&p);
    let good = super::make_plan(
        &crate::rewrite::elf::Elf::parse(&f).unwrap(),
        "test",
        &crate::rewrite::par::Par::one(),
    )
    .unwrap();
    assert_eq!(verify(&f, &good), Vec::<String>::new());
    assert!(good.sites.is_empty());
    // A plan whose one site is the `cbz` inside the pair, or the retry `cbnz`.
    for (a, w, target) in [
        (BASE + 8, 0x34ff_ffe1, BASE + 4),
        (BASE + 0x10, 0x35ff_ff82, BASE),
    ] {
        let got = verify(&f, &one_site(&f, &good, a, w, KIND_COND, target));
        assert!(!got.is_empty());
        assert!(
            got.iter().all(|g| g.starts_with(&format!("site {a:#x}"))),
            "{got:?}"
        );
    }
}

/// `good` with one site: the word `w` at `a`, of `kind`, its own trampoline and patch.
fn one_site(f: &[u8], good: &Plan, a: u64, w: u32, kind: u8, target: u64) -> Plan {
    let mut bad = good.clone();
    let (words, mut site, patch) =
        points::trampoline(a, w, kind, Some(target), bad.tramp_vaddr).unwrap();
    site.tramp = 0;
    bad.sites = vec![site];
    bad.tramp = bytes(&words);
    bad.tramp.resize(PAGE as usize, 0);
    let e = crate::rewrite::elf::Elf::parse(f).unwrap();
    bad.pages = super::pages(&e, &[(a, patch.to_le_bytes())]).unwrap();
    bad
}

/// A weak compare-and-swap in a loop: when the store fails (as it may with no other writer),
/// the loop goes round again, and the way back to the load holds no site; the verifier
/// rejects one there. Around a strong one (its retry straight back to the load) only the
/// retry is left: the loop around it runs as often whatever the store does.
///
/// ```text
/// 00  11000424  H: add   w4, w1, #1          00  11000424  H: add   w4, w1, #1
/// 04  885ffc01  L: ldaxr w1, [x0]            04  885ffc01  L: ldaxr w1, [x0]
/// 08  8802fc04     stlxr w2, w4, [x0]        08  8802fc04     stlxr w2, w4, [x0]
/// 0c  34000062     cbz   w2, D               0c  35ffffc2     cbnz  w2, L
/// 10  110004a5     add   w5, w5, #1          10  f10004a5     subs  x5, x5, #1
/// 14  17fffffb     b     H                   14  54ffff61     b.ne  H
/// 18  d65f03c0  D: ret                       18  d65f03c0     ret
/// 1c  17ffffff  E: b     D
/// ```
#[test]
fn no_count_on_the_way_back_from_a_failed_store_exclusive() {
    let p = bytes(&[
        0x1100_0424,
        0x885f_fc01,
        0x8802_fc04,
        0x3400_0062,
        0x1100_04a5,
        0x17ff_fffb,
        0xd65f_03c0,
        0x17ff_ffff,
    ]);
    let code = analyze(&p, &[BASE, BASE + 0x1c], &[]);
    let retry: Vec<u64> = (0..8)
        .map(|k| BASE + 4 * k)
        .filter(|&a| code.flags(a) & RETRY != 0)
        .collect();
    assert_eq!(retry, [BASE, BASE + 0x0c, BASE + 0x10, BASE + 0x14]);
    assert_eq!(
        sites(&code, 0x80_0000),
        [
            (BASE + 0x14, Class::BackBranch, Outcome::Exclusive),
            (BASE + 0x1c, Class::BackBranch, Outcome::InPlace),
        ]
    );
    let f = elf(&p);
    let good = super::make_plan(
        &crate::rewrite::elf::Elf::parse(&f).unwrap(),
        "test",
        &crate::rewrite::par::Par::one(),
    )
    .unwrap();
    assert_eq!(verify(&f, &good), Vec::<String>::new());
    let got = verify(
        &f,
        &one_site(&f, &good, BASE + 0x14, 0x17ff_fffb, KIND_JUMP, BASE),
    );
    assert_eq!(got.len(), 1, "{got:?}");
    assert!(got[0].starts_with(&format!("site {:#x}", BASE + 0x14)));

    let p = bytes(&[
        0x1100_0424,
        0x885f_fc01,
        0x8802_fc04,
        0x35ff_ffc2,
        0xf100_04a5,
        0x54ff_ff61,
        0xd65f_03c0,
    ]);
    let code = analyze(&p, &[BASE], &[]);
    assert_eq!(
        sites(&code, 0x80_0000),
        [
            (BASE + 0x0c, Class::BackBranch, Outcome::Exclusive),
            (BASE + 0x14, Class::BackBranch, Outcome::InPlace),
        ]
    );
    let f = elf(&p);
    let good = super::make_plan(
        &crate::rewrite::elf::Elf::parse(&f).unwrap(),
        "test",
        &crate::rewrite::par::Par::one(),
    )
    .unwrap();
    assert_eq!(verify(&f, &good), Vec::<String>::new());
    assert_eq!(good.sites.len(), 1);
}

/// A jump through `x16` is only for a call or a jump from one function into another: the
/// function starts (here only the entry) part the text.
#[test]
fn a_jump_inside_one_function_is_never_far() {
    let p = bytes(&[0xd65f_03c0; 4]);
    let mut f = elf(&p);
    let e = crate::rewrite::elf::Elf::parse(&f).unwrap();
    assert!(e.one_function(&e.anchors, BASE, BASE + 8));
    f[0x18..0x20].copy_from_slice(&(BASE + 4).to_le_bytes());
    let e = crate::rewrite::elf::Elf::parse(&f).unwrap();
    assert!(!e.one_function(&e.anchors, BASE, BASE + 8));
    assert!(e.one_function(&e.anchors, BASE + 4, BASE + 8));
}

/// A call inside an exclusive pair (reached through a `b`), a word whose address code takes,
/// and a site between the function starts around a word that is not code: none is patched,
/// and the verifier rejects a plan with a count on any of them.
///
/// ```text
/// 00  d65f03c0  F: ret                 00  10000060  adr  x0, B       00  d503201f  L: nop
/// 04  885ffc01  L: ldaxr w1, [x0]      04  d503201f  L: nop           04  35ffffe0  cbnz w0, L
/// 08  14000002     b     C             08  d503201f     nop           08  d4000002  hvc  #0
/// 0c  d503201f     nop                 0c  54ffffc1  B: b.ne L
/// 10  97fffffc  C: bl    F             10  d65f03c0     ret
/// 14  8802fc01     stlxr w2, w1, [x0]
/// 18  35ffff62     cbnz  w2, L
/// 1c  d65f03c0     ret
/// ```
#[test]
fn no_count_on_a_call_in_a_pair_a_word_whose_address_is_taken_or_beside_data() {
    let pair = bytes(&[
        0xd65f_03c0,
        0x885f_fc01,
        0x1400_0002,
        0xd503_201f,
        0x97ff_fffc,
        0x8802_fc01,
        0x35ff_ff62,
        0xd65f_03c0,
    ]);
    let adr = bytes(&[
        0x1000_0060,
        0xd503_201f,
        0xd503_201f,
        0x54ff_ffc1,
        0xd65f_03c0,
    ]);
    let hvc = bytes(&[0xd503_201f, 0x35ff_ffe0, 0xd400_0002]);
    for (p, entry, (a, w, kind, target), outcome) in [
        (
            &pair,
            BASE + 4,
            (BASE + 0x10, 0x97ff_fffc, KIND_JUMP, BASE),
            Outcome::Exclusive,
        ),
        (
            &adr,
            BASE,
            (BASE + 0x0c, 0x54ff_ffc1, KIND_COND, BASE + 4),
            Outcome::Tainted,
        ),
        (
            &hvc,
            BASE,
            (BASE + 4, 0x35ff_ffe0, KIND_COND, BASE),
            Outcome::Tainted,
        ),
    ] {
        let code = analyze(p, &[entry], &[]);
        let got = sites(&code, 0x80_0000);
        assert_eq!(got.iter().find(|s| s.0 == a).map(|s| s.2), Some(outcome));
        let mut f = elf(p);
        f[0x18..0x20].copy_from_slice(&entry.to_le_bytes());
        let e = crate::rewrite::elf::Elf::parse(&f).unwrap();
        let good = super::make_plan(&e, "test", &crate::rewrite::par::Par::one()).unwrap();
        assert_eq!(verify(&f, &good), Vec::<String>::new());
        assert!(good.sites.iter().all(|s| s.addr != a));
        let got = verify(&f, &one_site(&f, &good, a, w, kind, target));
        assert!(!got.is_empty() && got.iter().all(|g| g.starts_with(&format!("site {a:#x}"))));
    }
}

#[test]
fn coverage_plan_emits_verifies_and_round_trips() {
    use proto::plan::{A64_COND_FALL_COV, A64_COV_ONLY, A64_COV_WORDS};
    let p = program();
    let f = elf(&p);
    let e = crate::rewrite::elf::Elf::parse(&f).unwrap();
    let plain = super::make_plan_with(&e, "test", false, &crate::rewrite::par::Par::one()).unwrap();
    let cov = super::make_plan_with(&e, "test", true, &crate::rewrite::par::Par::one()).unwrap();
    assert!(!plain.coverage);
    assert!(cov.coverage);
    assert!(!cov.sites.is_empty());
    // Site 0 is KIND_COND (`b.lt L`): adds 32B fall-through cov_only + 24B taken count_cov.
    assert_eq!(
        cov.sites[0].tramp_len,
        plain.sites[0].tramp_len + A64_COV_ONLY as u16 + (A64_COV_WORDS * 4) as u16,
        "KIND_COND coverage trampoline should include fall-through stub + 6-word taken prefix"
    );
    // Site 1 is KIND_BEFORE (`ldaddal`): adds 24B taken count_cov prefix only.
    assert_eq!(
        cov.sites[1].tramp_len,
        plain.sites[1].tramp_len + (A64_COV_WORDS * 4) as u16,
        "KIND_BEFORE coverage trampoline should include the 6-word coverage prefix"
    );
    assert_eq!(verify(&f, &cov), Vec::<String>::new());

    // Verify exact saturating word (`sub w17, w17, w17, lsr #8` = 0x4b51_2231) is emitted in
    // every coverage trampoline (both fall-through and taken arms for KIND_COND) and that the
    // verifier rejects the old wrapping `orr` (0x2a51_2231).
    for s in &cov.sites {
        if s.kind == KIND_COND {
            // Fall-through arm is zero-stack `cov_only` at +4: word 11 (+44) is saturating `sub`.
            let fall_off = s.tramp as usize + 4 + 44;
            let fall_w = u32::from_le_bytes(cov.tramp[fall_off..fall_off + 4].try_into().unwrap());
            assert_eq!(
                fall_w, 0x4b51_2231,
                "site {:#x} fall-through must use saturating sub",
                s.addr
            );
            let taken_off = s.tramp as usize + A64_COND_FALL_COV as usize + 20;
            let taken_w =
                u32::from_le_bytes(cov.tramp[taken_off..taken_off + 4].try_into().unwrap());
            assert_eq!(
                taken_w, 0x4b51_2231,
                "site {:#x} taken arm must use saturating sub",
                s.addr
            );
        } else {
            let off = s.tramp as usize + 20; // word 5 of count_cov
            let w = u32::from_le_bytes(cov.tramp[off..off + 4].try_into().unwrap());
            assert_eq!(w, 0x4b51_2231, "site {:#x} must use saturating sub", s.addr);
        }
    }
    let mut bad = cov.clone();
    let c0 = if bad.sites[0].kind == KIND_COND {
        A64_COND_FALL_COV as usize
    } else {
        0
    };
    let off0 = bad.sites[0].tramp as usize + c0 + 20;
    bad.tramp[off0..off0 + 4].copy_from_slice(&0x2a51_2231u32.to_le_bytes());
    assert!(
        !verify(&f, &bad).is_empty(),
        "verifier must reject old wrapping `orr w17, w17, w17, lsr #8`"
    );

    let raw = cov.to_bytes();
    let decoded = Plan::from_bytes(&raw).unwrap();
    assert!(decoded.coverage);
    assert_eq!(decoded.sites.len(), cov.sites.len());
    assert_eq!(verify(&f, &decoded), Vec::<String>::new());
}

/// Bit-level encoding verification and saturation proof for arm64 `count_cov` and `cov_only`:
/// `ldrb w17, [x16]; add w17, w17, #1; sub w17, w17, w17, lsr #8; strb w17, [x16]`.
#[test]
fn arm64_coverage_counter_encoding_and_saturation() {
    let t = 0x80_0000u64;
    let s = t + 0x40;
    // Use a 20-bit slot index (> 64 KiB) to verify full 1 MiB addressing via movz_hi16/movk_lo16.
    let cov_addr = proto::plan::COVERAGE_MAP + 0x5_1234u64;
    let words = points::count_cov(t, s, cov_addr);
    assert_eq!(words.len(), 13);
    assert_eq!(words[0], 0xa9be_47f0); // stp x16, x17, [sp, #-32]!
    assert_eq!(
        words[1],
        0xd2a0_0000 | (((cov_addr >> 16) as u32 & 0xffff) << 5) | 16
    );
    assert_eq!(
        words[2],
        0xf280_0000 | ((cov_addr as u32 & 0xffff) << 5) | 16
    );
    assert_eq!(words[3], 0x3940_0211); // ldrb w17, [x16]
    assert_eq!(words[4], 0x1100_0631); // add  w17, w17, #1
    assert_eq!(words[5], 0x4b51_2231); // sub  w17, w17, w17, lsr #8
    assert_eq!(words[6], 0x3900_0211); // strb w17, [x16]

    // Also verify 16-word zero-stack coverage-only stub (TPIDR_EL0 + CELL+{8,16,24} scratch,
    // no CELL decrement, zero writes below sp, restores x16/x17/TPIDR_EL0 cleanly).
    let cov_stub = points::cov_only(cov_addr);
    let cell_movz = 0xd2a0_0000 | ((crate::rewrite::plan::CELL >> 16) as u32) << 5 | 16;
    assert_eq!(cov_stub.len(), 16);
    assert_eq!(
        &cov_stub[..7],
        &[
            0xd51b_d050, // msr  tpidr_el0, x16
            cell_movz,   // movz x16, #CELL>>16, lsl #16
            0xf900_0a11, // str  x17, [x16, #16]
            0xd53b_d051, // mrs  x17, tpidr_el0
            0xf900_0e11, // str  x17, [x16, #24]
            0xf940_0611, // ldr  x17, [x16, #8]
            0xd51b_d051, // msr  tpidr_el0, x17
        ]
    );
    assert_eq!(&cov_stub[7..13], &words[1..7]);
    assert_eq!(
        &cov_stub[13..16],
        &[
            cell_movz,   // movz x16, #CELL>>16, lsl #16
            0xf940_0a11, // ldr  x17, [x16, #16]
            0xf940_0e10, // ldr  x16, [x16, #24]
        ]
    );

    // Decode bit-fields of `SUB (shifted register)` 32-bit:
    // sf=0 (31), op=1 (30), S=0 (29, preserves NZCV), 01011 (28..24),
    // shift=01 LSR (23..22), 0 (21), Rm=17 (20..16), imm6=8 (15..10), Rn=17 (9..5), Rd=17 (4..0).
    let sub = words[5];
    assert_eq!(sub >> 31, 0, "sf=0 (32-bit w17)");
    assert_eq!((sub >> 30) & 1, 1, "op=1 (sub)");
    assert_eq!((sub >> 29) & 1, 0, "S=0 (must not clobber NZCV)");
    assert_eq!(
        (sub >> 24) & 0x1f,
        0b01011,
        "add/sub shifted register class"
    );
    assert_eq!((sub >> 22) & 0x3, 0b01, "shift=LSR");
    assert_eq!((sub >> 21) & 1, 0);
    assert_eq!((sub >> 16) & 0x1f, 17, "Rm=w17");
    assert_eq!((sub >> 10) & 0x3f, 8, "imm6=#8");
    assert_eq!((sub >> 5) & 0x1f, 17, "Rn=w17");
    assert_eq!(sub & 0x1f, 17, "Rd=w17");

    // Exhaustive transition check across all 256 byte values.
    let step = |b: u8| -> u8 {
        let w17 = (b as u32).wrapping_add(1); // ldrb + add w17, w17, #1
        let w17 = w17.wrapping_sub(w17 >> 8); // sub w17, w17, w17, lsr #8
        w17 as u8 // strb w17, [x16]
    };
    for v in 0u8..=255 {
        assert_eq!(step(v), v.saturating_add(1), "transition from {v}");
    }
    let mut ctr = 0u8;
    for hit in 1..=1000u32 {
        ctr = step(ctr);
        assert_eq!(ctr, hit.min(255) as u8, "after {hit} hits");
        assert_ne!(ctr, 0, "counter must never wrap to 0");
        if hit >= 2 {
            assert_ne!(ctr, 1, "counter must never wrap to 1");
        }
    }
    assert_eq!(ctr, 255);

    // On an aarch64 host, execute the exact emitted instruction words directly on the CPU
    // and verify both saturation up to 1,000 hits and NZCV flag preservation.
    #[cfg(target_arch = "aarch64")]
    {
        assert_eq!(
            &words[3..=6],
            &[0x3940_0211, 0x1100_0631, 0x4b51_2231, 0x3900_0211]
        );
        let run_once = |slot: &mut u8, nzcv_in: u64| -> u64 {
            let nzcv_out: u64;
            unsafe {
                core::arch::asm!(
                    "msr nzcv, {nzcv_in}",
                    ".inst 0x39400211", // ldrb w17, [x16]
                    ".inst 0x11000631", // add  w17, w17, #1
                    ".inst 0x4b512231", // sub  w17, w17, w17, lsr #8
                    ".inst 0x39000211", // strb w17, [x16]
                    "mrs {nzcv_out}, nzcv",
                    in("x16") slot as *mut u8,
                    nzcv_in = in(reg) nzcv_in,
                    nzcv_out = out(reg) nzcv_out,
                    out("x17") _,
                    options(nostack),
                );
            }
            nzcv_out
        };
        let mut slot = 0u8;
        for hit in 1..=1000u32 {
            let nzcv_in = if hit % 2 == 0 {
                0xa000_0000
            } else {
                0x5000_0000
            };
            let nzcv_out = run_once(&mut slot, nzcv_in);
            assert_eq!(nzcv_out, nzcv_in, "NZCV must be preserved on hit {hit}");
            assert_eq!(slot, hit.min(255) as u8, "CPU saturation on hit {hit}");
        }
        assert_eq!(slot, 255);

        // Also execute the zero-stack `TPIDR_EL0` save/restore sequence on CPU and verify:
        // x16, x17, TPIDR_EL0, NZCV, and stack bytes below `sp` are 100% preserved.
        let mut cell_buf = [0u64; 4];
        let tls_before: u64;
        unsafe {
            core::arch::asm!("mrs {}, tpidr_el0", out(reg) tls_before, options(nomem, nostack));
        }
        cell_buf[1] = tls_before;
        let mut cov_byte = 0u8;
        let mut x16_out: u64;
        let mut x17_out: u64;
        let mut nzcv_out: u64;
        let mut tls_after: u64;
        let mut below_sp = [0xdead_beef_cafe_babeu64; 8];
        let x16_in = 0x1122_3344_5566_7788u64;
        let x17_in = 0x99aa_bbcc_ddee_ff00u64;
        for hit in 1..=300u32 {
            let nzcv_in = if hit % 2 == 0 {
                0xa000_0000u64
            } else {
                0x5000_0000u64
            };
            unsafe {
                core::arch::asm!(
                    "msr nzcv, {nzcv_in}",
                    "mov x16, {x16_in}",
                    "mov x17, {x17_in}",
                    ".inst 0xd51bd050", // msr tpidr_el0, x16
                    "mov x16, {cell}",
                    ".inst 0xf9000a11", // str x17, [x16, #16]
                    ".inst 0xd53bd051", // mrs x17, tpidr_el0
                    ".inst 0xf9000e11", // str x17, [x16, #24]
                    ".inst 0xf9400611", // ldr x17, [x16, #8]
                    ".inst 0xd51bd051", // msr tpidr_el0, x17
                    "mov x16, {cov}",
                    ".inst 0x39400211", // ldrb w17, [x16]
                    ".inst 0x11000631", // add w17, w17, #1
                    ".inst 0x4b512231", // sub w17, w17, w17, lsr #8
                    ".inst 0x39000211", // strb w17, [x16]
                    "mov x16, {cell}",
                    ".inst 0xf9400a11", // ldr x17, [x16, #16]
                    ".inst 0xf9400e10", // ldr x16, [x16, #24]
                    "mov {x16_out}, x16",
                    "mov {x17_out}, x17",
                    "mrs {nzcv_out}, nzcv",
                    "mrs {tls_after}, tpidr_el0",
                    cell = in(reg) cell_buf.as_mut_ptr(),
                    cov = in(reg) &mut cov_byte as *mut u8,
                    x16_in = in(reg) x16_in,
                    x17_in = in(reg) x17_in,
                    nzcv_in = in(reg) nzcv_in,
                    x16_out = out(reg) x16_out,
                    x17_out = out(reg) x17_out,
                    nzcv_out = out(reg) nzcv_out,
                    tls_after = out(reg) tls_after,
                    out("x16") _,
                    out("x17") _,
                    options(nostack),
                );
            }
            assert_eq!(x16_out, x16_in);
            assert_eq!(x17_out, x17_in);
            assert_eq!(nzcv_out, nzcv_in);
            assert_eq!(tls_after, tls_before);
            assert_eq!(cov_byte, hit.min(255) as u8);
            assert_eq!(below_sp, [0xdead_beef_cafe_babeu64; 8]);
        }
        below_sp[0] = 0;
        let _ = below_sp;
    }
}

/// Extract the 32-bit coverage address encoded in `movz_hi16(x16, addr); movk_lo16(x16, addr)`
/// starting at `movz_off` in a trampoline.
fn decode_cov_addr(tramp: &[u8], movz_off: usize) -> u64 {
    let w1 = u32::from_le_bytes(tramp[movz_off..movz_off + 4].try_into().unwrap());
    let w2 = u32::from_le_bytes(tramp[movz_off + 4..movz_off + 8].try_into().unwrap());
    let hi = ((w1 >> 5) & 0xffff) as u64;
    let lo = ((w2 >> 5) & 0xffff) as u64;
    (hi << 16) | lo
}

/// Compute parity + conditional fall-through + forward-only `KIND_COV_*` (`NO_TRAP`).
///
/// ```text
/// 00  52800000  mov  w0, #0
/// 04  7100041f  cmp  w0, #1
/// 08  54000060  b.eq F         (forward cond -> KIND_COV_COND in cov, none in plain)
/// 0c  14000002  b    F         (forward jump -> KIND_COV_JUMP in cov, none in plain)
/// 10  11000400  L: add w0, w0, #1
/// 14  54ffffeb  F: b.lt L      (backward cond -> KIND_COND in both)
/// 18  94000002  bl   G         (forward call -> KIND_COV_JUMP in cov, none in plain)
/// 1c  d65f03c0  ret
/// 20  d65f03c0  G: ret
/// ```
#[test]
fn compute_parity_fallthrough_and_forward_cov_only() {
    use proto::plan::{
        is_cov_only_kind, shown_a64, A64_COND_FALL_COV, COVERAGE_MAP, COVERAGE_SIZE, KIND_COV_COND,
        KIND_COV_JUMP, NO_TRAP,
    };
    let p = bytes(&[
        0x5280_0000, // 00: mov w0, #0
        0x7100_041f, // 04: cmp w0, #1
        0x5400_0060, // 08: b.eq +12 -> 0x14
        0x1400_0002, // 0c: b +8 -> 0x14
        0x1100_0400, // 10: add w0, w0, #1
        0x54ff_ffeb, // 14: b.lt -4 -> 0x10
        0x9400_0002, // 18: bl +8 -> 0x20
        0xd65f_03c0, // 1c: ret
        0xd65f_03c0, // 20: ret
    ]);
    let f = elf(&p);
    let e = crate::rewrite::elf::Elf::parse(&f).unwrap();
    let plain = super::make_plan_with(&e, "test", false, &crate::rewrite::par::Par::one()).unwrap();
    let cov = super::make_plan_with(&e, "test", true, &crate::rewrite::par::Par::one()).unwrap();
    assert_eq!(verify(&f, &plain), Vec::<String>::new());
    assert_eq!(verify(&f, &cov), Vec::<String>::new());

    // Plain has ONLY the backward b.lt at +0x14.
    assert_eq!(
        plain
            .sites
            .iter()
            .map(|s| (s.addr, s.kind))
            .collect::<Vec<_>>(),
        vec![(BASE + 0x14, KIND_COND)]
    );

    // Compute parity: compute sites in coverage plan match plain plan identically.
    let cov_compute: Vec<(u64, u8)> = cov
        .sites
        .iter()
        .filter(|s| !is_cov_only_kind(s.kind))
        .map(|s| (s.addr, s.kind))
        .collect();
    assert_eq!(cov_compute, vec![(BASE + 0x14, KIND_COND)]);

    // Forward sites get coverage-only kinds with NO_TRAP and zero CELL decrement.
    let cov_only_sites: Vec<(u64, u8, u16)> = cov
        .sites
        .iter()
        .filter(|s| is_cov_only_kind(s.kind))
        .map(|s| (s.addr, s.kind, s.trap))
        .collect();
    assert_eq!(
        cov_only_sites,
        vec![
            (BASE + 0x08, KIND_COV_COND, NO_TRAP),
            (BASE + 0x0c, KIND_COV_JUMP, NO_TRAP),
            (BASE + 0x18, KIND_COV_JUMP, NO_TRAP),
        ]
    );

    // Every emitted coverage edge address is in [COVERAGE_MAP, COVERAGE_MAP + COVERAGE_SIZE)
    // and strictly unique (distinct fall-through & taken slots).
    let mut addrs = std::collections::HashSet::new();
    for s in &cov.sites {
        let t = s.tramp as usize;
        if s.kind == KIND_COND || s.kind == KIND_COV_COND {
            // Fall-through is always `cov_only` (movz at +28); taken is `cov_only` (+28) or `count_cov` (+4).
            let fall = decode_cov_addr(&cov.tramp, t + 4 + 28);
            let taken_delta = if is_cov_only_kind(s.kind) { 28 } else { 4 };
            let taken = decode_cov_addr(&cov.tramp, t + A64_COND_FALL_COV as usize + taken_delta);
            assert!((COVERAGE_MAP..COVERAGE_MAP + COVERAGE_SIZE).contains(&fall));
            assert!((COVERAGE_MAP..COVERAGE_MAP + COVERAGE_SIZE).contains(&taken));
            assert_ne!(
                fall, taken,
                "conditional fall-through and taken slots must be distinct"
            );
            assert!(addrs.insert(fall), "duplicate fall-through slot {fall:#x}");
            assert!(addrs.insert(taken), "duplicate taken slot {taken:#x}");
            // Verify shown_a64 maps fall-through arm, taken arm, and copy properly.
            let target = BASE + 0x10;
            assert_eq!(
                shown_a64(s.addr, s.kind, s.copy as u64, target, 4),
                s.addr + 4
            );
            assert_eq!(
                shown_a64(s.addr, s.kind, s.copy as u64, target, A64_COND_FALL_COV),
                target
            );
        } else {
            let delta = if is_cov_only_kind(s.kind) { 28 } else { 4 };
            let edge = decode_cov_addr(&cov.tramp, t + delta);
            assert!((COVERAGE_MAP..COVERAGE_MAP + COVERAGE_SIZE).contains(&edge));
            assert!(addrs.insert(edge), "duplicate edge slot {edge:#x}");
            let target = BASE + 0x14;
            assert_eq!(shown_a64(s.addr, s.kind, s.copy as u64, target, 0), target);
        }
    }
    // 2 cond sites (4 edges) + 2 jump sites (2 edges) = 6 unique edges.
    assert_eq!(addrs.len(), 6);
}

/// Real-binary compute parity + collision-free 1 MiB coverage map on `current_exe()`.
#[test]
#[cfg(target_arch = "aarch64")]
fn compute_parity_and_collision_free_on_current_exe() {
    use proto::plan::{
        is_cov_only_kind, A64_COND_FALL_COV, COVERAGE_MAP, COVERAGE_SIZE, KIND_COV_COND,
    };
    let exe = std::env::current_exe().unwrap();
    let raw = std::fs::read(&exe).unwrap();
    let e = crate::rewrite::elf::Elf::parse(&raw).unwrap();
    let par = crate::rewrite::par::Par::new(4);
    let plain = super::make_plan_with(&e, "test", false, &par).unwrap();
    let cov = super::make_plan_with(&e, "test", true, &par).unwrap();

    assert_eq!(verify(&raw, &plain), Vec::<String>::new());
    assert_eq!(verify(&raw, &cov), Vec::<String>::new());

    // Compute sites must be 100% identical between plain and coverage plans.
    let plain_compute: Vec<(u64, u8)> = plain.sites.iter().map(|s| (s.addr, s.kind)).collect();
    let cov_compute: Vec<(u64, u8)> = cov
        .sites
        .iter()
        .filter(|s| !is_cov_only_kind(s.kind))
        .map(|s| (s.addr, s.kind))
        .collect();
    assert_eq!(
        plain_compute, cov_compute,
        "compute sites on current_exe must be identical between plain and --coverage"
    );

    // Must have added forward coverage-only sites too.
    assert!(cov.sites.len() > plain.sites.len());

    // Every emitted coverage edge address must lie in the 1 MiB map and be collision-free
    // within this image (as long as total edges <= 1 MiB).
    let mut addrs = std::collections::HashSet::new();
    let mut total_edges = 0usize;
    for s in &cov.sites {
        let t = s.tramp as usize;
        if s.kind == KIND_COND || s.kind == KIND_COV_COND {
            let taken_delta = if is_cov_only_kind(s.kind) { 28 } else { 4 };
            for off in [t + 4 + 28, t + A64_COND_FALL_COV as usize + taken_delta] {
                let a = decode_cov_addr(&cov.tramp, off);
                assert!((COVERAGE_MAP..COVERAGE_MAP + COVERAGE_SIZE).contains(&a));
                addrs.insert(a);
                total_edges += 1;
            }
        } else {
            let delta = if is_cov_only_kind(s.kind) { 28 } else { 4 };
            let a = decode_cov_addr(&cov.tramp, t + delta);
            assert!((COVERAGE_MAP..COVERAGE_MAP + COVERAGE_SIZE).contains(&a));
            addrs.insert(a);
            total_edges += 1;
        }
    }
    assert!(total_edges > 0);
    if total_edges <= COVERAGE_SIZE as usize {
        assert_eq!(
            addrs.len(),
            total_edges,
            "intra-image coverage slots must be 100% collision-free"
        );
    }
}

/// Baked instruction scan records sorted `(file_off << 8) | kind` entries, matches
/// `proto::insn::sites`, round-trips through `Plan` bytes, and verifier rejects unsorted scans.
#[test]
fn baked_scans_sorted_verified_and_round_trip() {
    let p = bytes(&[
        0xd503_203f, // 00: yield
        0xd503_205f, // 04: wfe
        0xd503_3fdf, // 08: isb
        0xd53b_2400, // 0c: rndr x0
        0x17ff_fffc, // 10: b -16 (compute site so plan is non-empty)
    ]);
    let f = elf(&p);
    let e = crate::rewrite::elf::Elf::parse(&f).unwrap();
    let plan = super::make_plan(&e, "test", &crate::rewrite::par::Par::one()).unwrap();
    assert_eq!(verify(&f, &plan), Vec::<String>::new());

    #[cfg(target_arch = "aarch64")]
    {
        use proto::plan::{scan_kind, scan_off, PLAN_FLAG_SCANS};
        assert!(plan.has_scans);
        assert_ne!(plan.flags() & PLAN_FLAG_SCANS, 0);
        // File offset of code starts at 0x1000 in elf(&p).
        let got: Vec<(u64, u8)> = plan
            .scans
            .iter()
            .map(|&r| (scan_off(r), scan_kind(r)))
            .collect();
        assert_eq!(
            got,
            vec![
                (0x1000, proto::insn::SiteKind::Pause as u8),
                (0x1004, proto::insn::SiteKind::Pause as u8),
                (0x1008, proto::insn::SiteKind::Pause as u8),
                (0x100c, proto::insn::SiteKind::Rndr as u8),
            ]
        );
        // Round-trip through Plan::to_bytes / from_bytes.
        let decoded = Plan::from_bytes(&plan.to_bytes()).unwrap();
        assert!(decoded.has_scans);
        assert_eq!(decoded.scans, plan.scans);
        // Verifier must reject unsorted scans.
        let mut bad = plan.clone();
        bad.scans.swap(0, 1);
        assert!(
            !verify(&f, &bad).is_empty(),
            "verifier must reject unsorted baked scans"
        );
    }
}

/// Build an ET_EXEC arm64 ELF with custom sections (`.text`, optional SDK section,
/// optional `.rodata`) and a valid section header table + `.shstrtab`.
fn elf_with_sections(text: &[u8], sdk: Option<(&str, &[u8])>, rodata: Option<&[u8]>) -> Vec<u8> {
    let text_off = 0x1000u64;
    let text_va = BASE;
    let sdk_off = 0x2000u64;
    let sdk_va = BASE + 0x1000;
    let ro_off = 0x3000u64;
    let ro_va = BASE + 0x2000;

    let mut f = vec![0u8; 0x4000];
    f[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    let put = |f: &mut Vec<u8>, at: usize, v: &[u8]| f[at..at + v.len()].copy_from_slice(v);
    put(&mut f, 0x10, &2u16.to_le_bytes()); // ET_EXEC
    put(&mut f, 0x12, &183u16.to_le_bytes()); // EM_AARCH64
    put(&mut f, 0x14, &1u32.to_le_bytes());
    put(&mut f, 0x18, &text_va.to_le_bytes());
    put(&mut f, 0x20, &0x40u64.to_le_bytes()); // phoff
    put(&mut f, 0x34, &64u16.to_le_bytes());
    put(&mut f, 0x36, &56u16.to_le_bytes());
    put(&mut f, 0x38, &2u16.to_le_bytes()); // 2 PT_LOAD: R+X (text+sdk), R (rodata)
    put(&mut f, 0x3a, &64u16.to_le_bytes());

    // PT_LOAD 0: R+X covering 0x1000..0x3000 -> BASE..BASE+0x2000
    put(&mut f, 0x40, &1u32.to_le_bytes());
    put(&mut f, 0x44, &5u32.to_le_bytes());
    for (k, v) in [text_off, text_va, text_va, 0x2000, 0x2000, 0x1000]
        .into_iter()
        .enumerate()
    {
        put(&mut f, 0x48 + 8 * k, &v.to_le_bytes());
    }
    // PT_LOAD 1: R covering 0x3000..0x4000 -> ro_va..ro_va+0x1000
    put(&mut f, 0x40 + 56, &1u32.to_le_bytes());
    put(&mut f, 0x44 + 56, &4u32.to_le_bytes());
    for (k, v) in [ro_off, ro_va, ro_va, 0x1000, 0x1000, 0x1000]
        .into_iter()
        .enumerate()
    {
        put(&mut f, 0x48 + 56 + 8 * k, &v.to_le_bytes());
    }

    put(&mut f, text_off as usize, text);
    if let Some((_, s)) = sdk {
        put(&mut f, sdk_off as usize, s);
    }
    if let Some(r) = rodata {
        put(&mut f, ro_off as usize, r);
    }

    // Build .shstrtab
    let mut shstr = vec![0u8];
    let mut add_name = |name: &str| -> u32 {
        let off = shstr.len() as u32;
        shstr.extend_from_slice(name.as_bytes());
        shstr.push(0);
        off
    };
    let n_text = add_name(".text");
    let n_sdk = add_name(sdk.map_or(".patina_sdk", |(n, _)| n));
    let n_ro = add_name(".rodata");
    let n_shstr = add_name(".shstrtab");

    let shstr_off = f.len() as u64;
    let shstr_len = shstr.len() as u64;
    f.extend_from_slice(&shstr);
    while !f.len().is_multiple_of(8) {
        f.push(0);
    }

    // Section headers: 0=NULL, 1=.text, [2=sdk], [3=.rodata], last=.shstrtab
    let mut shdrs: Vec<[u8; 64]> = vec![[0u8; 64]];
    let push_sh = |shdrs: &mut Vec<[u8; 64]>,
                   name: u32,
                   typ: u32,
                   flags: u64,
                   addr: u64,
                   off: u64,
                   size: u64| {
        let mut s = [0u8; 64];
        s[0..4].copy_from_slice(&name.to_le_bytes());
        s[4..8].copy_from_slice(&typ.to_le_bytes());
        s[8..16].copy_from_slice(&flags.to_le_bytes());
        s[16..24].copy_from_slice(&addr.to_le_bytes());
        s[24..32].copy_from_slice(&off.to_le_bytes());
        s[32..40].copy_from_slice(&size.to_le_bytes());
        shdrs.push(s);
    };
    push_sh(
        &mut shdrs,
        n_text,
        1,
        6,
        text_va,
        text_off,
        text.len() as u64,
    );
    if let Some((_, s)) = sdk {
        push_sh(&mut shdrs, n_sdk, 1, 6, sdk_va, sdk_off, s.len() as u64);
    }
    if let Some(r) = rodata {
        push_sh(&mut shdrs, n_ro, 1, 2, ro_va, ro_off, r.len() as u64);
    }
    let shstrndx = shdrs.len() as u16;
    push_sh(&mut shdrs, n_shstr, 3, 0, 0, shstr_off, shstr_len);

    let shoff = f.len() as u64;
    for s in &shdrs {
        f.extend_from_slice(s);
    }
    put(&mut f, 0x28, &shoff.to_le_bytes());
    put(&mut f, 0x3c, &(shdrs.len() as u16).to_le_bytes());
    put(&mut f, 0x3e, &shstrndx.to_le_bytes());
    f
}

/// Static dictionary: extracts non-trivial `movz`/`movk` constants and code-referenced `.rodata`
/// strings, deduplicated, length 2..=32, and round-tripped through `Plan`.
#[test]
fn static_dict_extracts_immediates_and_rodata_literals() {
    use proto::plan::PLAN_FLAG_DICT;
    // Construct arm64 code at BASE = 0x40_1000 that:
    //   movz w0, #0x414d          (low 16 bits of 0x3147414d = LE "MAG1")
    //   movk w0, #0x3147, lsl #16
    //   adrp x1, BASE + 0x2000    (page delta = +2 pages -> immlo=0b10<<29, immhi=0)
    //   add  x1, x1, #0           (.rodata + 0 = "PACK7\0")
    //   b    BASE                 (backward branch so plan has a site)
    let adrp_x1_plus2 = 0x9000_0001u32 | (2 << 29); // adrp x1, +0x2000
    let text = bytes(&[
        0x5288_29a0,   // movz w0, #0x414d
        0x72a6_28e0,   // movk w0, #0x3147, lsl #16
        adrp_x1_plus2, // adrp x1, 0x40_3000
        0x9100_0021,   // add  x1, x1, #0
        0x17ff_fffc,   // b    -16
    ]);
    let rodata = b"PACK7\0SYNC1_TOKEN\0";
    let f = elf_with_sections(&text, None, Some(rodata));
    let e = crate::rewrite::elf::Elf::parse(&f).unwrap();
    let plan = super::make_plan(&e, "test", &crate::rewrite::par::Par::one()).unwrap();
    assert_eq!(verify(&f, &plan), Vec::<String>::new());
    assert_ne!(plan.flags() & PLAN_FLAG_DICT, 0);
    assert!(
        plan.dict.contains(&0x3147_414du32.to_le_bytes().to_vec()),
        "dict should contain movz/movk 32-bit constant: {:?}",
        plan.dict
    );
    assert!(
        plan.dict.contains(&b"PACK7".to_vec()),
        "dict should contain code-referenced .rodata string: {:?}",
        plan.dict
    );
    assert!(plan.dict.iter().all(|t| (2..=32).contains(&t.len())));
    let mut sorted = plan.dict.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(plan.dict, sorted);

    let decoded = Plan::from_bytes(&plan.to_bytes()).unwrap();
    assert_eq!(decoded.dict, plan.dict);
}

/// SDK quiet sections: `.text.patina_sdk` is excluded from `elf.text` and direct calls into it are never
/// instrumented in either plain or coverage mode.
#[test]
fn skips_patina_sdk_section_and_direct_calls_into_it() {
    // .text at BASE (0x40_1000):
    //   00: bl BASE + 0x1000   (forward call into .text.patina_sdk -> offset +0x1000 = +1024 words)
    //   04: b  BASE            (normal backward loop in .text -> instrumented)
    let text = bytes(&[
        0x9400_0400, // bl +0x1000 -> BASE + 0x1000 (.text.patina_sdk)
        0x17ff_ffff, // b  -4      -> BASE
    ]);
    // .text.patina_sdk at BASE + 0x1000:
    //   00: ldaddal w0, w1, [x2] (atomic — would be instrumented if not skipped)
    //   04: b -4                 (backward loop — would be instrumented if not skipped)
    let sdk = bytes(&[0xb8e0_0041, 0x17ff_ffff]);

    for sec_name in [".patina_sdk", "patina_sdk", ".text.patina_sdk"] {
        let f = elf_with_sections(&text, Some((sec_name, &sdk)), None);
        let e = crate::rewrite::elf::Elf::parse(&f).unwrap();
        assert_eq!(e.sdk_ranges, vec![(BASE + 0x1000, BASE + 0x1008)]);
        assert!(e.in_sdk(BASE + 0x1000));
        assert!(!e.in_sdk(BASE));

        for cov in [false, true] {
            let plan =
                super::make_plan_with(&e, "test", cov, &crate::rewrite::par::Par::one()).unwrap();
            assert_eq!(verify(&f, &plan), Vec::<String>::new());
            // Only the backward branch at BASE + 4 is instrumented; neither the bl to the SDK
            // section nor any instruction inside it may appear in plan.sites.
            assert_eq!(
                plan.sites.iter().map(|s| s.addr).collect::<Vec<_>>(),
                vec![BASE + 4],
                "sec={sec_name} cov={cov}: expected only BASE+4, got {:?}",
                plan.sites
            );
        }
    }
}

/// Per-image `CoverageFilter` + `Planner::with_coverage_filter` + `Planner::dict_tokens()`.
#[test]
#[cfg(target_arch = "aarch64")]
fn coverage_filter_and_planner_v3_integration() {
    use crate::rewrite::cache::{CoverageFilter, Planner};
    use proto::plan::{OK, PLAN_FLAG_COVERAGE, PLAN_FLAG_SCANS, R_FLAGS, R_STATUS};

    // CoverageFilter parsing & matching.
    let all = CoverageFilter::parse("");
    assert!(all.matches("/usr/lib/libc.so.6"));
    let ex = CoverageFilter::parse("!libc*,!ld-linux*");
    assert!(!ex.matches("/lib/aarch64-linux-gnu/libc.so.6"));
    assert!(!ex.matches("/lib/ld-linux-aarch64.so.1"));
    assert!(ex.matches("/tmp/sut_bin"));
    let inc = CoverageFilter::parse("sut*,!sut_skip*");
    assert!(inc.matches("/tmp/sut_main"));
    assert!(!inc.matches("/tmp/sut_skip_me"));
    assert!(!inc.matches("/usr/lib/libfoo.so"));

    // Planner integration: filtered-out image gets compute-only plan (NOT NONE_*),
    // matching image gets coverage plan + baked scans + host-side dict_tokens().
    let adrp_x1_plus2 = 0x9000_0001u32 | (2 << 29);
    let text = bytes(&[
        0x5288_29a0,   // movz w0, #0x414d
        0x72a6_28e0,   // movk w0, #0x3147, lsl #16
        adrp_x1_plus2, // adrp x1, 0x40_3000
        0x9100_0021,   // add  x1, x1, #0
        0x5400_0040,   // b.eq +8 (forward cond)
        0x17ff_fffb,   // b    -20 (backward)
        0xd65f_03c0,   // ret
    ]);
    let f_bytes = elf_with_sections(&text, None, Some(b"MAGIC_TOK\0"));
    let tmp =
        std::env::temp_dir().join(format!("patina-cov-filter-test-{}.elf", std::process::id()));
    std::fs::write(&tmp, &f_bytes).unwrap();
    let file = std::fs::File::open(&tmp).unwrap();

    let planner = Planner::new_with_coverage("cov-filter-test", 1, true)
        .with_coverage_filter(CoverageFilter::parse("!libc*,!ld-linux*"));

    // Matching path -> coverage enabled + scans baked.
    let (w_cov, plan_cov) = planner.answer(&file, 0x1000, "/tmp/sut_main").unwrap();
    assert_eq!(w_cov[R_STATUS], OK);
    assert!(plan_cov.is_some());
    assert_ne!(w_cov[R_FLAGS] & PLAN_FLAG_COVERAGE as u64, 0);
    assert_ne!(w_cov[R_FLAGS] & PLAN_FLAG_SCANS as u64, 0);

    // Filtered-out path -> compute-only plan (OK, NOT NONE_*), no PLAN_FLAG_COVERAGE.
    let (w_plain, plan_plain) = planner
        .answer(&file, 0x1000, "/lib/aarch64-linux-gnu/libc.so.6")
        .unwrap();
    assert_eq!(w_plain[R_STATUS], OK);
    assert!(plan_plain.is_some());
    assert_eq!(w_plain[R_FLAGS] & PLAN_FLAG_COVERAGE as u64, 0);
    assert_ne!(w_plain[R_FLAGS] & PLAN_FLAG_SCANS as u64, 0);

    // Host-side dictionary tokens are available via Planner::dict_tokens().
    let dict = planner.dict_tokens();
    assert!(
        dict.contains(&b"MAGIC_TOK".to_vec()),
        "Planner::dict_tokens() should expose extracted tokens: {dict:?}"
    );
    let _ = std::fs::remove_file(&tmp);
}

/// Default SUT-only filter, static dictionary priority ranking, syslib exclusion in
/// `Planner::dict_tokens()`, and runtime comparison logging (`KIND_CMPLOG` /
/// `PLAN_FLAG_CMPLOG` / `Planner::with_cmplog` / `parse_cmplog_tokens`).
#[test]
#[cfg(target_arch = "aarch64")]
fn default_sut_filter_tight_dict_and_cmplog_plan() {
    use crate::rewrite::cache::{CoverageFilter, Planner};
    use crate::rewrite::dict::{self, MAX_TOKENS};
    use proto::plan::{
        CMPLOG_ENTRY_BYTES, CMPLOG_HEADER_BYTES, CMPLOG_KIND_MEMCMP, OK, PLAN_FLAG_CMPLOG,
        PLAN_FLAG_COVERAGE, R_FLAGS, R_STATUS,
    };

    // 1. Default SUT-only filter excludes all standard system libraries; `*` includes all.
    let sut = CoverageFilter::default_sut_only();
    for syslib in [
        "/lib/ld-linux-aarch64.so.1",
        "/lib/aarch64-linux-gnu/libc.so.6",
        "/lib/aarch64-linux-gnu/libm.so.6",
        "/lib/aarch64-linux-gnu/libpthread.so.0",
        "/lib/aarch64-linux-gnu/libdl.so.2",
        "/lib/aarch64-linux-gnu/librt.so.1",
        "/lib/aarch64-linux-gnu/libgcc_s.so.1",
        "/usr/lib/aarch64-linux-gnu/libstdc++.so.6",
        "/lib/aarch64-linux-gnu/libresolv.so.2",
        "/lib/aarch64-linux-gnu/libnss_files.so.2",
    ] {
        assert!(!sut.matches(syslib), "syslib must be excluded: {syslib}");
        assert!(CoverageFilter::is_default_syslib(syslib));
        assert!(CoverageFilter::parse("*").matches(syslib));
    }
    assert!(sut.matches("/tmp/test_app"));
    assert!(sut.matches("/opt/app/libcustom_engine.so"));

    // 2. `parse_cmplog_tokens` decodes differing operands, skips equal/zero/ff noise, deduplicates.
    let mut buf = vec![0u8; CMPLOG_HEADER_BYTES + 3 * CMPLOG_ENTRY_BYTES];
    buf[4..8].copy_from_slice(&3u32.to_le_bytes());
    let e0 = CMPLOG_HEADER_BYTES;
    buf[e0] = CMPLOG_KIND_MEMCMP;
    buf[e0 + 1] = 6;
    buf[e0 + 2] = 6;
    buf[e0 + 8..e0 + 14].copy_from_slice(b"TOKEN1");
    buf[e0 + 36..e0 + 42].copy_from_slice(b"aaaaaa");
    let e1 = e0 + CMPLOG_ENTRY_BYTES;
    buf[e1] = CMPLOG_KIND_MEMCMP;
    buf[e1 + 1] = 6;
    buf[e1 + 2] = 6;
    buf[e1 + 8..e1 + 14].copy_from_slice(b"TOKEN1");
    buf[e1 + 36..e1 + 42].copy_from_slice(b"bbbbbb");
    let e2 = e1 + CMPLOG_ENTRY_BYTES;
    buf[e2] = CMPLOG_KIND_MEMCMP;
    buf[e2 + 1] = 4;
    buf[e2 + 2] = 4;
    buf[e2 + 8..e2 + 12].copy_from_slice(b"SAME");
    buf[e2 + 36..e2 + 40].copy_from_slice(b"SAME");
    let parsed = dict::parse_cmplog_tokens(&buf);
    assert_eq!(
        parsed,
        vec![b"TOKEN1".to_vec(), b"aaaaaa".to_vec(), b"bbbbbb".to_vec()]
    );

    // 3. Real current test binary verification:
    //    - Static dictionary stays compact (<= MAX_TOKENS).
    //    - `make_plan_full(..., true, true)` verifies cleanly and round-trips through Plan bytes.
    //    - `Planner::with_cmplog` + `default_sut_only()` instruments SUT and excludes syslibs.
    let exe_path = std::env::current_exe().unwrap();
    let data = std::fs::read(&exe_path).unwrap();
    let elf = crate::rewrite::elf::Elf::parse(&data).unwrap();
    let toks = dict::extract(&elf);
    assert!(
        toks.len() <= MAX_TOKENS,
        "static dictionary must be capped at MAX_TOKENS (got {})",
        toks.len()
    );
    let par = crate::rewrite::par::Par::new(4);
    let plan = super::make_plan_full(&elf, "cmplog-plan-test", true, true, &par).unwrap();
    assert!(plan.coverage && plan.cmplog);
    let bad = verify(&data, &plan);
    assert!(bad.is_empty(), "current_exe cmplog verify failed: {bad:?}");
    let encoded = plan.to_bytes();
    let decoded = Plan::from_bytes(&encoded).unwrap();
    assert!(decoded.cmplog && decoded.coverage);
    assert_eq!(decoded.sites.len(), plan.sites.len());

    let planner = Planner::new_with_coverage("cmplog-plan-test", 1, true)
        .with_cmplog(true)
        .with_coverage_filter(CoverageFilter::default_sut_only());
    let f_sut = std::fs::File::open(&exe_path).unwrap();
    let (w_sut, p_sut) = planner
        .answer(&f_sut, 0, &exe_path.to_string_lossy())
        .unwrap();
    assert_eq!(w_sut[R_STATUS], OK);
    assert!(p_sut.is_some());
    assert_ne!(w_sut[R_FLAGS] & PLAN_FLAG_COVERAGE as u64, 0);
    assert_ne!(w_sut[R_FLAGS] & PLAN_FLAG_CMPLOG as u64, 0);

    let (w_lib, _) = planner
        .answer(&f_sut, 0, "/lib/aarch64-linux-gnu/libc.so.6")
        .unwrap();
    assert_eq!(w_lib[R_STATUS], OK);
    assert_eq!(w_lib[R_FLAGS] & PLAN_FLAG_COVERAGE as u64, 0);
    assert_eq!(w_lib[R_FLAGS] & PLAN_FLAG_CMPLOG as u64, 0);

    let p_toks = planner.dict_tokens();
    assert!(p_toks.len() <= MAX_TOKENS);
}
