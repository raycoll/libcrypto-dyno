use std::env;
use std::ffi::c_void;
use std::fs;
use std::ptr::NonNull;
use std::time::Instant;

#[cfg(p521)]
const WIDTHS: (usize, usize, usize) = (66, 64, 144);
#[cfg(not(p521))]
const WIDTHS: (usize, usize, usize) = (48, 48, 128);
const FIELD: usize = WIDTHS.0;
const POINT: usize = 1 + 2 * FIELD;
const DIGEST: usize = WIDTHS.1;
const SIGNATURE_CAPACITY: usize = WIDTHS.2;

#[repr(C)]
struct Input {
    local_d: [u8; FIELD],
    local_q: [u8; POINT],
    peer_q: [u8; POINT],
    expected: [u8; FIELD],
    sign_d: [u8; FIELD],
    sign_q: [u8; POINT],
    digest: [u8; DIGEST],
    sig: [u8; SIGNATURE_CAPACITY],
    sig_len: usize,
}

type Op = unsafe extern "C" fn(*mut c_void) -> i32;
unsafe extern "C" {
    fn lab_select(name: *const std::ffi::c_char) -> Option<Op>;
    #[cfg(not(fastp))]
    fn lab_extra_prepare(case: *mut c_void, operation: Op, count: usize) -> i32;
    fn lab_input_size() -> usize;
    fn lab_new(row: *const Input) -> *mut c_void;
    fn lab_free(case: *mut c_void);
    fn lab_emit(case: *mut c_void, out: *mut u8) -> usize;
    fn lab_confirm(case: *mut c_void) -> i32;
    #[cfg(fastp)]
    fn lab_dispatch();
    #[cfg(fastp)]
    fn lab_init(mode: *const std::ffi::c_char, expected: *const std::ffi::c_char) -> i32;
    fn lab_check(case: *mut c_void) -> i32;
    fn lab_errors();
    fn lab_cpu_ns() -> u64;
}

#[cfg(not(fastp))]
unsafe extern "C" {
    fn lab_keygen(case: *mut c_void) -> i32;
    fn lab_ecdh(case: *mut c_void) -> i32;
    fn lab_sign(case: *mut c_void) -> i32;
    fn lab_verify(case: *mut c_void) -> i32;
    fn lab_mul_base(case: *mut c_void) -> i32;
    fn lab_mul_peer(case: *mut c_void) -> i32;
    fn lab_evp_sign(case: *mut c_void) -> i32;
    fn lab_evp_verify(case: *mut c_void) -> i32;
    fn lab_do_sign(case: *mut c_void) -> i32;
    fn lab_do_verify(case: *mut c_void) -> i32;
    fn lab_digest_sign(case: *mut c_void) -> i32;
    fn lab_digest_verify(case: *mut c_void) -> i32;
    fn lab_generate_only(case: *mut c_void) -> i32;
    fn lab_evp_keygen(case: *mut c_void) -> i32;
    fn lab_evp_derive(case: *mut c_void) -> i32;
    fn lab_mul_both(case: *mut c_void) -> i32;
    fn lab_prepare(case: *mut c_void, count: usize, kind: i32) -> i32;
}

struct Case(NonNull<c_void>);
impl Drop for Case {
    fn drop(&mut self) {
        unsafe { lab_free(self.0.as_ptr()) };
    }
}

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.is_ascii() && s.len().is_multiple_of(2));
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn case_from_line(line: &str) -> Case {
    let fields: Vec<_> = line.split('\t').map(unhex).collect();
    let [d, q, peer, z, sd, sq, digest, signature] = fields.as_slice() else {
        panic!("invalid fixture fields")
    };
    let mut sig = [0; SIGNATURE_CAPACITY];
    sig[..signature.len()].copy_from_slice(signature);
    let row = Input {
        local_d: d.as_slice().try_into().unwrap(),
        local_q: q.as_slice().try_into().unwrap(),
        peer_q: peer.as_slice().try_into().unwrap(),
        expected: z.as_slice().try_into().unwrap(),
        sign_d: sd.as_slice().try_into().unwrap(),
        sign_q: sq.as_slice().try_into().unwrap(),
        digest: digest.as_slice().try_into().unwrap(),
        sig,
        sig_len: signature.len(),
    };
    Case(NonNull::new(unsafe { lab_new(&row) }).expect("provider rejected fixture"))
}

fn run(op: Op, corpus: &[Case], count: usize, offset: usize) {
    let mut index = offset % corpus.len();
    for _ in 0..count {
        if unsafe { op(corpus[index].0.as_ptr()) } != 1 {
            unsafe { lab_errors() };
            panic!("operation failed on fixture {}", index + 1);
        }
        index += 1;
        if index == corpus.len() {
            index = 0;
        }
    }
}

#[cfg(not(fastp))]
fn select(args: &[String], corpus: &[Case], cycles: usize) -> Op {
    let mut extra = false;
    let op: Op = match args[2].as_str() {
        "keygen" => lab_keygen,
        "ecdh" => lab_ecdh,
        "sign" => lab_sign,
        "verify" => lab_verify,
        "mul_base" => lab_mul_base,
        "mul_peer" => lab_mul_peer,
        "evp_sign" => lab_evp_sign,
        "evp_verify" => lab_evp_verify,
        "do_sign" => lab_do_sign,
        "do_verify" => lab_do_verify,
        "digest_sign" => lab_digest_sign,
        "digest_verify" => lab_digest_verify,
        "generate_only" => lab_generate_only,
        "evp_keygen" => lab_evp_keygen,
        "evp_derive" => lab_evp_derive,
        "mul_both" => lab_mul_both,
        key => {
            extra = true;
            let name = std::ffi::CString::new(key).unwrap();
            unsafe { lab_select(name.as_ptr()) }.unwrap_or_else(|| {
                eprintln!("Unavailable operation: {key}");
                std::process::exit(3)
            })
        }
    };
    let kind = match args[2].as_str() {
        "generate_only" => 1,
        "digest_sign" => 2,
        "digest_verify" => 3,
        _ => 0,
    };
    if extra {
        for item in corpus {
            if unsafe { lab_extra_prepare(item.0.as_ptr(), op, cycles + cycles / 2) } != 1 {
                unsafe { lab_errors() };
                panic!("Extended operation preflight failed for {}", args[2]);
            }
        }
    }
    if kind != 0 {
        for item in corpus {
            assert_eq!(
                unsafe { lab_prepare(item.0.as_ptr(), cycles + cycles / 2, kind) },
                1
            );
        }
    }
    op
}

#[cfg(fastp)]
fn select(args: &[String], _: &[Case], _: usize) -> Op {
    let name = std::ffi::CString::new(args[2].as_str()).unwrap();
    unsafe { lab_select(name.as_ptr()) }.expect("unsupported fastp operation")
}

fn main() {
    #[cfg(not(fastp))]
    let args: Vec<_> = env::args().collect();
    #[cfg(fastp)]
    let args = {
        let mut args: Vec<_> = env::args().collect();
        assert!(args.len() >= 5, "expected fastp preset and CPU settings");
        let mode = std::ffi::CString::new(args[1].as_str()).unwrap();
        let expected = std::ffi::CString::new(args[2].as_str()).unwrap();
        if unsafe { lab_init(mode.as_ptr(), expected.as_ptr()) } != 1 {
            eprintln!("fastp dispatch unavailable or changed");
            std::process::exit(3);
        }
        args.drain(1..3);
        args
    };
    assert!(
        args.len() >= 3,
        "usage: worker FIXTURES check | OP CYCLES OFFSET"
    );
    assert_eq!(size_of::<Input>(), unsafe { lab_input_size() });
    let data = fs::read_to_string(&args[1]).expect("read fixture corpus");
    let corpus: Vec<_> = data.lines().map(case_from_line).collect();
    assert!(!corpus.is_empty());
    if args[2] == "check" {
        run(lab_check, &corpus, corpus.len(), 0);
        println!("{} fixtures passed", corpus.len());
        return;
    }
    match args[2].as_str() {
        #[cfg(fastp)]
        "dispatch" => {
            unsafe { lab_dispatch() };
            return;
        }
        "emit" => {
            for case in &corpus {
                let mut buf = [0u8; SIGNATURE_CAPACITY];
                let n = unsafe { lab_emit(case.0.as_ptr(), buf.as_mut_ptr()) };
                assert!(n > 0);
                for byte in &buf[..n] {
                    print!("{byte:02x}");
                }
                println!();
            }
            return;
        }
        "confirm" => {
            run(lab_confirm, &corpus, corpus.len(), 0);
            println!("{} signatures passed", corpus.len());
            return;
        }
        _ => {}
    }
    assert_eq!(args.len(), 5);
    let cycles: usize = args[3].parse().unwrap();
    let offset: usize = args[4].parse().unwrap();
    assert!(cycles >= 2 && cycles.is_multiple_of(2));
    let n = cycles.checked_mul(corpus.len()).unwrap();
    let op = select(&args, &corpus, cycles);
    run(op, &corpus, (cycles / 2).max(1) * corpus.len(), offset);
    let wall = Instant::now();
    let start = unsafe { lab_cpu_ns() };
    run(op, &corpus, n, offset);
    let cpu = unsafe { lab_cpu_ns() } - start;
    println!("{n},{cpu},{}", wall.elapsed().as_nanos());
}
