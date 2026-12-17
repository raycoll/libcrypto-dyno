use std::env;
use std::ffi::c_void;
use std::fs;
use std::ptr::NonNull;
use std::time::Instant;

#[repr(C)]
struct Input {
    local_d: [u8; 48],
    local_q: [u8; 97],
    peer_q: [u8; 97],
    expected: [u8; 48],
    sign_d: [u8; 48],
    sign_q: [u8; 97],
    digest: [u8; 48],
    sig: [u8; 128],
    sig_len: usize,
}

type Op = unsafe extern "C" fn(*mut c_void) -> i32;
unsafe extern "C" {
    fn lab_select(name: *const std::ffi::c_char) -> Option<Op>;
    fn lab_extra_prepare(case: *mut c_void, operation: Op, count: usize) -> i32;
    fn lab_new(row: *const Input) -> *mut c_void;
    fn lab_free(case: *mut c_void);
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
    fn lab_check(case: *mut c_void) -> i32;
    fn lab_errors();
    fn lab_cpu_ns() -> u64;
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
    let mut sig = [0; 128];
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

fn main() {
    let args: Vec<_> = env::args().collect();
    assert!(
        args.len() >= 3,
        "usage: worker FIXTURES check | OP CYCLES OFFSET"
    );
    let data = fs::read_to_string(&args[1]).expect("read fixture corpus");
    let corpus: Vec<_> = data.lines().map(case_from_line).collect();
    assert!(!corpus.is_empty());
    if args[2] == "check" {
        run(lab_check, &corpus, corpus.len(), 0);
        println!("{} fixtures passed", corpus.len());
        return;
    }
    assert_eq!(args.len(), 5);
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
    let cycles: usize = args[3].parse().unwrap();
    let offset: usize = args[4].parse().unwrap();
    assert!(cycles >= 2 && cycles.is_multiple_of(2));
    let n = cycles.checked_mul(corpus.len()).unwrap();
    let kind = match args[2].as_str() {
        "generate_only" => 1,
        "digest_sign" => 2,
        "digest_verify" => 3,
        _ => 0,
    };
    if extra {
        for item in &corpus {
            if unsafe { lab_extra_prepare(item.0.as_ptr(), op, cycles + cycles / 2) } != 1 {
                unsafe { lab_errors() };
                panic!("Extended operation preflight failed for {}", args[2]);
            }
        }
    }
    if kind != 0 {
        for item in &corpus {
            assert_eq!(
                unsafe { lab_prepare(item.0.as_ptr(), cycles + cycles / 2, kind) },
                1
            );
        }
    }
    run(op, &corpus, (cycles / 2).max(1) * corpus.len(), offset);
    let wall = Instant::now();
    let start = unsafe { lab_cpu_ns() };
    run(op, &corpus, n, offset);
    let cpu = unsafe { lab_cpu_ns() } - start;
    println!("{n},{cpu},{}", wall.elapsed().as_nanos());
}
