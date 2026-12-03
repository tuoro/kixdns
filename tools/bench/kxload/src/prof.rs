//! kxload prof <pid> <seconds> [hz]: samples every thread's call stack (ptrace, frame pointers) and prints
//! "count frame;caller;caller..." with addresses relative to the program's load base. Build the target with
//! -C force-frame-pointers=yes and symbols; symbolise on the host.
use std::collections::HashMap;
use std::time::{Duration, Instant};

fn word(mem: &std::fs::File, at: u64) -> Option<[u64; 2]> {
    use std::os::unix::fs::FileExt;
    let mut out = [0u8; 16];
    mem.read_exact_at(&mut out, at).ok()?;
    Some([u64::from_le_bytes(out[..8].try_into().unwrap()), u64::from_le_bytes(out[8..].try_into().unwrap())])
}

pub fn run(pid: i32, seconds: u64, hz: u64) {
    let mem = std::fs::File::open(format!("/proc/{pid}/mem")).expect("open the process memory");
    let maps = std::fs::read_to_string(format!("/proc/{pid}/maps")).expect("read maps");
    let exe = std::fs::read_link(format!("/proc/{pid}/exe")).unwrap().display().to_string();
    let (mut base, mut end) = (u64::MAX, 0);
    for line in maps.lines().filter(|l| l.ends_with(&exe)) {
        let (a, b) = line.split_once(' ').unwrap().0.split_once('-').unwrap();
        base = base.min(u64::from_str_radix(a, 16).unwrap());
        end = end.max(u64::from_str_radix(b, 16).unwrap());
    }
    let tids: Vec<i32> = std::fs::read_dir(format!("/proc/{pid}/task"))
        .unwrap()
        .filter_map(|e| e.ok()?.file_name().to_str()?.parse().ok())
        .collect();
    let mut stacks: HashMap<(i32, Vec<u64>), u64> = HashMap::new();
    unsafe {
        for &tid in &tids {
            if libc::ptrace(libc::PTRACE_SEIZE, tid, 0, 0) != 0 {
                eprintln!("cannot attach to {tid}: {}", std::io::Error::last_os_error());
                std::process::exit(1);
            }
        }
        let until = Instant::now() + Duration::from_secs(seconds);
        while Instant::now() < until {
            std::thread::sleep(Duration::from_micros(1_000_000 / hz));
            for &tid in &tids {
                libc::ptrace(libc::PTRACE_INTERRUPT, tid, 0, 0);
            }
            for &tid in &tids {
                let mut status = 0;
                if libc::waitpid(tid, &mut status, libc::__WALL) != tid || !libc::WIFSTOPPED(status) {
                    continue;
                }
                let mut regs = [0u64; 34];
                let mut iov = libc::iovec { iov_base: regs.as_mut_ptr().cast(), iov_len: std::mem::size_of_val(&regs) };
                if libc::ptrace(libc::PTRACE_GETREGSET, tid, 1, &mut iov) == 0 {
                    let rel = |a: u64| if (base..end).contains(&a) { a } else { 0 };
                    let mut stack = vec![rel(regs[32])];
                    // a leaf has not pushed its frame yet: the link register is its caller
                    let (mut fp, lr) = (regs[29], rel(regs[30]));
                    let mut first = true;
                    while stack.len() < 48 {
                        let Some([next, ret]) = word(&mem, fp) else { break };
                        let ret = rel(ret);
                        if first && lr != 0 && lr != ret {
                            stack.push(lr);
                        }
                        first = false;
                        if ret == 0 || next <= fp {
                            if ret != 0 { stack.push(ret); }
                            break;
                        }
                        stack.push(ret);
                        fp = next;
                    }
                    *stacks.entry((tid, stack)).or_default() += 1;
                }
                // a signal-delivery stop passes its signal on; our own interrupt stop passes nothing
                let pass = if status >> 16 == 0 { libc::WSTOPSIG(status) } else { 0 };
                libc::ptrace(libc::PTRACE_CONT, tid, 0, pass);
            }
        }
    }
    for &tid in &tids {
        let comm = std::fs::read_to_string(format!("/proc/{pid}/task/{tid}/comm")).unwrap_or_default();
        println!("# {tid} {}", comm.trim());
    }
    for ((tid, stack), n) in stacks {
        let frames: Vec<String> = stack.iter().map(|a| format!("{a:x}")).collect();
        println!("{n} {tid} {}", frames.join(";"));
    }
}
