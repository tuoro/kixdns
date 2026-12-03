//! Closed-loop DNS load: each socket keeps `window` queries in flight and sends the next as one is answered.
//! usage: kxload <addr> <seconds> <sockets> <window> <names>
//!   names = 0: every query a new name (all cache misses); names = N: cycle N fixed names (hits once warm)
//! prints: answered, per second, timed out, p50 / p99 in microseconds
use std::net::UdpSocket;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub fn query(buf: &mut Vec<u8>, id: u16, first: &str, second: &str) {
    buf.clear();
    buf.extend_from_slice(&id.to_be_bytes());
    buf.extend_from_slice(&[1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in [first, second, "perf", "test"] {
        buf.push(label.len() as u8);
        buf.extend_from_slice(label.as_bytes());
    }
    buf.extend_from_slice(&[0, 0, 1, 0, 1]);
}

/// kxload serve <addr>: answers every query with one A record, TTL 60
fn serve(addr: &str) {
    let socket = UdpSocket::bind(addr).unwrap();
    let mut buf = [0u8; 2048];
    loop {
        let Ok((n, from)) = socket.recv_from(&mut buf) else { continue };
        if n < 12 || n + 16 > buf.len() {
            continue;
        }
        buf[2] |= 0x80;
        buf[3] = 0x80;
        buf[6..8].copy_from_slice(&[0, 1]);
        buf[8..12].copy_from_slice(&[0, 0, 0, 0]);
        buf[n..n + 16].copy_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1]);
        let _ = socket.send_to(&buf[..n + 16], from);
    }
}

#[cfg(target_os = "linux")]
mod count;
mod pace;
mod spin;
#[cfg(target_os = "linux")]
mod prof;

fn main() {
    let a: Vec<String> = std::env::args().collect();
    #[cfg(target_os = "linux")]
    if a.len() == 4 && a[1] == "count" {
        return count::run(a[2].parse().unwrap(), a[3].parse().unwrap());
    }
    #[cfg(target_os = "linux")]
    if a.len() >= 4 && a[1] == "prof" {
        return prof::run(a[2].parse().unwrap(), a[3].parse().unwrap(), a.get(4).map_or(500, |h| h.parse().unwrap()));
    }
    if a.len() >= 7 && a[1] == "pace" {
        let phases = a[6..].iter().map(|p| p.split_once(':').map(|(r, s)| (r.parse().unwrap(), s.parse().unwrap())).unwrap()).collect();
        return pace::run(&a[2], a[3].parse().unwrap(), a[4].parse().unwrap(), a[5].parse().unwrap(), phases);
    }
    if a.len() == 3 && a[1] == "serve" {
        return serve(&a[2]);
    }
    if a.len() == 7 {
        return spin::run(&a[1], a[2].parse().unwrap(), a[3].parse().unwrap(), a[4].parse().unwrap(), a[5].parse().unwrap(), a[6].parse().unwrap());
    }
    if a.len() != 6 {
        eprintln!("usage: kxload <addr> <seconds> <sockets> <window> <names> [sockets-per-thread]");
        std::process::exit(2);
    }
    let (addr, seconds) = (a[1].clone(), a[2].parse::<u64>().unwrap());
    let (sockets, window, names) = (a[3].parse::<usize>().unwrap(), a[4].parse::<usize>().unwrap(), a[5].parse::<u64>().unwrap());
    let run = format!("r{}", SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos() % 1_000_000_007);
    let stop = Arc::new(AtomicBool::new(false));
    let started = Instant::now();
    let workers: Vec<_> = (0..sockets)
        .map(|w| {
            let (addr, run, stop) = (addr.clone(), run.clone(), stop.clone());
            std::thread::spawn(move || {
                let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
                socket.connect(&addr).unwrap();
                socket.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
                let second = if names == 0 { format!("{run}w{w}") } else { format!("hit{w}") };
                let (mut out, mut inp) = (Vec::with_capacity(128), [0u8; 2048]);
                let mut sent_at = vec![started; window];
                let (mut next, mut answered, mut timed_out, mut failed) = (0u64, 0u64, 0u64, 0u64);
                let mut times = Vec::with_capacity(1 << 16);
                let mut send = |slot: usize, sent_at: &mut Vec<Instant>, next: &mut u64| {
                    let name = if names == 0 { *next } else { *next % names };
                    query(&mut out, slot as u16, &format!("n{name}"), &second);
                    *next += 1;
                    sent_at[slot] = Instant::now();
                    let _ = socket.send(&out);
                };
                for slot in 0..window {
                    send(slot, &mut sent_at, &mut next);
                }
                // a slot unanswered this long is lost: it is asked again, so the window never shrinks
                let lost_after = Duration::from_millis(500);
                let resend = |sent_at: &mut Vec<Instant>, next: &mut u64, timed_out: &mut u64, send: &mut dyn FnMut(usize, &mut Vec<Instant>, &mut u64)| {
                    let now = Instant::now();
                    for slot in 0..window {
                        if now.duration_since(sent_at[slot]) >= lost_after {
                            *timed_out += 1;
                            send(slot, sent_at, next);
                        }
                    }
                };
                let mut checked = Instant::now();
                while !stop.load(Ordering::Relaxed) {
                    match socket.recv(&mut inp) {
                        Ok(n) if n >= 2 => {
                            let slot = u16::from_be_bytes([inp[0], inp[1]]) as usize % window;
                            if n < 4 || inp[3] & 0x0f != 0 {
                                failed += 1;
                                send(slot, &mut sent_at, &mut next);
                                continue;
                            }
                            answered += 1;
                            if answered % 16 == 0 {
                                times.push(sent_at[slot].elapsed().as_micros() as u32);
                            }
                            send(slot, &mut sent_at, &mut next);
                            if answered % 4096 == 0 && checked.elapsed() >= Duration::from_millis(100) {
                                checked = Instant::now();
                                resend(&mut sent_at, &mut next, &mut timed_out, &mut send);
                            }
                        }
                        Ok(_) => {}
                        Err(_) => resend(&mut sent_at, &mut next, &mut timed_out, &mut send),
                    }
                }
                (answered, timed_out, failed, times)
            })
        })
        .collect();
    std::thread::sleep(Duration::from_secs(seconds));
    stop.store(true, Ordering::Relaxed);
    let (mut answered, mut timed_out, mut failed, mut times) = (0u64, 0u64, 0u64, Vec::new());
    for worker in workers {
        let (a, t, f, mut v) = worker.join().unwrap();
        failed += f;
        answered += a;
        timed_out += t;
        times.append(&mut v);
    }
    times.sort_unstable();
    let at = |p: f64| times.get(((times.len() as f64 * p) as usize).min(times.len().saturating_sub(1))).copied().unwrap_or(0);
    let secs = started.elapsed().as_secs_f64();
    println!("answered={answered} qps={:.0} failed={failed} timed_out={timed_out} p50={}us p99={}us", answered as f64 / secs, at(0.50), at(0.99));
}
