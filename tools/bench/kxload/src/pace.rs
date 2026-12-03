//! kxload pace <addr> <threads> <per> <names> <rate:seconds>...: open loop. Each thread sends at random moments
//! (exponential gaps, each phase's rate shared out evenly), round-robin over its `per` sockets, and never sleeps: the
//! kernel sees arrivals as from many independent clients, not in bursts. names = 0: every query a new name.
//! Prints for each phase: sent, answered, refused or failed, and the answer times.
use std::net::UdpSocket;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const IDS: usize = 4096;

#[derive(Default)]
struct Phase {
    sent: u64,
    answered: u64,
    failed: u64,
    times: Vec<u32>,
}

pub fn run(addr: &str, threads: usize, per: usize, names: u64, phases: Vec<(f64, f64)>) {
    let run = format!("r{}", SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos() % 1_000_000_007);
    let begin = Instant::now() + Duration::from_millis(if names == 0 { 50 } else { 600 });
    let workers: Vec<_> = (0..threads)
        .map(|w| {
            let (addr, run, phases) = (addr.to_string(), run.clone(), phases.clone());
            std::thread::spawn(move || {
                let sockets: Vec<UdpSocket> = (0..per)
                    .map(|_| {
                        let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
                        socket.connect(&addr).unwrap();
                        socket.set_nonblocking(true).unwrap();
                        socket
                    })
                    .collect();
                let (mut out, mut inp) = (Vec::with_capacity(128), [0u8; 2048]);
                let label = |k: usize| if names == 0 { format!("{run}w{w}s{k}") } else { format!("hit{}", (w * per + k) % 8) };
                // warm every name this thread will ask
                if names != 0 {
                    for l in 0..8.min(per) {
                        for n in 0..names {
                            crate::query(&mut out, 0, &format!("n{n}"), &label(l));
                            let _ = sockets[l].send(&out);
                            let until = Instant::now() + Duration::from_micros(100);
                            while Instant::now() < until {}
                        }
                    }
                }
                while Instant::now() < begin {
                    for socket in &sockets {
                        while socket.recv(&mut inp).is_ok() {}
                    }
                }
                let mut sent_at = vec![vec![begin; IDS]; per];
                let mut stats: Vec<Phase> = phases.iter().map(|_| Phase::default()).collect();
                let mut rng = 0x9e3779b97f4a7c15u64 ^ ((w as u64 + 1) << 32) ^ begin.elapsed().as_nanos() as u64;
                let (mut next, mut phase_ends) = (0u64, begin);
                let mut due = begin;
                for (p, &(rate, seconds)) in phases.iter().chain(std::iter::once(&(0.0, 0.3))).enumerate() {
                    phase_ends += Duration::from_secs_f64(seconds);
                    let mean = if rate > 0.0 { threads as f64 / rate } else { f64::MAX };
                    let stat = p.min(phases.len() - 1);
                    due = due.max(Instant::now());
                    loop {
                        let now = Instant::now();
                        if now >= phase_ends {
                            break;
                        }
                        if rate > 0.0 && now >= due {
                            // a thread that cannot keep the rate does not send the rest in one go
                            if now.duration_since(due) > Duration::from_millis(1) {
                                due = now;
                            }
                            let k = next as usize % per;
                            let id = (next as usize / per) % IDS;
                            let name = if names == 0 { next } else { (next / per as u64) % names };
                            crate::query(&mut out, id as u16, &format!("n{name}"), &label(k));
                            next += 1;
                            sent_at[k][id] = now;
                            let _ = sockets[k].send(&out);
                            stats[p].sent += 1;
                            rng ^= rng << 13;
                            rng ^= rng >> 7;
                            rng ^= rng << 17;
                            let u = ((rng >> 11) as f64 + 1.0) / (1u64 << 53) as f64;
                            due += Duration::from_secs_f64((-u.ln() * mean).min(1.0));
                        }
                        for k in 0..per {
                            while let Ok(n) = sockets[k].recv(&mut inp) {
                                if n < 4 {
                                    continue;
                                }
                                let id = u16::from_be_bytes([inp[0], inp[1]]) as usize % IDS;
                                if inp[3] & 0x0f != 0 {
                                    stats[stat].failed += 1;
                                } else {
                                    stats[stat].answered += 1;
                                    stats[stat].times.push(sent_at[k][id].elapsed().as_micros() as u32);
                                }
                            }
                        }
                    }
                }
                stats
            })
        })
        .collect();
    let mut total: Vec<Phase> = phases.iter().map(|_| Phase::default()).collect();
    for worker in workers {
        for (sum, one) in total.iter_mut().zip(worker.join().unwrap()) {
            sum.sent += one.sent;
            sum.answered += one.answered;
            sum.failed += one.failed;
            sum.times.extend(one.times);
        }
    }
    for (phase, (rate, seconds)) in total.iter_mut().zip(&phases) {
        phase.times.sort_unstable();
        let times = &phase.times;
        let at = |p: f64| times.get(((times.len() as f64 * p) as usize).min(times.len().saturating_sub(1))).copied().unwrap_or(0);
        println!(
            "{rate}/s x {seconds}s: sent={} ({:.0}/s) answered={} failed={} unanswered={} p50={}us p90={}us p99={}us p999={}us max={}us",
            phase.sent,
            phase.sent as f64 / seconds,
            phase.answered,
            phase.failed,
            phase.sent as i64 - phase.answered as i64 - phase.failed as i64,
            at(0.50),
            at(0.90),
            at(0.99),
            at(0.999),
            times.last().copied().unwrap_or(0)
        );
    }
}
