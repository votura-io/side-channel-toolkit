//! The RV32 interpreter of `leakage` against QEMU. The program of embedded/rv32-isa runs every
//! instruction that the interpreter knows, each on random registers and memory: under
//! qemu-system-riscv32, which prints every round of every case into a log, and here in the
//! interpreter, from the same file, function and seed. Every round must give the same words.
//! scripts/leakage-qemu.sh builds the program, runs QEMU and runs this test, with the paths of the
//! program and of the log in SIDE_CHANNEL_TOOLKIT_RV32_ISA and SIDE_CHANNEL_TOOLKIT_RV32_ISA_LOG.

#![cfg(feature = "leakage")]

use side_channel_toolkit::leakage::{Arg, Isa, Program};

/// A case of the log: its index, its instruction, and the words of its rounds.
struct Case {
    index: u32,
    name: String,
    rounds: Vec<Vec<u32>>,
}

/// The log: the seed, the rounds of a case, the words of a round, and the cases.
struct Log {
    seed: u32,
    rounds: usize,
    words: usize,
    cases: Vec<Case>,
}

fn parse(log: &str) -> Log {
    let mut lines = log.lines();
    let first: Vec<&str> = lines
        .next()
        .expect("a first line")
        .split_whitespace()
        .collect();
    let [
        "seed",
        seed,
        "cases",
        count,
        "rounds",
        rounds,
        "words",
        words,
    ] = first[..]
    else {
        panic!("a first line of the seed and the shape: {first:?}");
    };
    let seed = u32::from_str_radix(seed, 16).expect("a seed");
    let (count, rounds, words): (usize, usize, usize) = (
        count.parse().expect("a count"),
        rounds.parse().expect("rounds"),
        words.parse().expect("words"),
    );
    let mut cases: Vec<Case> = Vec::new();
    let mut ended = false;
    for line in lines {
        if line == "end" {
            ended = true;
            break;
        }
        if let Some(rest) = line.strip_prefix("case ") {
            let (index, name) = rest.split_once(' ').expect("an index and a name");
            cases.push(Case {
                index: index.parse().expect("an index"),
                name: name.to_string(),
                rounds: Vec::new(),
            });
            continue;
        }
        assert!(
            !line.starts_with("FAIL"),
            "the program failed under QEMU: {line}"
        );
        let round: Vec<u32> = line
            .split_whitespace()
            .map(|w| u32::from_str_radix(w, 16).expect("a hexadecimal word"))
            .collect();
        assert_eq!(round.len(), words, "a round of {words} words: {line}");
        cases
            .last_mut()
            .expect("a round after a case")
            .rounds
            .push(round);
    }
    assert!(ended, "a log that ends: QEMU stopped early");
    assert_eq!(cases.len(), count, "every case in the log");
    for case in &cases {
        assert_eq!(
            case.rounds.len(),
            rounds,
            "every round of case {}",
            case.index
        );
    }
    Log {
        seed,
        rounds,
        words,
        cases,
    }
}

#[test]
#[ignore = "needs embedded/rv32-isa and its log under QEMU, see scripts/leakage-qemu.sh"]
fn the_rv32_interpreter_agrees_with_qemu() {
    let elf = std::env::var("SIDE_CHANNEL_TOOLKIT_RV32_ISA")
        .expect("SIDE_CHANNEL_TOOLKIT_RV32_ISA: the path of the program of embedded/rv32-isa");
    let log = std::env::var("SIDE_CHANNEL_TOOLKIT_RV32_ISA_LOG")
        .expect("SIDE_CHANNEL_TOOLKIT_RV32_ISA_LOG: the path of its log under QEMU");
    let program = Program::load(&std::fs::read(elf).expect("the program"))
        .expect("a program that the interpreter runs");
    assert_eq!(program.isa(), Isa::Rv32);
    let log = parse(&std::fs::read_to_string(log).expect("the log"));
    let count = program.call("isa_count", &[]).expect("isa_count").result;
    assert_eq!(
        count as usize,
        log.cases.len(),
        "a log of the same program: the number of cases"
    );
    let mut failures = Vec::new();
    let mut instructions = 0;
    for case in &log.cases {
        let args = [
            Arg::Word(case.index),
            Arg::Word(log.seed),
            Arg::Bytes(vec![0; log.rounds * log.words * 4]),
        ];
        let run = match program.call("isa_case", &args) {
            Ok(run) => run,
            Err(e) => {
                failures.push(format!("case {} ({}): {e}", case.index, case.name));
                continue;
            }
        };
        instructions += run.steps.len();
        assert_eq!(
            run.result as usize, log.rounds,
            "the rounds of case {}",
            case.index
        );
        let words: Vec<u32> = run.buffers[0]
            .chunks(4)
            .map(|c| u32::from_le_bytes(c.try_into().unwrap()))
            .collect();
        let differ = case
            .rounds
            .iter()
            .zip(words.chunks(log.words))
            .enumerate()
            .filter(|(_, (qemu, interpreted))| qemu != interpreted)
            .map(|(k, (qemu, interpreted))| {
                format!(
                    "case {} ({}), round {k}:\n  QEMU        {qemu:08x?}\n  interpreter \
                     {interpreted:08x?}",
                    case.index, case.name
                )
            })
            .collect::<Vec<_>>();
        if let Some(first) = differ.first() {
            failures.push(format!("{first}\n  and {} more rounds", differ.len() - 1));
        }
    }
    println!(
        "{} cases of {} rounds, {instructions} instructions in the interpreter: {} disagree",
        log.cases.len(),
        log.rounds,
        failures.len()
    );
    assert!(
        failures.is_empty(),
        "the interpreter disagrees with QEMU:\n{}",
        failures.join("\n")
    );
}
