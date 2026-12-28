# AI Disclosure

This document describes the use of AI tools in the development of this project.

## What this project contains

This is a port of tcpdump to Rust. It consists of **source code** for the program, its reader of
pcap and pcapng files, its filter compiler and the capture crate, plus **tests**, **maintenance
scripts** and **documentation**. The program calls no AI model and ships no AI-generated data.
Its protocol tables come from the C sources of tcpdump and libpcap through scripts.

## AI tool usage by asset type

| Asset type | AI used | Contribution and Scope | AI Tools used |
|------------|---------|------------------------|---------------|
| Program code | Yes | Ported by AI from the C sources of tcpdump 4.99.7 and libpcap 1.11.1, one printer at a time. The developer set the scope, the rules and every design decision | Claude Opus 5.5, Claude Fable 5.2 |
| Tests and tools | Yes | The test runner, the robustness tests and the scripts that compare the port with a build of the original were written by AI | Claude Opus 5.5, Claude Fable 5.2 |
| Extra test captures | Yes | Scripts written by AI generate the captures in `tests/printers`, `tests/smb` and `tests/signed`. Their expected outputs come from a build of the original | Claude Opus 5.5 |
| Code review | Yes | Separate AI agents audited the code at the end of each stage, and the findings were fixed in their own commits | Claude Opus 5.5, Claude Fable 5.2 |
| Documentation | Yes | README, STATUS, CRYPTO and code comments were written by AI and edited by the developer | Claude Opus 5.5, Claude Fable 5.2 |
| Licences and credits | No | `LICENSE`, `CREDITS` and the copyright notices of the original files are copied unchanged | |

## How the result is checked

AI output is only as good as its checks, so every claim of correctness rests on the original.

- All 642 tests of tcpdump 4.99.7 pass byte for byte, with and without the SMB printer.
- The filter compiler passes the filter tests of libpcap 1.11, except where 1.11 changed the
  generated code or the error texts. STATUS.md explains these differences.
- A script runs the port and a build of the original over a matrix of options and compares the
  output.
- Damaged and hostile capture files are tested to make sure the program never crashes on them.
- The ciphers and hashes of `-E` and `-M` are compared with the test vectors of libcrypto.

Bugs that slip through these checks are welcome in the issues.
