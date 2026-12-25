# 12,278 things happened. One is a break-in.

Real computer records from staged break-ins, and two ways to dig through them: a mystery you can solve in your browser, and the tool that finds the cases on its own.

![Narrowing 12,278 records down to the four that tell the story, and pinning them to a cork board](docs/images/mystery.webp)

**Try it:** download [`clues/index.html`](clues/index.html) and open it. It’s one file and works offline.

It’s one minute on a small office network, with every record three Windows computers wrote down. Somebody makes a secret account. You narrow the pile down, find the proof, and pin it to the board. There’s a twist at the end.

## The case board

The other half reads all four recordings (72,836 records) and builds the cases for you. Each one shows the exact records behind it, and you can write notes for whoever looks next.

![The case board, showing one computer telling another to make an account](docs/images/case-board.webp)

You need Python 3.12 or newer, and nothing else.

```sh
python -m endpointlab build
python -m endpointlab serve
```

Then open http://127.0.0.1:8782. It only listens on your own computer.

## What it does

- **Checks the files first.** Each recording is compared with its known fingerprint. Exact copies are dropped (there are 20) and broken lines are set aside.
- **Is careful about time.** 26,889 records carry two clocks that disagree by more than five seconds. Records with no time zone are kept, but never used to say what came first.
- **Joins clues across computers.** One rule only goes off when one computer asks for a new account and the other one makes it within 30 seconds.
- **Keeps every note.** If two people edit the same case, the second one is told instead of quietly wiping out the first.
- **Admits what it can’t show.** Six rules, nine alarms. One rule never goes off in these recordings, and the page says so.

<details>
<summary><b>Good to know</b></summary>

- The records are real. [Open Threat Research](https://github.com/OTRF/Security-Datasets) staged these break-ins on its own test network in 2020 and shared the recordings. Nothing was attacked to make this project.
- Four staged break-ins can’t tell you how often a rule would be wrong in a real office.
- On the mystery page, every record is rewritten in plain words and keeps its original event number. `clues/records.py` does the rewriting.
- The rules are in a small format of their own ([`rules/endpoint-rules.json`](rules/endpoint-rules.json)), not Sigma. Each is tied to MITRE ATT&CK techniques.
- Nothing here blocks or changes a computer. It only reads recordings.
- More: [how it’s built](docs/ARCHITECTURE.md), [how to work a case](docs/RUNBOOK.md), [where the data comes from](docs/DATA-SOURCES.md), and the results as [totals](reports/summary.json), [alarms](reports/alerts.json) and [rule checks](reports/evaluation.json).

</details>

## Checking it

```sh
python -m unittest discover -s tests
node --test clues/case.test.js
python scripts/evaluate_corpus.py
```

The 40 Python tests cover the reading, the rules, the clocks and the notes. Four of them go back to the raw recording and confirm that the mystery’s ending is really in there. A browser run then works a case from start to finish and solves the mystery. `pip install -r requirements-dev.txt` gets what that needs, and `python scripts/capture_evidence.py --browser chromium --no-record` runs it.

Code: [MIT](LICENSE). Recordings: [the researchers’ licence](data/OTRF-LICENSE.txt), with [a note about it](docs/DATA-SOURCES.md#licence-record). Fonts: Alfa Slab One, Libre Franklin and Courier Prime, under the SIL Open Font License.
