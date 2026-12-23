# ThreatScope

ThreatScope links a security alert to the log entries that triggered it. Select an alert to inspect the original events, the detection rule and the relevant MITRE ATT&CK technique.

## My contribution

I built the dashboard for Design Project III at Hindustan Institute of Technology and Science. I evaluated five Python rules on simulated incidents, then traced a missed PowerShell alert to a rule that expected an exact command-line match.

## Test results and limitations

| Data | What happened |
| --- | --- |
| [Generated logs](docs/evaluation-guide.md) | Across 25 runs, the rules caught all 150 simulated incidents with no false alerts. |
| [Public Windows sample](docs/REAL_DATA.md) | In 2,067 events, the rule missed the one known PowerShell incident. |

The generated events follow patterns the rules expect. The Windows sample illustrates how a different command format can change the result. A single incident cannot establish a real-world detection rate.

[Watch the demo](demo/threatscope-demo.gif) · [Open the dashboard screenshot](docs/screenshots/01-soc-overview.png) · [Run locally](#run-locally)

![The triage dashboard links a password alert to eight failed logins, a source address and a response checklist](docs/screenshots/02-alert-triage.png)

Run locally
-----------

Install Docker with Docker Compose. From the project folder, run this command.

    docker compose up -d --build

Open [ThreatScope](http://127.0.0.1:8103). Start with the included sample logs. Choose an alert and compare its timestamp and source with the original events.

To stop the services, run this command.

    docker compose down

Tests
-----

On macOS or Linux, run these commands from the project folder with Python 3.12.

    python3 -m venv .venv
    source .venv/bin/activate
    python -m pip install -r requirements.txt
    python -m pytest -q
    python -m threatscope.evaluate
    python -m threatscope.benchmark --seeds 25

[Student guide](docs/student-lab.md) · [Evaluation guide](docs/evaluation-guide.md) · [Public dataset results](docs/REAL_DATA.md) · [Sigma rules](docs/SIGMA.md) · [Security notes](SECURITY.md)
