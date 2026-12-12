ThreatScope
===========

ThreatScope helps you investigate security alerts in sample logs and network traffic. Each alert links back to the events that triggered it.

I built ThreatScope for Design Project III in my cybersecurity degree at Hindustan Institute of Technology and Science.

What it does
------------

- Reviews login, firewall, web and process logs.
- Connects related events and maps alerts to MITRE ATT&CK techniques.
- Compares alerts with known events to count missed incidents and false alarms.

[Watch the demo](demo/threatscope-demo.gif) · [View the dashboard](docs/screenshots/01-soc-overview.png)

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

The evaluation uses generated logs. In a separate public dataset, the rules missed a known PowerShell event. The sample results cannot predict performance on a live network.

[Student guide](docs/student-lab.md) · [Evaluation guide](docs/evaluation-guide.md) · [Public dataset results](docs/REAL_DATA.md) · [Sigma rules](docs/SIGMA.md) · [Security notes](SECURITY.md)
