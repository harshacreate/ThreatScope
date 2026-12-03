ThreatScope student lab

Use this lab only with the files that come with ThreatScope. Do not upload work, school, or personal logs.

1. Start the project with `make run`, then open the local address shown in the terminal.
2. Read one alert at a time. Write down the rule name, MITRE technique, evidence, and response steps.
3. Change the failed-login limit. Run the sample again and note when the brute-force alert appears or disappears.
4. Change the port-scan limit. Compare the new alert count with the evidence in the firewall log.
5. Open `threatscope/data/auth.log` and find the lines that support one login alert.
6. Open `threatscope/data/firewall.log` and find the denied connections that support one port-scan alert.
7. Explain why an allowed connection is not enough evidence for this project’s port-scan rule.
8. For every alert, write one safe first action: verify the evidence, preserve the log, and tell the right person.

Questions to answer

What data made the alert fire?

What normal activity could look similar?

What extra log would help you decide?

What should happen first if the alert is real?

Good habits

Keep the sample data separate from real data. Record the rule settings you use. Treat every alert as a lead to check, not proof of an attack.
