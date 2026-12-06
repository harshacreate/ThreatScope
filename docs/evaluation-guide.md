# Detection under changing alert thresholds

How do alert thresholds change missed incidents and false alerts across different generated logs?

## Run the check

Use the repository's setup instructions to install its dependencies, then run from the repository root.

```sh
python -m threatscope.benchmark --seeds 25 > benchmark.json
```

## Read the result

Compare the precision and recall of each rule with the threshold sweeps. Keep the exact seed list from the report. Explain which threshold you would choose when missed attacks cost more than extra alerts.

## Record the experiment

Keep the commit ID, Python version, dependency versions, command, input data source, and output together. Record failed runs too. Report measured results with their test conditions.

## Explain the work

Be ready to explain the research question, the implementation you worked on, one failure caught by a test, and what the evidence cannot establish.

## Limits

Generated logs represent a small set of known incidents. They do not establish performance on a production network.
