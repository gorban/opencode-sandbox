# Offline checks for the split stock controller

The portable suites exercise three parts of the [sealed controller
design](SEALED_CONTROLLER_GATE1.md) with synthetic records and byte strings.

| Check | Evidence verified offline |
| --- | --- |
| [Observer adapter](observer_adapter.py) | Original accepts, independently modeled control-frame completion, one fixed reply of each class, and observed memory writes and EOF. Successful adapter finalization controls publication. |
| [Role frame](stock_role_frame.py) | Exact role and generation, bounded export ID, one complete frame, observed EOF within the modeled deadline, and fixed stock argv, environment, and working directory. |
| [Session export](split_export_proof.py) | Independent LIST and EXPORT process and stream pins, complete retirement records, one listed session ID, and the same ID, title, and selected transcript fields in EXPORT. |

Run the three suites from the repository root.

```bash
python3 -B docs/prds/spikes/i4f/stock-text-envelope/check_observer_adapter.py
python3 -B docs/prds/spikes/i4f/stock-text-envelope/check_stock_role_frame.py
python3 -B docs/prds/spikes/i4f/stock-text-envelope/check_split_export_proof.py
```

The package and physical run still need to establish pipe and task custody,
trusted clocks and deadlines, complete namespace and role retirement, and the
exact stream caps. Independent monitors and a sealed stock run must establish
the provenance of the inputs these checks consume. The full stock export
schema, physical capture, live provider admission, and Human review remain open.
